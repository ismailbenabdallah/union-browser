"""
onion_core.py - Réseau en oignon (inspiré de Tor) + proxy local qui capture Request/Response.

ARCHITECTURE
  Navigateur  --(HTTP/TLS local)-->  Proxy local  --(circuit 3 couches)-->  Entry -> Middle -> Exit  -->  Site web

* 9 relais : 3 Entry, 3 Middle, 3 Exit. Un chemin aléatoire Entry/Middle/Exit par connexion.
* Échange de clés X25519 avec chaque relai -> HKDF -> 2 clés AES-256-GCM par relai (aller / retour).
* Le client chiffre chaque cellule 3 fois (Exit, puis Middle, puis Entry). Chaque relai retire UNE couche.
* Entry connaît ton IP mais pas la destination. Exit connaît la destination mais pas ton IP. Middle ne connaît rien.
* HTTPS : le TLS vers le site part du proxy local (sur TON PC) et traverse le circuit -> l'Exit ne voit que du chiffré.
* Pour afficher Request/Response HTTPS, le proxy local ouvre le TLS du navigateur avec une autorité locale
  (générée à chaque lancement, reconnue uniquement par ce navigateur) puis vérifie le vrai certificat du site.
"""
import asyncio
import base64
import datetime
import hashlib
import ipaddress
import itertools
import json
import os
import queue
import random
import socket
import ssl
import struct
import tempfile
import threading
import time
import zlib
from urllib.parse import urlparse

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

CELL = 16384               # taille max d'une cellule
LIMIT = 1 << 20            # taille max des en-têtes HTTP
CAPTURE = 300_000          # octets de body gardés pour l'affichage
EVENTS = queue.Queue()     # file d'événements lue par l'interface graphique


def emit(kind, msg, **kw):
    EVENTS.put({"t": time.time(), "kind": kind, "msg": msg, **kw})


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def close(*ws):
    for w in ws:
        try:
            if w is not None:
                w.close()
        except Exception:
            pass


async def run_pumps(*coros):
    tasks = [asyncio.ensure_future(c) for c in coros]
    try:
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    finally:
        for t in tasks:
            t.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


# =========================================================================== cryptographie
def raw_pub(priv):
    return priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def derive(priv, peer_pub):
    shared = priv.exchange(X25519PublicKey.from_public_bytes(peer_pub))
    return HKDF(algorithm=hashes.SHA256(), length=64, salt=None, info=b"onion-v1").derive(shared)


class Hop:
    """Clés d'un saut : AES-256-GCM, une clé par direction, nonce = compteur (jamais réutilisé)."""

    def __init__(self, material):
        self.c2s, self.s2c = AESGCM(material[:32]), AESGCM(material[32:])
        self.n_c2s = self.n_s2c = 0

    @staticmethod
    def _n(n):
        return b"\0\0\0\0" + n.to_bytes(8, "big")

    def enc_c2s(self, d):
        self.n_c2s += 1
        return self.c2s.encrypt(self._n(self.n_c2s - 1), d, None)

    def dec_c2s(self, d):
        self.n_c2s += 1
        return self.c2s.decrypt(self._n(self.n_c2s - 1), d, None)

    def enc_s2c(self, d):
        self.n_s2c += 1
        return self.s2c.encrypt(self._n(self.n_s2c - 1), d, None)

    def dec_s2c(self, d):
        self.n_s2c += 1
        return self.s2c.decrypt(self._n(self.n_s2c - 1), d, None)


async def write_frame(w, data):
    w.write(struct.pack(">I", len(data)) + data)
    await w.drain()


async def read_frame(r):
    n = struct.unpack(">I", await r.readexactly(4))[0]
    if n > (1 << 20):
        raise ValueError("cellule trop grande")
    return await r.readexactly(n)


# =========================================================================== relais
class Relay:
    def __init__(self, net, name, role, port):
        self.net, self.name, self.role, self.port = net, name, role, port
        self.priv = X25519PrivateKey.generate()   # clé d'identité du relai
        self.pub = raw_pub(self.priv)

    async def start(self):
        await asyncio.start_server(self.handle, "127.0.0.1", self.port)

    async def handle(self, r, w):
        dw = tw = None
        try:
            setup = await read_frame(r)
            hop = Hop(derive(self.priv, setup[:32]))
            msg = json.loads(hop.dec_c2s(setup[32:]))      # on retire NOTRE couche, et seulement elle
            peer = w.get_extra_info("peername")

            if "next" in msg:                               # Entry ou Middle : on relaie
                host, port = msg["next"]
                nxt = self.net.name_of_port(port)
                if self.role == "Entry":
                    emit("relay", f"[{self.name}] voit ton IP {peer[0]}:{peer[1]} -> transmet à {nxt}. "
                                  f"Destination : INCONNUE")
                else:
                    emit("relay", f"[{self.name}] voit seulement : relai précédent -> {nxt}. "
                                  f"Ni ton IP, ni la destination")
                dr, dw = await asyncio.open_connection(host, port)
                await write_frame(dw, base64.b64decode(msg["payload"]))
                await write_frame(w, hop.enc_s2c(await read_frame(dr)))   # ack : on AJOUTE notre couche

                async def up():
                    while True:
                        await write_frame(dw, hop.dec_c2s(await read_frame(r)))

                async def down():
                    while True:
                        await write_frame(w, hop.enc_s2c(await read_frame(dr)))

                await run_pumps(up(), down())

            else:                                           # Exit : on sort vers Internet
                host, port = msg["connect"]
                emit("relay", f"[{self.name}] se connecte à {host}:{port} pour un client INCONNU "
                              f"(il ne voit que le relai Middle)")
                tr, tw = await asyncio.wait_for(asyncio.open_connection(host, port), 15)
                await write_frame(w, hop.enc_s2c(b"OK"))

                async def up():
                    while True:
                        tw.write(hop.dec_c2s(await read_frame(r)))
                        await tw.drain()

                async def down():
                    while True:
                        d = await tr.read(CELL)
                        if not d:
                            return
                        await write_frame(w, hop.enc_s2c(d))

                await run_pumps(up(), down())
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        except Exception as e:
            emit("error", f"[{self.name}] {type(e).__name__}: {e}")
        finally:
            close(w, dw, tw)


# =========================================================================== circuit (côté client)
class Circuit:
    def __init__(self, path):
        self.path = path
        self.hops = []
        self.r = self.w = None

    async def open(self, host, port):
        ephs = []
        for relay in self.path:                     # une clé éphémère par relai
            e = X25519PrivateKey.generate()
            self.hops.append(Hop(derive(e, relay.pub)))
            ephs.append(raw_pub(e))
        # Construction de l'oignon de l'intérieur (Exit) vers l'extérieur (Entry)
        layer = ephs[-1] + self.hops[-1].enc_c2s(json.dumps({"connect": [host, port]}).encode())
        for i in range(len(self.path) - 2, -1, -1):
            m = {"next": ["127.0.0.1", self.path[i + 1].port], "payload": base64.b64encode(layer).decode()}
            layer = ephs[i] + self.hops[i].enc_c2s(json.dumps(m).encode())
        self.r, self.w = await asyncio.open_connection("127.0.0.1", self.path[0].port)
        await write_frame(self.w, layer)
        ack = await read_frame(self.r)
        for h in self.hops:                         # on pèle les 3 couches de la réponse
            ack = h.dec_s2c(ack)
        if ack != b"OK":
            raise ConnectionError("circuit refusé")

    async def send(self, data):
        for i in range(0, len(data), CELL):
            cell = data[i:i + CELL]
            for h in reversed(self.hops):           # couche Exit d'abord, Entry en dernier (extérieur)
                cell = h.enc_c2s(cell)
            await write_frame(self.w, cell)

    async def recv(self):
        try:
            cell = await read_frame(self.r)
        except (asyncio.IncompleteReadError, ConnectionError):
            return None
        for h in self.hops:
            cell = h.dec_s2c(cell)
        return cell

    def close(self):
        close(self.w)


# =========================================================================== autorité locale (HTTPS)
class LocalCA:
    """Autorité de certification locale, recréée à chaque lancement, reconnue uniquement par ce navigateur."""

    def __init__(self):
        self.dir = tempfile.mkdtemp(prefix="onion_ca_")
        now = datetime.datetime.now(datetime.timezone.utc)
        self.ca_key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Onion Browser Local CA")])
        self.ca_cert = (
            x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(self.ca_key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=30))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
            .sign(self.ca_key, hashes.SHA256()))
        self.ca_pem = self.ca_cert.public_bytes(Encoding.PEM)
        self.leaf_key = ec.generate_private_key(ec.SECP256R1())
        spki = self.leaf_key.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
        self.spki_hash = base64.b64encode(hashlib.sha256(spki).digest()).decode()
        self.key_path = os.path.join(self.dir, "leaf.key")
        with open(self.key_path, "wb") as f:
            f.write(self.leaf_key.private_bytes(Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                serialization.NoEncryption()))
        self._ctx = {}

    def server_context(self, host):
        if host in self._ctx:
            return self._ctx[host]
        now = datetime.datetime.now(datetime.timezone.utc)
        try:
            san = x509.IPAddress(ipaddress.ip_address(host))
        except ValueError:
            san = x509.DNSName(host)
        cert = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host[:64])]))
            .issuer_name(self.ca_cert.subject).public_key(self.leaf_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=30))
            .add_extension(x509.SubjectAlternativeName([san]), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .sign(self.ca_key, hashes.SHA256()))
        chain = os.path.join(self.dir, hashlib.sha1(host.encode()).hexdigest() + ".pem")
        with open(chain, "wb") as f:
            f.write(cert.public_bytes(Encoding.PEM) + self.ca_pem)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(chain, self.key_path)
        ctx.set_alpn_protocols(["http/1.1"])
        self._ctx[host] = ctx
        return ctx

    def is_ours(self, leaf_der):
        try:
            c = x509.load_der_x509_certificate(leaf_der)
            self.ca_key.public_key().verify(c.signature, c.tbs_certificate_bytes,
                                            ec.ECDSA(c.signature_hash_algorithm))
            return True
        except Exception:
            return False


def client_ssl_context():
    """Contexte TLS vers les VRAIS sites : vérification normale des certificats."""
    ctx = ssl.create_default_context()
    extra = os.environ.get("ONION_EXTRA_CA")
    if extra:
        ctx.load_verify_locations(extra)
    ctx.set_alpn_protocols(["http/1.1"])
    return ctx


# =========================================================================== outils HTTP
def parse_headers(lines):
    out = []
    for ln in lines:
        if ":" in ln:
            k, v = ln.split(":", 1)
            out.append((k.strip(), v.strip()))
    return out


def hget(hdrs, name):
    name = name.lower()
    for k, v in hdrs:
        if k.lower() == name:
            return v
    return None


async def read_chunked(reader, on_raw, on_data):
    while True:
        line = await reader.readuntil(b"\r\n")
        await on_raw(line)
        size = int(line.split(b";")[0].strip() or b"0", 16)
        if size == 0:
            while True:                              # trailers éventuels
                t = await reader.readuntil(b"\r\n")
                await on_raw(t)
                if t == b"\r\n":
                    return
        left = size
        while left:
            d = await reader.read(min(CELL, left))
            if not d:
                raise ConnectionError("fin prématurée")
            left -= len(d)
            on_data(d)
            await on_raw(d)
        await on_raw(await reader.readexactly(2))


def decode_body(data, hdrs):
    if not data:
        return ""
    enc = (hget(hdrs, "content-encoding") or "").lower()
    try:
        if "gzip" in enc:
            data = zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(data)
        elif "deflate" in enc:
            try:
                data = zlib.decompressobj().decompress(data)
            except zlib.error:
                data = zlib.decompressobj(-zlib.MAX_WBITS).decompress(data)
    except Exception:
        return f"[body compressé ({enc}), {len(data)} octets]"
    ctype = (hget(hdrs, "content-type") or "").lower()
    textual = (not ctype) or any(t in ctype for t in
                                 ("text", "json", "xml", "javascript", "x-www-form-urlencoded", "graphql"))
    if not textual:
        return f"[contenu binaire : {ctype}, {len(data)} octets affichés]"
    cs = "utf-8"
    if "charset=" in ctype:
        cs = ctype.split("charset=")[1].split(";")[0].strip()
    try:
        return data.decode(cs, errors="replace")
    except LookupError:
        return data.decode("utf-8", errors="replace")


ERROR_PAGE = """<!doctype html><meta charset=utf-8><title>Erreur circuit</title>
<body style="font-family:sans-serif;background:#1d1b2c;color:#eee;padding:40px">
<h2>&#129477; Impossible d'atteindre {host}</h2><p>{err}</p>
<p style="color:#aaa">Le circuit a échoué ou le certificat du site est invalide. Réessaie : un nouveau circuit sera choisi.</p>"""


# =========================================================================== connexion amont (via le circuit)
class Upstream:
    """Connexion vers le site, transportée par un circuit oignon. TLS (si HTTPS) de bout en bout."""

    def __init__(self, net, scheme, host, port):
        self.net, self.scheme, self.host, self.port = net, scheme, host, port
        self.key = (scheme, host, port)
        self.r = self.w = self.circ = self._bridge = None

    async def open(self):
        self.circ = await self.net.open_circuit(self.host, self.port)
        self.path = [p.name for p in self.circ.path]
        a, b = socket.socketpair()                   # tuyau local : socket <-> circuit
        ar, aw = await asyncio.open_connection(sock=a, limit=LIMIT)
        self._bridge = asyncio.ensure_future(self._pump(ar, aw))
        if self.scheme == "https":
            self.r, self.w = await asyncio.wait_for(asyncio.open_connection(
                sock=b, ssl=self.net.client_ctx, server_hostname=self.host, limit=LIMIT), 20)
        else:
            self.r, self.w = await asyncio.open_connection(sock=b, limit=LIMIT)
        self.net.live.add(self)

    async def _pump(self, ar, aw):
        net = self.net

        async def up():
            while True:
                d = await ar.read(CELL)
                if not d:
                    return
                net.bytes_up += len(d)
                await self.circ.send(d)

        async def down():
            while True:
                d = await self.circ.recv()
                if d is None:
                    return
                net.bytes_down += len(d)
                aw.write(d)
                await aw.drain()

        try:
            await run_pumps(up(), down())
        finally:
            self.circ.close()
            close(aw)

    def close(self):
        self.net.live.discard(self)
        close(self.w)
        if self.circ:
            self.circ.close()


# =========================================================================== réseau + proxy local
class OnionNetwork:
    def __init__(self, proxy_port=None):
        self.proxy_port = proxy_port or free_port()
        self.relays = {"Entry": [], "Middle": [], "Exit": []}
        self.ca = LocalCA()
        self.client_ctx = client_ssl_context()
        self.mitm = True
        self.circuits = self.bytes_up = self.bytes_down = 0
        self.live = set()
        self._names = {}
        self._ids = itertools.count(1)

    def name_of_port(self, port):
        return self._names.get(port, str(port))

    def pick_path(self):
        return [random.choice(self.relays[r]) for r in ("Entry", "Middle", "Exit")]

    # ---- démarrage dans un thread séparé (asyncio)
    def start(self):
        self._ready = threading.Event()
        self.error = None
        threading.Thread(target=self._run, daemon=True).start()
        self._ready.wait(20)
        if self.error:
            raise self.error

    def _run(self):
        self.loop = asyncio.new_event_loop()
        asyncio.set_event_loop(self.loop)
        try:
            self.loop.run_until_complete(self._boot())
        except Exception as e:
            self.error = e
        self._ready.set()
        if not self.error:
            self.loop.run_forever()

    async def _boot(self):
        for role in ("Entry", "Middle", "Exit"):
            for i in range(1, 4):
                relay = Relay(self, f"{role}-{i}", role, free_port())
                self._names[relay.port] = relay.name
                await relay.start()
                self.relays[role].append(relay)
        await asyncio.start_server(self.handle_client, "127.0.0.1", self.proxy_port, limit=LIMIT)
        emit("info", f"Réseau oignon prêt : 9 relais (3 Entry, 3 Middle, 3 Exit), proxy 127.0.0.1:{self.proxy_port}")

    def new_identity(self):
        def _do():
            for u in list(self.live):
                u.close()
        self.loop.call_soon_threadsafe(_do)
        emit("info", "Nouvelle identité : toutes les connexions fermées, de nouveaux circuits seront construits")

    async def open_circuit(self, host, port):
        path = self.pick_path()
        circ = Circuit(path)
        await asyncio.wait_for(circ.open(host, port), 20)
        self.circuits += 1
        emit("circuit", f"Circuit #{self.circuits} : TOI -> {' -> '.join(p.name for p in path)} -> {host}:{port}",
             path=[p.name for p in path], host=host, port=port)
        return circ

    # ---- point d'entrée du proxy
    async def handle_client(self, r, w):
        try:
            head = await r.readuntil(b"\r\n\r\n")
        except Exception:
            close(w)
            return
        try:
            method, target, _ = head.split(b"\r\n", 1)[0].decode("latin-1").split(" ", 2)
            if method == "CONNECT":
                host, port = target.rsplit(":", 1)
                host, port = host.strip("[]"), int(port)
                w.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                await w.drain()
                if self.mitm:
                    await w.start_tls(self.ca.server_context(host))
                    await self.http_loop(r, w, "https", host, port)
                else:
                    up = Upstream(self, "raw", host, port)
                    up.circ = await self.open_circuit(host, port)
                    await self.raw_splice(r, w, up.circ)
            else:
                await self.http_loop(r, w, "http", None, None, first_head=head)
        except Exception as e:
            if not isinstance(e, (ConnectionError, asyncio.IncompleteReadError, ssl.SSLError)):
                emit("error", f"proxy : {type(e).__name__}: {e}")
        finally:
            close(w)

    async def raw_splice(self, r, w, circ):
        async def c2o():
            while True:
                d = await r.read(CELL)
                if not d:
                    return
                self.bytes_up += len(d)
                await circ.send(d)

        async def o2c():
            while True:
                d = await circ.recv()
                if d is None:
                    return
                self.bytes_down += len(d)
                w.write(d)
                await w.drain()

        try:
            await run_pumps(c2o(), o2c())
        finally:
            circ.close()

    # ---- boucle HTTP/1.1 : une requête -> une réponse, capturées pour l'interface
    async def http_loop(self, br, bw, scheme, chost, cport, first_head=None):
        holder = {"up": None}
        try:
            while True:
                if first_head is not None:
                    head, first_head = first_head, None
                else:
                    try:
                        head = await br.readuntil(b"\r\n\r\n")
                    except Exception:
                        return
                keep = await self.one_exchange(br, bw, head, scheme, chost, cport, holder)
                if not keep:
                    return
        finally:
            if holder["up"]:
                holder["up"].close()

    async def one_exchange(self, br, bw, head, scheme, chost, cport, holder):
        t0 = time.time()
        lines = head.decode("latin-1").split("\r\n")
        method, target, ver = lines[0].split(" ", 2)
        hdrs = parse_headers(lines[1:])
        if target.startswith(("http://", "https://")):
            u = urlparse(target)
            sch, host = u.scheme, u.hostname
            port = u.port or (443 if sch == "https" else 80)
            path = (u.path or "/") + ("?" + u.query if u.query else "")
        else:
            sch, host, port, path = scheme, chost, cport, target
        default = 443 if sch == "https" else 80
        url = f"{sch}://{host}{'' if port == default else ':' + str(port)}{path}"

        # --- body de la requête
        req_raw, req_body = bytearray(), bytearray()
        te, cl = hget(hdrs, "transfer-encoding"), hget(hdrs, "content-length")
        if te and "chunked" in te.lower():
            async def add_raw(d):
                req_raw.extend(d)
            await read_chunked(br, add_raw, req_body.extend)
        elif cl:
            req_raw = bytearray(await br.readexactly(int(cl)))
            req_body = req_raw

        # --- en-têtes réécrits (on retire ce qui concerne le proxy, compression lisible)
        out = []
        for k, v in hdrs:
            kl = k.lower()
            if kl in ("proxy-connection", "proxy-authorization"):
                continue
            if kl == "accept-encoding":
                v = "gzip, deflate"
            out.append((k, v))
        req_head = f"{method} {path} {ver}\r\n" + "".join(f"{k}: {v}\r\n" for k, v in out) + "\r\n"

        ev = {"id": next(self._ids), "method": method, "url": url, "host": host, "secure": sch == "https",
              "req": req_head + decode_body(bytes(req_body[:CAPTURE]), hdrs)}
        sent_head = False
        try:
            # --- envoi (réutilise la connexion si possible, 1 nouvelle tentative si elle était morte)
            for attempt in (0, 1):
                up = holder["up"]
                reused = up is not None and up.key == (sch, host, port)
                if not reused:
                    if up:
                        up.close()
                    up = holder["up"] = Upstream(self, sch, host, port)
                    await up.open()
                try:
                    up.w.write(req_head.encode("latin-1") + bytes(req_raw))
                    await up.w.drain()
                    rhead = await up.r.readuntil(b"\r\n\r\n")
                    break
                except (asyncio.IncompleteReadError, ConnectionError):
                    up.close()
                    holder["up"] = None
                    if not reused or attempt:
                        raise
            ev["path"] = up.path

            # --- réponses informatives 1xx (ex. 103 Early Hints)
            while True:
                status = int(rhead.split(b" ", 2)[1])
                if 100 <= status < 200 and status != 101:
                    bw.write(rhead)
                    await bw.drain()
                    rhead = await up.r.readuntil(b"\r\n\r\n")
                    continue
                break
            rlines = rhead.decode("latin-1").split("\r\n")
            rh = parse_headers(rlines[1:])
            bw.write(rhead)
            await bw.drain()
            sent_head = True

            cap, total = bytearray(), 0

            async def fwd(d):
                nonlocal total
                total += len(d)
                bw.write(d)
                await bw.drain()

            def keep_cap(d):
                if len(cap) < CAPTURE:
                    cap.extend(d[:CAPTURE - len(cap)])

            if status == 101:                          # WebSocket : tunnel brut
                self._emit_exchange(ev, status, rlines, rh, b"", 0, t0)
                await run_pumps(self._copy(br, up.w), self._copy(up.r, bw))
                return False

            rte, rcl = hget(rh, "transfer-encoding"), hget(rh, "content-length")
            eof_body = False
            if method == "HEAD" or status in (204, 304):
                pass
            elif rte and "chunked" in rte.lower():
                await read_chunked(up.r, fwd, keep_cap)
            elif rcl is not None:
                left = int(rcl)
                while left > 0:
                    d = await up.r.read(min(CELL, left))
                    if not d:
                        raise ConnectionError("réponse tronquée")
                    left -= len(d)
                    keep_cap(d)
                    await fwd(d)
            else:
                eof_body = True
                while True:
                    d = await up.r.read(CELL)
                    if not d:
                        break
                    keep_cap(d)
                    await fwd(d)

            self._emit_exchange(ev, status, rlines, rh, bytes(cap), total, t0)
            if eof_body:
                return False
            if (hget(rh, "connection") or "").lower() == "close":
                up.close()
                holder["up"] = None
            return (hget(hdrs, "connection") or "").lower() != "close"

        except Exception as e:
            msg = f"{type(e).__name__}: {e}"
            ev.update(status=0, reason="ÉCHEC", ctype="", size=0, ms=round((time.time() - t0) * 1000),
                      resp_head="(aucune réponse)", resp_body=msg, path=ev.get("path", []))
            emit("exchange", f"{method} {url} -> ERREUR {msg}", **ev)
            if holder["up"]:
                holder["up"].close()
                holder["up"] = None
            if not sent_head:
                body = ERROR_PAGE.format(host=host, err=msg).encode()
                bw.write(b"HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/html; charset=utf-8\r\n"
                         b"Connection: close\r\nContent-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body)
                try:
                    await bw.drain()
                except Exception:
                    pass
            return False

    @staticmethod
    async def _copy(r, w):
        while True:
            d = await r.read(CELL)
            if not d:
                return
            w.write(d)
            await w.drain()

    def _emit_exchange(self, ev, status, rlines, rh, cap, total, t0):
        parts = rlines[0].split(" ", 2)
        ev.update(status=status, reason=parts[2] if len(parts) > 2 else "",
                  ctype=(hget(rh, "content-type") or "").split(";")[0],
                  size=total, ms=round((time.time() - t0) * 1000),
                  resp_head="\r\n".join(rlines).rstrip(), resp_body=decode_body(cap, rh))
        emit("exchange", f"{ev['method']} {ev['url']} -> {status}", **ev)


if __name__ == "__main__":
    n = OnionNetwork(8118)
    n.start()
    print("Réseau oignon lancé sur 127.0.0.1:8118 (Ctrl+C pour quitter)")
    try:
        while True:
            print(EVENTS.get()["msg"])
    except KeyboardInterrupt:
        pass
