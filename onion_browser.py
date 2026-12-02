"""
onion_browser.py - Navigateur "Onion Browser" (moteur Chromium via Qt WebEngine).

* Tout le trafic passe par le réseau en oignon (onion_core.py) : 3 relais, 3 couches de chiffrement.
* Panneau "Requêtes" : chaque requête capturée automatiquement, avec sa REQUEST et sa RESPONSE brutes.
* Panneau "Circuit" : le chemin Entry -> Middle -> Exit du site affiché, et ce que voit chaque relai.
* Vie privée : mode privé (rien sur le disque), trackers bloqués, cookies tiers refusés,
  WebRTC sans fuite d'IP, User-Agent et langue uniformes, bouton "Nouvelle identité".

Lancer :  py onion_browser.py      (Python 3.11+, pip install -r requirements.txt)
"""
import html
import os
import sys
import time

if sys.version_info < (3, 11):
    sys.exit("Python 3.11 ou plus récent est requis.")

import onion_core as oc

NET = oc.OnionNetwork()

# Les options Chromium doivent être fixées AVANT de charger Qt WebEngine
_flags = [
    f"--proxy-server=http://127.0.0.1:{NET.proxy_port}",   # tout passe par notre proxy oignon
    "--proxy-bypass-list=<-loopback>",                    # même localhost passe par le proxy
    f"--ignore-certificate-errors-spki-list={NET.ca.spki_hash}",  # accepte UNIQUEMENT notre clé locale
    "--disable-quic",                                     # pas d'UDP qui contournerait le proxy
    "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
    "--webrtc-ip-handling-policy=disable_non_proxied_udp",
    "--disable-features=DnsOverHttps",
]
os.environ["QTWEBENGINE_CHROMIUM_FLAGS"] = " ".join(_flags) + " " + os.environ.get("QTWEBENGINE_CHROMIUM_FLAGS", "")

from PyQt6.QtCore import Qt, QTimer, QUrl  # noqa: E402
from PyQt6.QtGui import QAction, QColor, QFont, QKeySequence  # noqa: E402
from PyQt6.QtWebEngineCore import (QWebEnginePage, QWebEngineProfile, QWebEngineSettings,  # noqa: E402
                                   QWebEngineUrlRequestInterceptor)
from PyQt6.QtWebEngineWidgets import QWebEngineView  # noqa: E402
from PyQt6.QtWidgets import (QApplication, QCheckBox, QHBoxLayout, QHeaderView, QLabel, QLineEdit,  # noqa: E402
                             QMainWindow, QPlainTextEdit, QPushButton, QSplitter, QTableWidget,
                             QTableWidgetItem, QTabWidget, QToolButton, QVBoxLayout, QWidget,
                             QAbstractItemView)

UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36"
SEARCH = "https://duckduckgo.com/?q="

TRACKERS = {
    "doubleclick.net", "google-analytics.com", "googletagmanager.com", "googletagservices.com",
    "googlesyndication.com", "googleadservices.com", "adservice.google.com", "connect.facebook.net",
    "facebook.net", "scorecardresearch.com", "hotjar.com", "hotjar.io", "amazon-adsystem.com",
    "criteo.com", "criteo.net", "taboola.com", "outbrain.com", "adnxs.com", "rubiconproject.com",
    "pubmatic.com", "quantserve.com", "bat.bing.com", "analytics.tiktok.com", "ads-twitter.com",
    "analytics.twitter.com", "clarity.ms", "mixpanel.com", "segment.io", "segment.com",
    "newrelic.com", "nr-data.net", "yandex.ru/metrika", "mc.yandex.ru", "adsrvr.org", "moatads.com",
    "casalemedia.com", "openx.net", "smartadserver.com", "teads.tv", "branch.io", "fullstory.com",
}

HOME = """<!doctype html><html><head><meta charset="utf-8"><title>Onion Browser</title><style>
body{margin:0;height:100vh;display:flex;flex-direction:column;align-items:center;justify-content:center;
background:radial-gradient(circle at 50% 30%,#3b2a5c,#141222);color:#eee;font-family:Segoe UI,sans-serif}
h1{font-size:46px;margin:0}p{color:#bbb;max-width:640px;text-align:center;line-height:1.5}
form{display:flex;gap:8px;margin:24px 0}input{width:460px;padding:13px 18px;border-radius:24px;border:0;font-size:16px}
button{padding:13px 22px;border-radius:24px;border:0;background:#7d4cdb;color:#fff;font-size:16px;cursor:pointer}
.c{display:flex;gap:10px;align-items:center;margin-top:20px;font-size:14px}
.n{padding:8px 14px;border-radius:8px;background:#2a2540;border:1px solid #6b55a8}
</style></head><body>
<h1>&#129477; Onion Browser</h1>
<p>Chaque page passe par 3 relais. Chaque relai ne retire qu'une couche de chiffrement :
aucun ne connaît à la fois <b>qui tu es</b> et <b>où tu vas</b>.</p>
<form action="https://duckduckgo.com/" method="get"><input name="q" placeholder="Rechercher avec DuckDuckGo ou taper une adresse" autofocus>
<button>Rechercher</button></form>
<div class="c"><span class="n">Toi</span>&#10140;<span class="n">Entry</span>&#10140;<span class="n">Middle</span>
&#10140;<span class="n">Exit</span>&#10140;<span class="n">Site</span></div>
<p style="font-size:13px;margin-top:30px">Ouvre le panneau <b>Requêtes</b> (F12) pour voir chaque Request / Response.</p>
</body></html>"""


def human(n):
    for u in ("o", "Ko", "Mo", "Go"):
        if n < 1024:
            return f"{n:.0f} {u}" if u == "o" else f"{n:.1f} {u}"
        n /= 1024
    return f"{n:.1f} To"


# =========================================================================== bloqueur de trackers
class Interceptor(QWebEngineUrlRequestInterceptor):
    def interceptRequest(self, info):
        url = info.requestUrl()
        host = url.host().lower()
        if any(host == d or host.endswith("." + d) for d in TRACKERS):
            info.block(True)
            oc.emit("blocked", f"Tracker bloqué : {host}", url=url.toString(), host=host)


# =========================================================================== page / onglet
class Page(QWebEnginePage):
    def __init__(self, profile, win):
        super().__init__(profile, win)
        self.win = win
        self.certificateError.connect(self.on_cert_error)
        self.fullScreenRequested.connect(self.on_fullscreen)

    def on_cert_error(self, err):
        # On n'accepte QUE les certificats signés par notre autorité locale (le vrai site est vérifié par le proxy)
        chain = err.certificateChain()
        if chain and NET.ca.is_ours(bytes(chain[0].toDer())):
            err.acceptCertificate()
        else:
            err.rejectCertificate()

    def on_fullscreen(self, req):
        req.accept()
        self.win.showFullScreen() if req.toggleOn() else self.win.showNormal()

    def createWindow(self, _type):
        return self.win.new_tab(None).page()


# =========================================================================== panneau Requêtes
class RequestsPanel(QWidget):
    COLS = ["#", "Méthode", "Statut", "Hôte", "Chemin", "Type", "Taille", "Temps", "Circuit", "Chiffré"]

    def __init__(self):
        super().__init__()
        self.items = []
        lay = QVBoxLayout(self)
        lay.setContentsMargins(4, 4, 4, 4)
        bar = QHBoxLayout()
        self.filter = QLineEdit(placeholderText="Filtrer (hôte, URL, méthode, statut)…")
        self.filter.textChanged.connect(self.apply_filter)
        self.hide_static = QCheckBox("Masquer images / css / polices")
        self.hide_static.toggled.connect(self.apply_filter)
        clear = QPushButton("Effacer")
        clear.clicked.connect(self.clear)
        self.count = QLabel("0 requête")
        bar.addWidget(self.filter, 1)
        bar.addWidget(self.hide_static)
        bar.addWidget(clear)
        bar.addWidget(self.count)
        lay.addLayout(bar)

        split = QSplitter(Qt.Orientation.Horizontal)
        self.table = QTableWidget(0, len(self.COLS))
        self.table.setHorizontalHeaderLabels(self.COLS)
        self.table.verticalHeader().hide()
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setWordWrap(False)
        h = self.table.horizontalHeader()
        h.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        h.setStretchLastSection(False)
        for i, w in enumerate([40, 60, 55, 150, 220, 110, 70, 60, 210, 60]):
            self.table.setColumnWidth(i, w)
        self.table.itemSelectionChanged.connect(self.show_selected)
        split.addWidget(self.table)

        mono = QFont("Consolas")
        mono.setStyleHint(QFont.StyleHint.Monospace)
        mono.setPointSize(9)
        detail = QSplitter(Qt.Orientation.Horizontal)
        self.req = QPlainTextEdit(readOnly=True)
        self.resp = QPlainTextEdit(readOnly=True)
        for title, box in (("REQUEST  (navigateur → site)", self.req), ("RESPONSE  (site → navigateur)", self.resp)):
            w = QWidget()
            v = QVBoxLayout(w)
            v.setContentsMargins(0, 0, 0, 0)
            lab = QLabel(f"<b>{title}</b>")
            lab.setStyleSheet("padding:4px;background:#2a2540;color:#e6dcff")
            box.setFont(mono)
            box.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
            v.addWidget(lab)
            v.addWidget(box)
            detail.addWidget(w)
        split.addWidget(detail)
        split.setSizes([620, 760])
        lay.addWidget(split, 1)
        self.req.setPlainText("Navigue sur un site, puis clique sur une ligne pour voir sa Request et sa Response.")

    def clear(self):
        self.items.clear()
        self.table.setRowCount(0)
        self.req.clear()
        self.resp.clear()
        self.count.setText("0 requête")

    def add(self, ev):
        if len(self.items) >= 3000:
            self.items.pop(0)
            self.table.removeRow(0)
        sb = self.table.verticalScrollBar()
        at_bottom = sb.value() >= sb.maximum() - 4
        self.items.append(ev)
        row = self.table.rowCount()
        self.table.insertRow(row)
        if ev["kind"] == "blocked":
            vals = ["–", "–", "BLOQUÉ", ev["host"], ev["url"], "tracker", "0", "–", "jamais envoyé", "–"]
        else:
            from urllib.parse import urlparse
            u = urlparse(ev["url"])
            path = (u.path or "/") + ("?" + u.query if u.query else "")
            vals = [str(ev["id"]), ev["method"], str(ev["status"] or "ERR"), ev["host"], path,
                    ev.get("ctype", ""), human(ev.get("size", 0)), f"{ev.get('ms', 0)} ms",
                    " → ".join(ev.get("path") or []), "HTTPS" if ev["secure"] else "non"]
        for c, v in enumerate(vals):
            it = QTableWidgetItem(v)
            it.setToolTip(ev.get("url", v) if c == 4 else v)
            self.table.setItem(row, c, it)
        st = ev.get("status", 0)
        color = ("#d9534f" if ev["kind"] == "blocked" or not st or st >= 400 else
                 "#e0a030" if st >= 300 else "#3cb371")
        self.table.item(row, 2).setForeground(QColor(color))
        if ev["kind"] == "blocked":
            for c in range(len(vals)):
                self.table.item(row, c).setForeground(QColor("#d9534f"))
        elif not ev["secure"]:
            self.table.item(row, 9).setForeground(QColor("#e0a030"))
        self.table.setRowHidden(row, not self.match(ev))
        if at_bottom:
            self.table.scrollToBottom()
        self.count.setText(f"{len(self.items)} requêtes")

    def match(self, ev):
        if self.hide_static.isChecked() and ev["kind"] == "exchange":
            ct = ev.get("ctype", "")
            if ct.startswith(("image/", "font/")) or ct in ("text/css", "application/font-woff2"):
                return False
        f = self.filter.text().strip().lower()
        if not f:
            return True
        hay = f"{ev.get('method', '')} {ev.get('url', '')} {ev.get('status', '')} {ev.get('host', '')}".lower()
        return f in hay

    def apply_filter(self):
        for i, ev in enumerate(self.items):
            self.table.setRowHidden(i, not self.match(ev))

    def show_selected(self):
        rows = self.table.selectionModel().selectedRows()
        if not rows:
            return
        ev = self.items[rows[0].row()]
        if ev["kind"] == "blocked":
            self.req.setPlainText(f"GET {ev['url']}\n\nCette requête a été BLOQUÉE dans le navigateur avant\n"
                                  f"de partir : '{ev['host']}' est un domaine de pistage connu.\n"
                                  f"Elle n'a jamais touché le réseau.")
            self.resp.setPlainText("(aucune réponse : requête bloquée)")
            return
        circuit = " → ".join(["TOI"] + (ev.get("path") or []) + [ev["host"]])
        note = ("chiffré de bout en bout (HTTPS) : l'Exit ne voit que du TLS chiffré" if ev["secure"] else
                "HTTP NON chiffré : le relai Exit peut lire cette requête !")
        self.req.setPlainText(f"# {ev['url']}\n# Circuit : {circuit}\n# {note}\n\n{ev['req']}")
        self.resp.setPlainText(f"# {ev['status']} {ev.get('reason', '')} — {human(ev.get('size', 0))} "
                               f"en {ev.get('ms', 0)} ms\n\n{ev['resp_head']}\n\n{ev['resp_body']}")


# =========================================================================== panneau Circuit
class CircuitPanel(QWidget):
    def __init__(self):
        super().__init__()
        self.by_host = {}
        lay = QVBoxLayout(self)
        self.view = QLabel()
        self.view.setTextFormat(Qt.TextFormat.RichText)
        self.view.setWordWrap(True)
        self.view.setAlignment(Qt.AlignmentFlag.AlignTop)
        lay.addWidget(self.view, 1)
        self.show_for(None)

    def note(self, ev):
        self.by_host[ev["host"]] = ev["path"]

    def show_for(self, host):
        path = self.by_host.get(host)
        if not path:
            self.view.setText("<h3>Circuit</h3><p>Ouvre un site : son circuit Entry → Middle → Exit apparaîtra ici.</p>")
            return
        box = ("<td style='padding:10px 14px;background:#2a2540;border:1px solid #7d4cdb;"
               "color:#fff;font-weight:bold'>{}</td>")
        arrow = "<td style='padding:0 8px;font-size:18px'>➜</td>"
        cells = [box.format("TOI")] + [box.format(p) for p in path] + [box.format(html.escape(host))]
        chain = arrow.join(cells)
        rows = [
            ("Entry", path[0], "ton adresse IP", "la destination (elle est encore chiffrée 2 fois)"),
            ("Middle", path[1], "seulement Entry et Exit", "ni ton IP, ni la destination"),
            ("Exit", path[2], f"la destination : {html.escape(host)}", "ton IP (il ne voit que Middle)"),
            ("Site", html.escape(host), "l'IP du relai Exit", "ton IP réelle"),
        ]
        table = "".join(f"<tr><td><b>{a}</b></td><td>{b}</td><td style='color:#3cb371'>{c}</td>"
                        f"<td style='color:#d9534f'>{d}</td></tr>" for a, b, c, d in rows)
        self.view.setText(
            f"<h3>Circuit utilisé pour {html.escape(host)}</h3><table><tr>{chain}</tr></table><br>"
            "<table cellpadding=6 style='border-collapse:collapse'>"
            "<tr><th align=left>Rôle</th><th align=left>Relai</th><th align=left>Ce qu'il voit</th>"
            f"<th align=left>Ce qu'il NE voit PAS</th></tr>{table}</table>"
            "<p>Chiffrement : X25519 (échange de clés) + AES-256-GCM, 3 couches. "
            "Chaque nouvelle connexion choisit un nouveau chemin au hasard.</p>")


# =========================================================================== fenêtre principale
class Browser(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Onion Browser")
        self.resize(1400, 900)
        self.blocked = 0
        self.requests = 0

        self.profile = QWebEngineProfile(self)                # sans nom = navigation privée (rien sur le disque)
        self.profile.setHttpUserAgent(UA)                    # empreinte identique pour tous
        self.profile.setHttpAcceptLanguage("en-US,en;q=0.5")
        self.profile.setPersistentCookiesPolicy(QWebEngineProfile.PersistentCookiesPolicy.NoPersistentCookies)
        self.interceptor = Interceptor()
        self.profile.setUrlRequestInterceptor(self.interceptor)
        self.profile.cookieStore().setCookieFilter(lambda req: not req.thirdParty)   # pas de cookies tiers
        self.profile.downloadRequested.connect(self.on_download)
        s = self.profile.settings()
        A = QWebEngineSettings.WebAttribute
        s.setAttribute(A.WebRTCPublicInterfacesOnly, True)
        s.setAttribute(A.DnsPrefetchEnabled, False)
        s.setAttribute(A.FullScreenSupportEnabled, True)

        # --- barre d'outils
        tb = self.addToolBar("nav")
        tb.setMovable(False)

        def act(text, tip, fn, key=None):
            a = QAction(text, self)
            a.setToolTip(tip)
            a.triggered.connect(fn)
            if key:
                a.setShortcut(QKeySequence(key))
            tb.addAction(a)
            return a

        act("◀", "Précédent (Alt+Gauche)", lambda: self.view().back(), "Alt+Left")
        act("▶", "Suivant (Alt+Droite)", lambda: self.view().forward(), "Alt+Right")
        act("⟳", "Recharger (F5)", lambda: self.view().reload(), "F5")
        act("⌂", "Accueil", lambda: self.load_home(self.view()))
        self.lock = QLabel("  ")
        tb.addWidget(self.lock)
        self.url = QLineEdit()
        self.url.setPlaceholderText("Adresse ou recherche")
        self.url.returnPressed.connect(self.navigate)
        tb.addWidget(self.url)
        act("＋", "Nouvel onglet (Ctrl+T)", lambda: self.new_tab(None), "Ctrl+T")
        act("🧅 Nouvelle identité", "Ferme tout, efface cookies/cache, nouveaux circuits", self.new_identity)
        self.safest = QCheckBox("Sécurité max (JS désactivé)")
        self.safest.toggled.connect(self.toggle_js)
        tb.addWidget(self.safest)
        act("Requêtes (F12)", "Afficher / masquer le panneau Request / Response", self.toggle_panel, "F12")

        sc = QAction(self)
        sc.setShortcut(QKeySequence("Ctrl+W"))
        sc.triggered.connect(lambda: self.close_tab(self.tabs.currentIndex()))
        self.addAction(sc)
        sc2 = QAction(self)
        sc2.setShortcut(QKeySequence("Ctrl+L"))
        sc2.triggered.connect(lambda: (self.url.setFocus(), self.url.selectAll()))
        self.addAction(sc2)

        # --- onglets + panneau du bas
        self.tabs = QTabWidget(documentMode=True, tabsClosable=True, movable=True)
        self.tabs.tabCloseRequested.connect(self.close_tab)
        self.tabs.currentChanged.connect(self.on_tab_changed)
        plus = QToolButton(text="+")
        plus.clicked.connect(lambda: self.new_tab(None))
        self.tabs.setCornerWidget(plus)

        self.panel = QTabWidget()
        self.reqs = RequestsPanel()
        self.circ = CircuitPanel()
        self.log = QPlainTextEdit(readOnly=True)
        self.log.setMaximumBlockCount(5000)
        mono = QFont("Consolas")
        mono.setStyleHint(QFont.StyleHint.Monospace)
        mono.setPointSize(9)
        self.log.setFont(mono)
        self.panel.addTab(self.reqs, "Requêtes  (Request / Response)")
        self.panel.addTab(self.circ, "Circuit")
        self.panel.addTab(self.log, "Journal des relais")

        split = QSplitter(Qt.Orientation.Vertical)
        split.addWidget(self.tabs)
        split.addWidget(self.panel)
        split.setSizes([520, 380])
        self.setCentralWidget(split)

        self.stat = QLabel()
        self.statusBar().addPermanentWidget(self.stat)

        self.timer = QTimer(self)
        self.timer.timeout.connect(self.poll)
        self.timer.start(100)
        self.new_tab(None)

    # ---- onglets
    def view(self):
        return self.tabs.currentWidget()

    def load_home(self, v):
        v.setHtml(HOME, QUrl("about:blank"))

    def new_tab(self, url):
        v = QWebEngineView()
        v.setPage(Page(self.profile, self))
        i = self.tabs.addTab(v, "Nouvel onglet")
        self.tabs.setCurrentIndex(i)
        v.titleChanged.connect(lambda t, v=v: self.tabs.setTabText(self.tabs.indexOf(v), (t or "…")[:24]))
        v.iconChanged.connect(lambda ic, v=v: self.tabs.setTabIcon(self.tabs.indexOf(v), ic))
        v.urlChanged.connect(lambda u, v=v: self.on_url(v, u))
        v.loadProgress.connect(lambda p, v=v: v is self.view() and self.statusBar().showMessage(
            f"Chargement via le circuit… {p}%" if p < 100 else "Terminé", 2000))
        if url:
            v.load(QUrl(url))
        else:
            self.load_home(v)
        return v

    def close_tab(self, i):
        if self.tabs.count() <= 1:
            self.load_home(self.view())
            return
        w = self.tabs.widget(i)
        self.tabs.removeTab(i)
        w.deleteLater()

    def on_tab_changed(self, _):
        v = self.view()
        if v:
            self.on_url(v, v.url())

    def on_url(self, v, u):
        if v is not self.view():
            return
        s = u.toString()
        self.url.setText("" if s in ("about:blank", "") else s)
        self.url.setCursorPosition(0)
        if u.scheme() == "https":
            self.lock.setText(" 🔒 ")
            self.lock.setToolTip("HTTPS : chiffré de bout en bout, l'Exit ne lit rien")
        elif u.scheme() == "http":
            self.lock.setText(" ⚠️ ")
            self.lock.setToolTip("HTTP non chiffré : le relai Exit peut lire la page")
        else:
            self.lock.setText(" 🧅 ")
            self.lock.setToolTip("")
        self.circ.show_for(u.host() or None)

    def navigate(self):
        t = self.url.text().strip()
        if not t:
            return
        if "://" in t:
            url = t
        elif " " in t or ("." not in t and not t.startswith("localhost")):
            url = SEARCH + QUrl.toPercentEncoding(t).data().decode()
        else:
            url = "https://" + t
        self.view().load(QUrl(url))
        self.view().setFocus()

    # ---- actions
    def toggle_panel(self):
        self.panel.setVisible(not self.panel.isVisible())

    def toggle_js(self, on):
        self.profile.settings().setAttribute(QWebEngineSettings.WebAttribute.JavascriptEnabled, not on)
        self.view().reload()

    def new_identity(self):
        while self.tabs.count() > 1:
            self.close_tab(self.tabs.count() - 1)
        self.profile.cookieStore().deleteAllCookies()
        self.profile.clearHttpCache()
        self.profile.clearAllVisitedLinks()
        NET.new_identity()
        self.circ.by_host.clear()
        self.load_home(self.view())

    def on_download(self, d):
        folder = os.path.join(os.path.expanduser("~"), "Downloads")
        os.makedirs(folder, exist_ok=True)
        d.setDownloadDirectory(folder)
        d.accept()
        self.statusBar().showMessage(f"Téléchargement (via le circuit) : {d.downloadFileName()} → {folder}", 6000)

    def closeEvent(self, e):
        # Les pages doivent être détruites avant le profil
        while self.tabs.count():
            w = self.tabs.widget(0)
            self.tabs.removeTab(0)
            w.page().deleteLater()
            w.deleteLater()
        super().closeEvent(e)

    # ---- événements du réseau
    def poll(self):
        n = 0
        while not oc.EVENTS.empty() and n < 400:
            ev = oc.EVENTS.get()
            n += 1
            k = ev["kind"]
            if k in ("exchange", "blocked"):
                self.reqs.add(ev)
                if k == "blocked":
                    self.blocked += 1
                    self.log.appendPlainText(f"{time.strftime('%H:%M:%S')}  ⛔ {ev['msg']}")
                else:
                    self.requests += 1
            else:
                if k == "circuit":
                    self.circ.note(ev)
                    v = self.view()
                    if v and v.url().host() == ev["host"]:
                        self.circ.show_for(ev["host"])
                icon = {"circuit": "🧅", "relay": "  ", "error": "❌", "info": "ℹ️"}.get(k, "")
                self.log.appendPlainText(f"{time.strftime('%H:%M:%S', time.localtime(ev['t']))}  {icon} {ev['msg']}")
        self.stat.setText(f"🧅 Circuits : {NET.circuits}   |   Requêtes : {self.requests}   |   "
                          f"↑ {human(NET.bytes_up)}  ↓ {human(NET.bytes_down)}   |   "
                          f"Trackers bloqués : {self.blocked}  ")


STYLE = """
QMainWindow,QWidget{background:#1d1b2c;color:#e8e6f0}
QToolBar{background:#252238;border:0;padding:4px;spacing:4px}
QToolBar QToolButton{padding:5px 9px;border-radius:6px;color:#e8e6f0}
QToolBar QToolButton:hover{background:#3a3558}
QLineEdit{background:#2f2b45;border:1px solid #4a4370;border-radius:14px;padding:6px 12px;color:#fff}
QTabBar::tab{background:#252238;padding:7px 14px;border-top-left-radius:6px;border-top-right-radius:6px;margin-right:2px}
QTabBar::tab:selected{background:#3a3558}
QTableWidget{background:#16141f;gridline-color:#2a2540;selection-background-color:#4b3d7a}
QHeaderView::section{background:#2a2540;color:#cfc6ee;padding:4px;border:0}
QPlainTextEdit{background:#16141f;color:#dcd6f0;border:0}
QPushButton{background:#3a3558;border-radius:6px;padding:5px 12px}
QStatusBar{background:#252238}
"""


def main():
    NET.start()
    app = QApplication(sys.argv)
    app.setApplicationName("Onion Browser")
    app.setStyleSheet(STYLE)
    w = Browser()
    w.show()
    if len(sys.argv) > 1:
        w.view().load(QUrl(sys.argv[1]))
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
