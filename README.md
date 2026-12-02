# 🧅 Onion Browser — navigateur à routage en oignon (inspiré de Tor)

## Lancer (Windows)
1. Installer **Python 3.11 ou plus** depuis python.org, en cochant « Add Python to PATH ».
2. Double-cliquer sur **LANCER.bat**. La première fois, il installe PyQt6, PyQt6-WebEngine et cryptography.
3. Sinon, en ligne de commande, dans le dossier du projet : `py -m pip install -r requirements.txt` puis `py onion_browser.py`.

## Les fichiers
| Fichier | Rôle |
|---|---|
| `onion_core.py` | Réseau en oignon : 9 relais, circuits, chiffrement en 3 couches, proxy local qui capture Request/Response |
| `onion_browser.py` | Navigateur (moteur Chromium via Qt WebEngine), onglets, panneaux Requêtes / Circuit / Journal |

## Architecture
```
Navigateur Chromium ──► Proxy local ──► [Entry] ──► [Middle] ──► [Exit] ──► Site web
 (onglets, UI)          (capture        3 couches    2 couches    1 couche
                        Request/Resp)   de chiffr.
```

### 1. Construction d'un circuit
- Le client choisit au hasard un relai **Entry**, un **Middle** et un **Exit** (parmi 3 de chaque).
- Pour chaque relai, il génère une clé **X25519** éphémère. Il fait un échange de clés Diffie-Hellman avec la clé publique du relai, puis dérive 2 clés **AES-256-GCM** avec HKDF : une pour l'aller, une pour le retour.
- Il construit l'oignon **de l'intérieur vers l'extérieur** :
  - la couche Exit contient « connecte-toi à site:443 » ;
  - la couche Middle contient « envoie ceci au relai Exit » ;
  - la couche Entry contient « envoie ceci au relai Middle ».

### 2. Transport des données
- **Aller :** chaque cellule (16 Ko max) est chiffrée 3 fois. Chaque relai retire **une seule** couche avec sa clé.
- **Retour :** chaque relai **ajoute** sa couche, puis le client retire les 3 couches.
- AES-GCM vérifie aussi l'intégrité : une cellule modifiée est rejetée.

### 3. Qui voit quoi (le cœur de l'anonymat)
| | Voit | Ne voit pas |
|---|---|---|
| Entry | ton IP | la destination |
| Middle | Entry et Exit | ton IP, la destination |
| Exit | la destination | ton IP |
| Site | l'IP de l'Exit | ton IP |

Aucun relai ne peut à la fois savoir **qui** tu es et **où** tu vas.

### 4. HTTPS et affichage Request / Response
- Le TLS vers le vrai site part de **ton PC** (le proxy local) et traverse le circuit. L'Exit ne voit donc que du chiffré, comme dans Tor.
- Pour afficher le contenu des requêtes HTTPS, le proxy local ouvre la connexion TLS du navigateur avec une **autorité de certification locale**. Elle est recréée à chaque lancement et reconnue uniquement par ce navigateur (même principe que Fiddler ou mitmproxy).
- Le proxy **vérifie ensuite le vrai certificat du site**. Un faux certificat est refusé avec une page d'erreur 502.
- Pour chaque requête, le panneau affiche la méthode, le statut, le type, la taille, le temps, le **circuit utilisé**, la **Request brute** (en-têtes et body) et la **Response brute** (en-têtes et body décompressé).

### 5. Protections de la vie privée
- **Navigation privée :** aucun cookie, cache ni historique écrit sur le disque.
- **Blocage des trackers :** Google Analytics, DoubleClick, Facebook Pixel, Hotjar, etc. sont bloqués avant même de partir. Ils apparaissent en rouge « BLOQUÉ » dans le panneau.
- **Cookies tiers** refusés.
- **WebRTC :** pas de fuite d'IP. QUIC (UDP) est désactivé, donc tout passe par le circuit.
- **DNS :** le nom de domaine est résolu par l'Exit, pas par ton PC, donc pas de fuite DNS.
- **Empreinte uniforme :** User-Agent et langue identiques pour tous.
- **Nouvelle identité :** ferme tout, efface cookies et cache, et coupe toutes les connexions pour construire de nouveaux circuits.
- **Sécurité max :** désactive JavaScript, comme le niveau « Safest » de Tor Browser.
- **Indicateur dans la barre d'adresse :** 🔒 pour HTTPS (bout en bout), ⚠️ pour HTTP (l'Exit peut lire la page).

## Script de démonstration (5 min)
1. Lancer l'application. L'accueil montre le schéma Toi → Entry → Middle → Exit → Site.
2. Ouvrir un site (par exemple `wikipedia.org`) et ouvrir le panneau **Requêtes**.
3. Cliquer sur la première ligne, la page HTML : montrer la **Request** à gauche et la **Response** à droite.
4. Montrer une ligne rouge **BLOQUÉ** : un tracker qui n'a jamais quitté le PC.
5. Onglet **Circuit** : le chemin utilisé et le tableau « ce que voit / ne voit pas chaque relai ».
6. Onglet **Journal des relais** : chaque relai écrit ce qu'il voit. Entry voit l'IP mais pas la destination, Exit l'inverse.
7. Cliquer **Nouvelle identité**, recharger : le circuit change.
8. Faire une recherche en **HTTP** et montrer l'avertissement ⚠️ : sans HTTPS, l'Exit peut lire le contenu.

## Limites (à dire soi-même au professeur)
- Les 9 relais tournent **sur la même machine**. C'est une démonstration fonctionnelle du protocole, pas un anonymat réel. Dans un vrai déploiement, chaque relai serait un serveur appartenant à une personne différente, dans un pays différent. Le code des relais le permet déjà, car il communique en TCP.
- Tor a en plus des autorités d'annuaire, plus de 7000 relais bénévoles, des gardes d'entrée fixes, du rembourrage de trafic, des services `.onion` et une isolation des circuits par site.
- Le moteur est Chromium (Qt WebEngine). Tor Browser utilise Firefox ESR avec de nombreux correctifs anti-empreinte.
