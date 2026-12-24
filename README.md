```
 ███╗   ██╗███████╗██████╗ ███████╗ ██████╗██╗  ██╗
 ████╗  ██║██╔════╝██╔══██╗██╔════╝██╔════╝██║ ██╔╝
 ██╔██╗ ██║███████╗██║  ██║█████╗  ██║     █████╔╝
 ██║╚██╗██║╚════██║██║  ██║██╔══╝  ██║     ██╔═██╗
 ██║ ╚████║███████║██████╔╝███████╗╚██████╗██║  ██╗
 ╚═╝  ╚═══╝╚══════╝╚═════╝ ╚══════╝ ╚═════╝╚═╝  ╚═╝
   a pocket pentest deck on a Nintendo Switch V1
   L4T Ubuntu · aarch64 · Tauri 2 · internal BCM4356 Wi‑Fi

        ╓────────────────────────────────────────────────╖
        ║        .  .                                     ║
        ║      _|__|_      in homage to the               ║
        ║     (  ..  )     CHAOS  COMPUTER  CLUB          ║
        ║      )    (                                     ║
        ║     (______)   »Öffentliche Daten nützen,       ║
        ║    ==[ CCC ]==    private Daten schützen.«       ║
        ╙────────────────────────────────────────────────╜
   Not affiliated with, nor endorsed by, the CCC — a tip of the hat only.
```

> **EN** · [English](#english) — **DE** · [Deutsch](#deutsch) — **FR** · [Français](#français)

---

## English

### What this is
**NSDeck** turns a **Nintendo Switch V1** motherboard running **L4T Ubuntu**
(aarch64) into a small, handheld **security‑research deck**. It is a **Tauri 2**
application (Rust backend + a static HTML/JS frontend, no bundler) that runs on the
board's own screen, and it ships with the project's **proven Wi‑Fi tooling** for the
**internal** Broadcom/Cypress **BCM4356** chip: **monitor mode and raw 802.11 frame
injection**, via a community nexmon port.

### Status
A working app, not a skeleton — all of it exercised on the real board.
- **Wi‑Fi**: live scan; monitor mode + **capture *and* raw 802.11 injection**,
  proven on real hardware (injection radiation **confirmed by an external
  sniffer**); PMF/802.11w awareness; WPA 4‑way handshake detection; passive
  PMKID/EAPOL capture with **crack‑handoff export** to hashcat `-m 22000`;
  passive probe‑request harvesting (devices + their preferred‑network list);
  passive WPS detection (`wash`); an MVP **rogue AP** (open/WPA2, alternate
  mode — exclusive with monitor mode, no captive portal or Evil‑Twin yet).
- **Bluetooth/BLE**: scan, HCI capture, GATT explorer (connect, enumerate,
  read/write/subscribe), BLE advertising spoof, raw LMP injection. BD_ADDR
  spoofing is implemented but **measured inoperative** on this BCM4356A3 (the
  address appears OTP/NVRAM‑locked) — documented, not removed.
- **Sensors**: the board's own IMU (calibration, orientation), Joy‑Con rumble.
- See [`docs/mode-moniteur-nexmon.md`](docs/mode-moniteur-nexmon.md),
  [`docs/manuel-nsdeck.html`](docs/manuel-nsdeck.html) (user manual, FR) and
  [`tools/nexmon-monitor/`](tools/nexmon-monitor/).

### Layout
- `ui/` — static frontend (Horizon‑style UI), no bundler.
- `src-tauri/` — the Rust crate: `src/main.rs` registers commands; each
  feature lives in its own module (`wifi.rs`, `capture.rs`, `handshake.rs`,
  `crackexport.rs`, `probes.rs`, `wps.rs`, `rogue_ap.rs`, `bt.rs`, `gatt.rs`,
  `btdecode.rs`, `inject.rs`, …).
- `deploy/sudoers` — the exact `NOPASSWD` rules the app needs (no broader
  root access than that); install to `/etc/sudoers.d/`.
- `tools/nexmon-monitor/` — a **git submodule** → the
  [NS‑Nexmon](https://github.com/Nof4t3/NS-Nexmon) project: the Wi‑Fi
  monitor/injection tooling and the nexmon **patch sources** for firmware
  `7.35.252.108` (see its `patch/PORT-NOTES.md`). Clone with `--recursive`.
- Bluetooth/BLE monitoring + injection (`nsdeck-btmon`, `bt.rs`'s companion
  binary) lives in a separate project, not yet public; the Rust/UI code here
  is complete, but that helper binary isn't bundled.
- `docs/` — the monitor‑mode write‑up and the (French) user manual.

### Build & run (on the board)
```sh
# aarch64, on the Switch board itself
CARGO_TARGET_DIR=$HOME/nsdeck-target cargo build --release
setsid env DISPLAY=:0 XAUTHORITY=$HOME/.Xauthority WEBKIT_DISABLE_COMPOSITING_MODE=1 \
  $HOME/nsdeck-target/release/nsdeck >> $HOME/nsdeck.log 2>&1 < /dev/null &
```
The release binary embeds the frontend (Tauri 2). Keep the build dir outside the
repo to avoid exFAT AppleDouble `._*` files.

### Ethics & license
For **authorized** security research, education and interoperability on **your own**
hardware and networks only. The Wi‑Fi tooling is derived from
[nexmon](https://github.com/seemoo-lab/nexmon) and is **GPLv3** (see `LICENSE`); the
proprietary firmware binary is **not** included — build it yourself from your own
device.

---

## Deutsch

### Worum es geht
**NSDeck** macht aus einem **Nintendo‑Switch‑V1**‑Mainboard unter **L4T Ubuntu**
(aarch64) ein kleines, handliches **Deck für Sicherheitsforschung**. Es ist eine
**Tauri‑2**‑Anwendung (Rust‑Backend + statisches HTML/JS‑Frontend, ohne Bundler),
die auf dem Bildschirm des Boards läuft, und bringt das **nachgewiesene
WLAN‑Werkzeug** des Projekts für den **internen** Broadcom/Cypress‑**BCM4356**‑Chip
mit: **Monitor‑Modus und rohe 802.11‑Frame‑Injection** über einen Community‑nexmon‑Port.

### Status
Eine funktionierende App, kein Skelett mehr — alles davon auf dem echten Board erprobt.
- **WLAN**: Live‑Scan; Monitor‑Modus + **Mitschnitt *und* rohe 802.11‑Injection**,
  auf echter Hardware nachgewiesen (Abstrahlung der Injection **durch einen
  externen Sniffer bestätigt**); PMF/802.11w‑Erkennung; Erkennung des
  WPA‑4‑Way‑Handshakes; passiver PMKID/EAPOL‑Mitschnitt mit **Crack‑Handoff‑
  Export** nach hashcat `-m 22000`; passives Sammeln von Probe‑Requests
  (Geräte + ihre bevorzugten Netzwerke); passive WPS‑Erkennung (`wash`); ein
  MVP‑**Rogue‑AP** (offen/WPA2, alternierender Modus — exklusiv zum
  Monitor‑Modus, noch ohne Captive Portal oder Evil‑Twin).
- **Bluetooth/BLE**: Scan, HCI‑Mitschnitt, GATT‑Explorer (verbinden,
  aufzählen, lesen/schreiben/abonnieren), BLE‑Advertising‑Spoof, rohe
  LMP‑Injection. BD_ADDR‑Spoofing ist implementiert, aber auf diesem
  BCM4356A3 **nachweislich wirkungslos** (Adresse vermutlich OTP/NVRAM‑fest)
  — dokumentiert, nicht entfernt.
- **Sensoren**: die IMU des Boards (Kalibrierung, Orientierung), Joy‑Con‑Rumble.
- Siehe [`docs/mode-moniteur-nexmon.md`](docs/mode-moniteur-nexmon.md),
  [`docs/manuel-nsdeck.html`](docs/manuel-nsdeck.html) (Benutzerhandbuch, FR)
  und [`tools/nexmon-monitor/`](tools/nexmon-monitor/).

### Aufbau
- `ui/` — statisches Frontend (Horizon‑Stil), kein Bundler.
- `src-tauri/` — die Rust‑Crate: `src/main.rs` registriert Befehle; jedes
  Feature lebt in seinem eigenen Modul (`wifi.rs`, `capture.rs`,
  `handshake.rs`, `crackexport.rs`, `probes.rs`, `wps.rs`, `rogue_ap.rs`,
  `bt.rs`, `gatt.rs`, `btdecode.rs`, `inject.rs`, …).
- `deploy/sudoers` — genau die `NOPASSWD`‑Regeln, die die App braucht (kein
  weiterer Root‑Zugriff); installieren unter `/etc/sudoers.d/`.
- `tools/nexmon-monitor/` — ein **git‑Submodul** → das
  [NS‑Nexmon](https://github.com/Nof4t3/NS-Nexmon)‑Projekt: das WLAN‑Werkzeug und
  die nexmon‑**Patch‑Quellen** für Firmware `7.35.252.108` (siehe dessen
  `patch/PORT-NOTES.md`). Mit `--recursive` klonen.
- Bluetooth/BLE‑Monitoring + ‑Injection (`nsdeck-btmon`, das Begleitbinary
  von `bt.rs`) lebt in einem separaten, noch nicht öffentlichen Projekt; der
  Rust/UI‑Code hier ist vollständig, dieses Hilfsbinary liegt aber nicht bei.
- `docs/` — die Monitor‑Modus‑Dokumentation und das (französische) Handbuch.

### Bauen & starten (auf dem Board)
```sh
# aarch64, direkt auf dem Switch‑Board
CARGO_TARGET_DIR=$HOME/nsdeck-target cargo build --release
setsid env DISPLAY=:0 XAUTHORITY=$HOME/.Xauthority WEBKIT_DISABLE_COMPOSITING_MODE=1 \
  $HOME/nsdeck-target/release/nsdeck >> $HOME/nsdeck.log 2>&1 < /dev/null &
```
Das Release‑Binary bettet das Frontend ein (Tauri 2). Halte das Build‑Verzeichnis
außerhalb des Repos, um exFAT‑AppleDouble‑Dateien `._*` zu vermeiden.

### Ethik & Lizenz
Nur für **autorisierte** Sicherheitsforschung, Lehre und Interoperabilität an
**eigener** Hardware und in **eigenen** Netzen. Das WLAN‑Werkzeug ist von
[nexmon](https://github.com/seemoo-lab/nexmon) abgeleitet und steht unter **GPLv3**
(siehe `LICENSE`); das proprietäre Firmware‑Binary ist **nicht** enthalten — baue es
selbst aus der Firmware deines eigenen Geräts.

---

## Français

### De quoi il s'agit
**NSDeck** transforme une carte mère de **Nintendo Switch V1** sous **L4T Ubuntu**
(aarch64) en un petit **deck de recherche en sécurité** portable. C'est une
application **Tauri 2** (backend Rust + frontend HTML/JS statique, sans bundler) qui
tourne sur l'écran de la carte, et elle embarque **l'outillage Wi‑Fi prouvé** du
projet pour la puce Broadcom/Cypress **BCM4356** **interne** : **mode moniteur et
injection de trames 802.11 brutes**, via un port nexmon communautaire.

### État
Une application qui fonctionne, plus un squelette — tout ce qui suit a été exercé
sur la vraie carte.
- **Wi‑Fi** : scan live ; mode moniteur + **capture *et* injection 802.11 brute**,
  prouvées sur matériel réel (radiation de l'injection **confirmée par un
  sniffer externe**) ; conscience PMF/802.11w ; détection du handshake WPA
  4‑way ; capture passive PMKID/EAPOL avec **export crack‑handoff** vers
  hashcat `-m 22000` ; récolte passive de probe‑requests (appareils + leur
  liste de réseaux préférés) ; détection WPS passive (`wash`) ; un **Rogue
  AP** en MVP (ouvert/WPA2, mode alterné — exclusif du mode moniteur, pas
  encore de portail captif ni d'Evil‑Twin).
- **Bluetooth/BLE** : scan, capture HCI, explorateur GATT (connexion,
  énumération, lecture/écriture/abonnement), spoof d'advertising BLE,
  injection LMP brute. Le spoof BD_ADDR est implémenté mais **mesuré
  inopérant** sur ce BCM4356A3 (adresse probablement figée OTP/NVRAM) —
  documenté, pas retiré.
- **Capteurs** : l'IMU de la carte (calibration, orientation), retour de
  force Joy‑Con.
- Voir [`docs/mode-moniteur-nexmon.md`](docs/mode-moniteur-nexmon.md),
  [`docs/manuel-nsdeck.html`](docs/manuel-nsdeck.html) (manuel utilisateur)
  et [`tools/nexmon-monitor/`](tools/nexmon-monitor/).

### Organisation
- `ui/` — frontend statique (UI style Horizon), sans bundler.
- `src-tauri/` — la crate Rust : `src/main.rs` enregistre les commandes ;
  chaque fonctionnalité vit dans son propre module (`wifi.rs`, `capture.rs`,
  `handshake.rs`, `crackexport.rs`, `probes.rs`, `wps.rs`, `rogue_ap.rs`,
  `bt.rs`, `gatt.rs`, `btdecode.rs`, `inject.rs`, …).
- `deploy/sudoers` — exactement les règles `NOPASSWD` dont l'app a besoin
  (aucun accès root plus large) ; à installer dans `/etc/sudoers.d/`.
- `tools/nexmon-monitor/` — un **sous‑module git** → le projet
  [NS‑Nexmon](https://github.com/Nof4t3/NS-Nexmon) : l'outillage Wi‑Fi et les
  **sources du patch** nexmon pour le firmware `7.35.252.108` (voir son
  `patch/PORT-NOTES.md`). Cloner avec `--recursive`.
- Le monitoring + l'injection Bluetooth/BLE (`nsdeck-btmon`, le binaire
  compagnon de `bt.rs`) vivent dans un projet séparé, pas encore public ; le
  code Rust/UI ici est complet, mais ce binaire d'appoint n'est pas fourni.
- `docs/` — la documentation du mode moniteur et le manuel utilisateur.

### Build & lancement (sur la carte)
```sh
# aarch64, sur la carte Switch elle-même
CARGO_TARGET_DIR=$HOME/nsdeck-target cargo build --release
setsid env DISPLAY=:0 XAUTHORITY=$HOME/.Xauthority WEBKIT_DISABLE_COMPOSITING_MODE=1 \
  $HOME/nsdeck-target/release/nsdeck >> $HOME/nsdeck.log 2>&1 < /dev/null &
```
Le binaire release embarque le frontend (Tauri 2). Garde le dossier de build hors du
dépôt pour éviter les fichiers AppleDouble `._*` de l'exFAT.

### Éthique & licence
Uniquement pour la recherche en sécurité **autorisée**, l'enseignement et
l'interopérabilité sur **ton propre** matériel et **tes** réseaux. L'outillage Wi‑Fi
est dérivé de [nexmon](https://github.com/seemoo-lab/nexmon) et est sous **GPLv3**
(voir `LICENSE`) ; le binaire firmware propriétaire n'est **pas** inclus — construis‑le
toi‑même à partir du firmware de ton propre appareil.

---

<sub>Built on a handheld that was never meant for this · Gebaut auf einem Handheld,
der nie dafür gedacht war · Bâti sur une console qui n'était pas faite pour ça —
73. ⚡</sub>
```
            .                                                   .
   .  *  .     *       keep the networks free, and curious.         *  .
       .    ⚡   ·   Netze frei und neugierig halten.  ⚡   .
   *        .   des réseaux libres et curieux.    .      *       .
```
