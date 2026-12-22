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
- **App shell**: a clean, minimal Tauri 2 skeleton — the base being rebuilt from
  scratch; grow it with your own `#[tauri::command]` handlers.
- **Wi‑Fi tooling**: **capture *and* injection proven on real hardware.** Monitor
  mode decodes real 802.11 frames; injection radiation was **confirmed by an
  external sniffer** (injected probe requests captured by another device at 1 Mb/s,
  valid FCS). See [`docs/mode-moniteur-nexmon.md`](docs/mode-moniteur-nexmon.md) and
  [`tools/nexmon-monitor/`](tools/nexmon-monitor/).

### Layout
- `ui/` — static frontend (`index.html`), no bundler.
- `src-tauri/` — the Rust crate: `src/main.rs` registers commands,
  `tauri.conf.json` points `frontendDist` at `../ui`.
- `tools/nexmon-monitor/` — a **git submodule** → the
  [NS‑Nexmon](https://github.com/Nof4t3/NS-Nexmon) project: the Wi‑Fi
  monitor/injection tooling and the nexmon **patch sources** for firmware
  `7.35.252.108` (see its `patch/PORT-NOTES.md`). Clone with `--recursive`.
- `docs/` — the monitor‑mode write‑up.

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
- **App‑Gerüst**: ein sauberes, minimales Tauri‑2‑Skelett — die von Grund auf neu
  aufgebaute Basis; erweitere es mit eigenen `#[tauri::command]`‑Handlern.
- **WLAN‑Werkzeug**: **Mitschnitt *und* Injection auf echter Hardware nachgewiesen.**
  Der Monitor‑Modus dekodiert echte 802.11‑Frames; die Abstrahlung der Injection
  wurde **durch einen externen Sniffer bestätigt** (injizierte Probe‑Requests von
  einem anderen Gerät mit 1 Mb/s empfangen, FCS gültig). Siehe
  [`docs/mode-moniteur-nexmon.md`](docs/mode-moniteur-nexmon.md) und
  [`tools/nexmon-monitor/`](tools/nexmon-monitor/).

### Aufbau
- `ui/` — statisches Frontend (`index.html`), kein Bundler.
- `src-tauri/` — die Rust‑Crate: `src/main.rs` registriert Befehle,
  `tauri.conf.json` verweist `frontendDist` auf `../ui`.
- `tools/nexmon-monitor/` — ein **git‑Submodul** → das
  [NS‑Nexmon](https://github.com/Nof4t3/NS-Nexmon)‑Projekt: das WLAN‑Werkzeug und
  die nexmon‑**Patch‑Quellen** für Firmware `7.35.252.108` (siehe dessen
  `patch/PORT-NOTES.md`). Mit `--recursive` klonen.
- `docs/` — die Monitor‑Modus‑Dokumentation.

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
- **Coquille applicative** : un squelette Tauri 2 propre et minimal — la base
  reconstruite à neuf ; à étoffer avec tes propres handlers `#[tauri::command]`.
- **Outillage Wi‑Fi** : **capture *et* injection prouvées sur matériel réel.** Le
  mode moniteur décode de vraies trames 802.11 ; la radiation de l'injection a été
  **confirmée par un sniffer externe** (probe‑requests injectées reçues par un autre
  appareil à 1 Mb/s, FCS valide). Voir
  [`docs/mode-moniteur-nexmon.md`](docs/mode-moniteur-nexmon.md) et
  [`tools/nexmon-monitor/`](tools/nexmon-monitor/).

### Organisation
- `ui/` — frontend statique (`index.html`), sans bundler.
- `src-tauri/` — la crate Rust : `src/main.rs` enregistre les commandes,
  `tauri.conf.json` pointe `frontendDist` sur `../ui`.
- `tools/nexmon-monitor/` — un **sous‑module git** → le projet
  [NS‑Nexmon](https://github.com/Nof4t3/NS-Nexmon) : l'outillage Wi‑Fi et les
  **sources du patch** nexmon pour le firmware `7.35.252.108` (voir son
  `patch/PORT-NOTES.md`). Cloner avec `--recursive`.
- `docs/` — la documentation du mode moniteur.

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
