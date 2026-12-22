# Mode moniteur Wi‑Fi sur la Switch (BCM4356) via nexmon

> Notice d'installation et d'évaluation. Statut global : **✅ FONCTIONNEL** — mode
> moniteur avec capture 802.11 réelle **ET injection** obtenus sur cette plateforme via un
> **port nexmon maison** du firmware Cypress 7.35.252.108 (2026‑12‑22).

## Verdict

- La puce Wi‑Fi interne de la Switch V1 est une **Broadcom BCM4356** pilotée par
  **`brcmfmac`** (FullMAC). En standard, elle **n'expose pas** le mode moniteur
  (modes déclarés : IBSS, managed, AP uniquement) — ni injection.
- **nexmon** amont ne supporte PAS notre firmware : son patch 4356 cible `7.35.101.5`
  (image brcm Nexus 6) qui **ne boote pas** sur notre puce **provisionnée Cypress**.
- **✅ Solution trouvée — port nexmon maison** : nous avons porté les patchs nexmon sur
  la **version réellement chargée `7.35.252.108`** (fichier `brcmfmac4356A3-pcie.bin`)
  par reverse‑engineering (8 ancrages + layout, cf.
  [`plan-reverse-engineering-nexmon-cypress.md`](plan-reverse-engineering-nexmon-cypress.md)
  et `re/porting-map.md`). **Résultat confirmé le 2026‑12‑22** : le firmware patché
  **boote**, `nexutil -m2` active le monitor, et la capture récupère de **vraies trames
  802.11** (beacons, probe, data ; SSID `<SSID-A>`, `<SSID-B>`,
  `<SSID-C>`). **Le mur #693 (monitor sans capture) est franchi.**
- **✅ Injection confirmée (2026‑12‑22)** : port complet depuis le `bcm4358`
  (`injection.c` + case ioctl `NEX_INJECT_FRAME`=408), `wlc_sendctl` localisé par RE à
  `0x19528C`, et correctif clé de l'offset **`active_queue` = `0x5D0`** (valeur Cypress, pas
  `0x5C0` de la variante STA — sinon la file TX est NULL et rien ne radie). **Preuve** :
  un sniffer tiers (Wireless Diagnostics du Mac, canal 1) a capturé **373 trames injectées**
  (SA `de:ad:be:ef:ca:fe`) à 1 Mb/s, FCS valide. Pilotage via
  `nexutil -I wlp1s0 -s408 …` ou `tools/nexmon-monitor/tools/inject.py`.
  ⚠️ **Cette puce ne capture pas son propre TX** → vérifier l'injection avec un sniffer tiers.
- **Coexistence** : le firmware patché fait aussi le **Wi‑Fi station normal** (scan +
  connexion OK) ; le monitor s'active/désactive à la demande (`nexutil -m2` / `-m0`).
- **Repli** : un **adaptateur USB externe** (RTL8812AU, AR9271, MT7612U…) reste une
  option simple pour monitor + injection sans toucher à la puce interne (= « deck USB »).

> ⚠️ Un point reste à finaliser côté **NetworkManager** : après un cycle monitor,
> la reconnexion au profil Wi‑Fi enregistré peut échouer (« network could not be found »)
> alors que le scan voit le réseau — à régler (probable contrainte de profil). Le firmware,
> lui, scanne et capture correctement.

## Matériel constaté

Relevé le 2026‑12‑21 sur `user@<carte-wifi>` :

| Élément | Valeur |
|---|---|
| Puce | Broadcom **BCM4356 rev A3** (AXI), PCIe `0000:01:00.0`, IDs `14e4:43ec` |
| Interface / pilote | `wlp1s0` / **`brcmfmac`** (FullMAC) |
| Firmware chargé (runtime) | `wl0 … version **7.35.252.108** (c216b7c) FWID 01-65333037` (Aug 2021) |
| Blob sur disque | `brcmfmac4356-pcie.bin` → version **7.35.180.197** (diverge du runtime) |
| Modes supportés (`iw phy`) | IBSS, managed, AP — **pas de monitor** |
| Kernel | `4.9.140-l4t`, **headers présents** (`/lib/modules/4.9.140-l4t/build`) |
| Toolchain présent | `gcc`, `make`, `git`, `python3`, `aarch64-linux-gnu-gcc` |
| Toolchain manquant | **`flex`, `bison`** (à installer) |
| Firmwares brcm dispo | `brcmfmac4356-pcie.bin`/`.clm_blob`, `brcmfmac4354-sdio.*`, `BCM4356A3.hcd` (BT) |

Commandes de contrôle :

```sh
iw dev                                   # -> wlp1s0 type managed
iw phy | sed -n '/Supported interface modes/,/Band /p'   # IBSS/managed/AP
ethtool -i wlp1s0                        # driver brcmfmac + firmware-version
sudo dmesg | grep -i brcmf               # version firmware chargée
```

## Principe de nexmon

`brcmfmac` est **FullMAC** : la couche MAC 802.11 tourne dans le **firmware** de la
puce. On n'active donc pas le monitor côté pilote — il faut **patcher le firmware**.
nexmon (`seemoo-lab/nexmon`) est le framework qui fait ça. Pour `brcmfmac`, il faut :

1. remplacer le **blob firmware** `brcmfmac4356-pcie.bin` par une version patchée ;
2. remplacer le **module** `brcmfmac.ko` par celui construit par nexmon ;
3. activer le monitor via **`nexutil`**.

## Point critique : version de firmware

nexmon est **spécifique à une version de firmware**. Le patch BCM4356 upstream
n'existe que pour **`7_35_101_5_sta`** (issu d'un Nexus 6, Android 7.1.2) ; le tableau
nexmon y marque le monitor (`M`) mais **pas** le radiotap (`RT`).

→ Notre firmware runtime est `7.35.252.108` : il faut **le remplacer par la version
`7.35.101.5`** que nexmon sait patcher. (Dans l'issue #693, sur Switch identique,
`ethtool` montrait bien `7.35.101.5` / FWID `01-1d899931` *après* remplacement.)

Le fork **`vanilla-wiiu/nexmon`** cible la même version
(`patches/bcm4356/7_35_101_5_sta/wiiu`) et fournit des artefacts **testés sur L4T
Ubuntu 24.04**. ⚠️ Mais ses patches visent la **connexion gamepad Wii U, PAS le
monitor** : on s'en sert pour la mécanique (fichiers, toolchain), pas pour la capture.

## Procédure de build — VÉRIFIÉE sur la carte le 2026‑12‑21

> ✅ **Toute la chaîne ci‑dessous a été exécutée avec succès sur `user@<carte-wifi>`**
> (BCM4356 A3, kernel 4.9.140‑l4t, Ubuntu Noble 24.04, hôte aarch64). Les trois
> artefacts sont produits. **Seule reste l'installation** (destructive, §suivant).

### 1. Dépendances de build

```sh
sudo apt-get install -y git libgmp3-dev gawk qpdf bison flex make autoconf libtool texinfo
```

### 2. Toolchain ARM 32 bits en multiarch (le point qui bloque sur aarch64)

Le toolchain bundlé de nexmon (`gcc-arm-none-eabi-5_4-2016q2-linux-armv7l`) est un
binaire **ARM 32 bits** ; sur hôte aarch64 il ne tourne qu'avec les libs **armhf** +
des liens de compat sonames (gcc 5.4 veut `libisl.so.10` / `libmpfr.so.4`) :

```sh
sudo dpkg --add-architecture armhf && sudo apt-get update
sudo apt-get install -y libc6:armhf libstdc++6:armhf zlib1g:armhf libisl23:armhf libmpfr6:armhf libmpc3:armhf
cd /usr/lib/arm-linux-gnueabihf
sudo ln -sf libisl.so.23  libisl.so.10
sudo ln -sf libmpfr.so.6  libmpfr.so.4
# contrôle : .../gcc-arm-none-eabi-5_4-2016q2-linux-armv7l/bin/arm-none-eabi-gcc --version  -> 5.4.1
```

### 3. Outils hôtes des headers kernel (compilés x86 → à refaire en aarch64)

Les headers L4T embarquent `fixdep` et `modpost` **compilés pour x86** → « Exec format
error ». `make scripts` échoue sur `silentoldconfig` (Kconfig incomplet), donc on les
recompile à la main :

```sh
K=/usr/src/linux-headers-4.9.140-l4t
sudo make -C $K scripts_basic              # reconstruit scripts/basic/fixdep en aarch64
cd $K/scripts/mod
sudo gcc -o modpost modpost.c file2alias.c sumversion.c -I$K/scripts/mod -I$K/tools/include
# vérifier : file $K/scripts/basic/fixdep  et  $K/scripts/mod/modpost  -> "ARM aarch64"
```

### 4. Build nexmon + firmware monitor + nexutil + pilote

```sh
git clone --depth 1 https://github.com/seemoo-lab/nexmon.git ~/nexmon
cd ~/nexmon && source setup_env.sh && make        # toolchain + plugin GCC nexmon.so

# firmware monitor patché (produit fw_bcmdhd.bin, version 7.35.101.5)
cd ~/nexmon/patches/bcm4356/7_35_101_5_sta/nexmon && make

# nexutil
cd ~/nexmon/utilities/nexutil && make

# pilote brcmfmac patché pour le kernel 4.9.140-l4t
#   NEXMON_ROOT requis pour les -I ; build natif (ne PAS sourcer l'env ARM ici)
cd ~/nexmon/patches/driver/brcmfmac_4.9.y-nexmon
make -C /lib/modules/4.9.140-l4t/build M=$(pwd) NEXMON_ROOT=$HOME/nexmon \
     CONFIG_BRCMFMAC=m CONFIG_BRCMFMAC_PCIE=y CONFIG_BRCMFMAC_PROTO_MSGBUF=y modules
```

Artefacts obtenus :
- `~/nexmon/patches/bcm4356/7_35_101_5_sta/nexmon/fw_bcmdhd.bin` (661 983 o)
- `~/nexmon/utilities/nexutil/nexutil`
- `~/nexmon/patches/driver/brcmfmac_4.9.y-nexmon/brcmfmac.ko` (~5,9 Mo)

## Installation (DESTRUCTIVE — coupe le Wi‑Fi)

> ⚠️ **Prérequis : un accès SSH hors‑Wi‑Fi FIABLE** (cf. §Sécurité d'accès). Le
> firmware de la carte est un **symlink vers Cypress**, **compressé en `.zst`**
> (`brcmfmac4356-pcie.bin.zst -> ../cypress/cyfmac4356-pcie.bin.zst`). Sauvegarde déjà
> faite dans `~/nexmon-backup/`.

```sh
F=~/nexmon/patches/bcm4356/7_35_101_5_sta/nexmon/fw_bcmdhd.bin
sudo cp "$F" /lib/firmware/brcm/brcmfmac4356-pcie.bin
sudo mv /lib/firmware/brcm/brcmfmac4356-pcie.bin.zst /lib/firmware/brcm/brcmfmac4356-pcie.bin.zst.disabled

sudo cp ~/nexmon/patches/driver/brcmfmac_4.9.y-nexmon/brcmfmac.ko \
   /lib/modules/4.9.140-l4t/kernel/drivers/net/wireless/broadcom/brcm80211/brcmfmac/brcmfmac.ko
sudo rmmod brcmfmac           # ⚠ coupe le Wi‑Fi — être sur l'Ethernet
sudo modprobe brcmfmac
sudo cp ~/nexmon/utilities/nexutil/nexutil /usr/local/bin/
```

**Revert** : restaurer `~/nexmon-backup/brcmfmac4356-pcie.bin.zst`, supprimer le `.bin`
posé, remettre le `.zst` d'origine, réinstaller le pilote stock, reboot.

### ⛔ Résultat de l'installation testée le 2026‑12‑21

L'install a été réalisée puis **revertée**. Le pilote patché se charge, mais le
**firmware patché ne démarre pas la puce** :

```
brcmfmac: brcmf_msgbuf_query_dcmd: Timeout on response for query command
brcmfmac: brcmf_c_process_clm_blob: ... failed (-5)
brcmfmac: brcmf_bus_start: failed: -5
brcmfmac: brcmf_pcie_attach_bus: dongle is not responding
```

Cause probable : notre BCM4356 est **provisionné Cypress** (le firmware d'origine est
un symlink vers `cypress/cyfmac4356-pcie.bin`), alors que le `fw_bcmdhd.bin` de nexmon
est une image **brcm issue d'un Nexus 6** — elle ne boote pas sur cette puce. Le revert
(firmware + pilote d'origine + reboot) a **entièrement rétabli** le Wi‑Fi.

**Conclusion : le mode moniteur sur la puce interne via nexmon est un cul‑de‑sac sur
cette carte**, confirmé sous tous les angles :
- le seul patch monitor existe pour `7_35_101_5_sta` (image brcm Nexus 6) → **ne boote
  pas** sur notre puce Cypress (`dongle not responding`) ;
- la variante `7_35_101_5_apsta` **n'a aucun patch monitor** (`patches/bcm4356/` ne
  contient que `sta`) — elle ne donnerait pas de monitor même si elle bootait ;
- `brcmfmac` n'a pas de support monitor natif pour le 4356 (upstream : non supporté).

→ **Utiliser un adaptateur USB externe** (voir ci‑dessous). La seule piste théorique
restante serait de porter le patch nexmon sur une base firmware **Cypress** `cyfmac4356`
(reverse‑engineering firmware, non fait en amont, très incertain).

## Activer le mode moniteur

```sh
# se déconnecter du Wi‑Fi d'abord (le monitor ne marche pas si connecté)
sudo systemctl stop NetworkManager wpa_supplicant
sudo nmcli dev set wlp1s0 managed no 2>/dev/null
sudo iw dev wlp1s0 set power_save off

# activer le monitor dans le firmware
sudo nexutil -Iwlp1s0 -m2              # monitor + radiotap (sinon -m1, sans radiotap)

# outils aircrack via interception d'ioctl
sudo LD_PRELOAD=/usr/lib/libnexmon.so airodump-ng wlp1s0
```

## Limitations connues (état réel)

> ℹ️ Les deux premiers points ci‑dessous décrivent le **problème amont que notre port a
> résolu** (cf. Verdict). Conservés comme contexte historique. Chez nous : capture ET
> injection fonctionnent. Pour l'injection, utiliser **`nexutil -s408`** (chemin netlink) —
> l'injection via aireplay/sysfs (`libnexio`, ioctl brut) **échoue** sur ce pilote
> (errno 95), c'est attendu : passer par `tools/nexmon-monitor/tools/inject.py`.

- **Issue #693 (`seemoo-lab/nexmon`)** — plateforme **identique** (Switch V1, L4T
  Noble 24.04, kernel `4.9.140-l4t`, firmware `7.35.101.5`) : l'interface monitor est
  bien créée, mais **`airodump-ng`/`tcpdump` ne voient aucun réseau**. Erreurs
  relevées : *« Sysfs injection support was not found »*, *« Failed initializing
  wireless card(s): wlp1s0 »*, interface détectée en **`ARPHRD_ETHER` (linktype 1)**
  au lieu de radiotap. Les pistes du mainteneur (`nexutil -m2` + `libfakeioctl`) n'ont
  pas abouti sur la page. **Non résolu** à ce jour.
  *(Un commentaire non vérifié mentionne ~52 trames capturées par `tcpdump` après une
  procédure en 8 étapes, mais `airodump` échouait toujours — à confirmer.)*
- **Pas de radiotap (`RT`) officiel** pour le 4356 → les outils qui exigent les
  en‑têtes radiotap seront limités.
- Remplacer le firmware peut **dégrader le Wi‑Fi normal**. Au **reboot**, le module
  stock **refuse** le firmware modifié → Wi‑Fi HS tant que le backup n'est pas
  restauré. **Toujours** garder le backup et un accès hors‑Wi‑Fi.

## Sécurité d'accès

La Switch V1 **n'a pas d'Ethernet** ; les seules interfaces filaires sont les gadgets
USB‑C `usb0`/`usb1` (via `l4tbr0`), par défaut sans IP. Avant de couper le Wi‑Fi
(rmmod/patch firmware), établir un accès SSH alternatif **fiable** :

- **adaptateur USB‑Ethernet** branché sur le dock (vérifier qu'une interface `eth*`
  apparaît et obtient une IP), **ou**
- **gadget USB‑C** (`usb0`/`l4tbr0`) configuré avec IP statique des deux côtés, **ou**
- un **clavier/écran** sur la console pour récupérer la main.

Sans ça, un patch firmware raté laisse la carte injoignable.

> **Sur notre carte (2026‑12‑21) :** le dock USB‑C alimenté expose un adaptateur
> **Realtek RTL8153** (pilote `r8152`) → SSH filaire stable sur **`user@<carte-eth>`**
> (réseau Ethernet dédié), indépendant du Wi‑Fi. C'est le lien à utiliser pendant le
> patch firmware. ⚠️ Le mode hôte n'est actif qu'avec le dock **alimenté** ; si le
> contrôleur USB‑PD `bm92t` se bloque en « Sink fault », un `systemctl reboot` le
> réinitialise.

## Repli recommandé : adaptateur USB externe

Pour de la capture/injection fiable, préférer un adaptateur USB à pilote mac80211 :

- **Alfa AWUS036ACH** (RTL8812AU) — bi‑bande, monitor + injection
- **Alfa AWUS036NHA** (AR9271) — 2,4 GHz, très stable en monitor/injection
- **MT7612U** — bi‑bande

Ils donnent `monitor` + injection sans toucher au firmware interne. La puce BCM4356
interne reste alors dédiée au Wi‑Fi « normal » (scan passif, connexion, détection
d'evil‑twin), le monitor passant par l'USB.

## Sources

- [seemoo-lab/nexmon](https://github.com/seemoo-lab/nexmon) — framework (README, tableau des chips, `firmwares/`)
- [Issue #693 — « Monitor mode works in Nintendo Switch but not dump »](https://github.com/seemoo-lab/nexmon/issues/693)
- [vanilla-wiiu/nexmon](https://github.com/vanilla-wiiu/nexmon) — fork BCM4356/Switch testé sur L4T Ubuntu 24.04 (cible gamepad Wii U)
- [Re4son/nexmon](https://github.com/Re4son/re4son-nexmon) — fork (syntaxe `nexutil -m1/-m2`)
