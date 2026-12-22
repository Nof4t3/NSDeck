# nexmon-monitor — mode moniteur + injection Wi-Fi (BCM4356 interne de la Switch)

Port nexmon maison sur la puce Wi-Fi interne **Broadcom/Cypress BCM4356 A3**
(brcmfmac FullMAC, PCIe) de la carte mère de Nintendo Switch V1 sous L4T Ubuntu Noble.
Firmware cible réellement chargé : `brcmfmac4356A3-pcie.bin` **v7.35.252.108** (Cypress).

**État : mode moniteur ✅ et injection ✅ — les deux prouvés sur la vraie puce.**

- **Capture** : `tcpdump`/`airodump-ng` décodent de vraies trames 802.11 en moniteur.
- **Injection** : radiation **confirmée par sniffer externe** (373 trames injectées
  reçues par un autre appareil, à 1 Mb/s sur le canal 1, FCS valide).

## Fichiers

| Fichier | Rôle |
|---------|------|
| `nsdeck-monitor` | script toggle on/off/status/capture — à poser en `/usr/local/sbin/` |
| `libnexmon2.c` | `libfakeioctl` port Linux/aarch64 → `libnexmon.so` (pour airodump/aircrack) |
| `inject.py` | injecteur de probe-requests via `nexutil -s408` (méthode qui marche) |
| `rtparse.py` | analyse un pcap de 802.11 brut (compte probe-req/resp) |
| `patch-7.35.252.108/` | sources du port nexmon + notes RE (voir `PORT-NOTES.md`) |

## Toggle moniteur

Le boot reste **toujours en firmware stock** (Wi-Fi garanti). Le toggle bascule à la demande
et **préserve l'Ethernet** (ne stoppe pas NetworkManager, met juste `wlp1s0` unmanaged) :

```bash
sudo nsdeck-monitor on 1      # firmware nexmon + monitor mode, canal 1
sudo nsdeck-monitor status
sudo nsdeck-monitor off       # restaure le stock + reconnecte le Wi-Fi tout seul
```

> ⚠️ L'install du firmware nexmon coupe le Wi-Fi station → **piloter via l'Ethernet** du dock.

## Capture

Trames livrées en **802.11 BRUT (sans radiotap)** même en `-m2` :

```bash
sudo tcpdump -i wlp1s0 -e           # brut
# airodump/aircrack : précharger libnexmon.so qui annonce ARPHRD_IEEE80211 (801)
gcc -shared -fPIC -O2 -o /usr/local/lib/libnexmon.so libnexmon2.c -ldl
sudo bash -c 'LD_PRELOAD=/usr/local/lib/libnexmon.so NEXMON_IFACE=wlp1s0 airodump-ng wlp1s0'
```

## Injection

Via l'ioctl firmware **`NEX_INJECT_FRAME` (408)**, piloté par `nexutil` (chemin netlink) —
**pas** par l'envoi netdev (le pilote traite tout en Ethernet, ça ne radie pas).

```bash
sudo python3 inject.py 45     # injecte des probe-req pendant 45 s sur le canal courant
# ou à la main :
sudo nexutil -I wlp1s0 -s408 -l<len> -b -v<base64_du_buffer>
```

Format du buffer (`struct inject_frame`) :

| Champ | Taille | Valeur |
|-------|--------|--------|
| `len` | u16 LE | 4 + longueur de la trame |
| `pad` | u8 | 0 |
| `type`| u8 | `0` = 802.11 nu (le firmware ajoute un radiotap factice) · `1` = la trame commence par un radiotap que tu fournis (ex. pour fixer le débit) |
| `data`| … | la trame (radiotap optionnel + 802.11), **sans FCS** (le matériel l'ajoute) |

Terminer le buffer par 4 octets nuls (enregistrement `len=0`) pour arrêter la boucle du firmware.

> ⚠️ **Cette puce ne capture PAS son propre TX** en moniteur. Pour vérifier une injection,
> utiliser un **sniffer tiers** (autre carte en moniteur, Wireless Diagnostics du Mac sur le
> bon canal, téléphone). Un AP qui ne répond pas = portée RF, pas un défaut d'injection.

## Détails techniques
Voir `patch-7.35.252.108/PORT-NOTES.md` (adresses RE : `wlc_sendctl` = `0x19528C`,
`active_queue` Cypress = `0x5D0`), `../../re/porting-map.md`,
`../../docs/mode-moniteur-nexmon.md` et `../../docs/plan-reverse-engineering-nexmon-cypress.md`.
