# Port nexmon — BCM4356 Cypress, firmware 7.35.252.108

Port maison des patchs nexmon (monitor **+ injection**) sur le firmware réellement
chargé par la carte mère de Switch V1 : `brcmfmac4356A3-pcie.bin` **v7.35.252.108**
(la puce 4356 A3 est provisionnée **Cypress** ; l'image amont brcm 7.35.101.5 ne boote pas).

Ces fichiers sont les sources **écrites à la main** du dossier patch nexmon
`patches/bcm4356/7_35_252_108/nexmon/`. Le reste (ucode compressé, templateram,
flashpatches, objets générés) est produit par le build nexmon.

## Résultat
- **Mode moniteur** : OK (`nexutil -m2` → `monitor: 2`, tcpdump capture du 802.11 brut).
- **Injection** : OK, **radiation prouvée** par sniffer externe (373 trames à 1 Mb/s,
  canal 1, FCS valide). Voir le README parent.

## Reverse-engineering (adresses firmware)

Base : image Thumb-2 à plat chargée à `0x180000` ; offset fichier = adresse − 0x180000.

| Symbole        | Adresse     | Comment trouvé |
|----------------|-------------|----------------|
| 8 ancres monitor (ucode, ioctl, console, skip_axi, layout) | voir `re/porting-map.md` | pointeurs ROM figés identiques entre versions |
| **`wlc_sendctl`** | **`0x19528C`** | matching structurel (r2) ; signature Thumb `ldrh r7,[r4,0xe]` + `and r7,r7,#7` à +0x16 du prologue. Le byte-match de corps échoue entre 101.5 et 252.108 (builds trop différents). |

### Bug clé de l'injection : offset `active_queue`
`struct wlc_info` de nexmon (`firmwares/bcm4356/structs.common.h`) place
`active_queue` à **0x5C0** (« verified » pour la variante STA/Nexus). Sur ce firmware
**Cypress**, `active_queue` est à **0x5D0** (comme le bcm43455c0 Cypress) — 0x5C0 lit NULL
→ `wlc_sendctl` recevait une file TX nulle → la trame était consommée mais jamais émise.
Diagnostiqué par debug firmware (globales lues via un ioctl custom). Corrigé en dur dans
`src/sendframe.c` :

```c
wlc_sendctl(wlc, p, (*(void**)((char*)wlc + 0x5D0)), wlc->band->hwrs_scb, fifo, rate, 0);
```

## À appliquer dans l'arbre nexmon

1. `firmwares/bcm4356/7_35_252_108/` : `definitions.mk` (fourni ici), `structs.h`,
   `flashpatches.c`, et placer `fw_bcmdhd.bin` d'origine (= `brcmfmac4356A3-pcie.bin`).
   Déclarer `FW_VER_7_35_252_108` (= 1090) dans `patches/include/firmware_version.h`.
2. `patches/common/wrapper.c` : ajouter sous l'entrée 4356 STA de `wlc_sendctl` :
   ```c
   AT(CHIP_VER_BCM4356, FW_VER_7_35_252_108, 0x19528C)
   ```
   (+ les `AT(...)` des 8 ancres monitor, cf. `re/porting-map.md`.)
3. `patches/bcm4356/7_35_252_108/nexmon/` : ces `src/*.c` + `include/*.h` + `Makefile`.
   `injection.c` et `vendor_radiotap.c/.h` sont repris du `bcm4358/7_112_300_14_sta`
   (le prototype `sendframe` a été ramené à `void`). Le case `NEX_INJECT_FRAME` (408)
   est ajouté dans `ioctl.c`.
4. `make` → `fw_bcmdhd.bin` patché.

## Toolchain (hôte aarch64, L4T)
Build réalisé **sur la carte** (aarch64, kernel 4.9.140-l4t). Détails des contournements
(libs armhf, recompilation fixdep/modpost, `NEXMON_ROOT`) dans `docs/mode-moniteur-nexmon.md`.
