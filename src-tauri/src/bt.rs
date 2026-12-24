//! Monitoring et injection Bluetooth / BLE du contrôleur Broadcom/Cypress BCM4356
//! (UART, `hci_uart_bcm`, firmware `BCM4356A3.hcd`, BlueZ 5.72).
//!
//! Ce module n'est qu'un **habillage typé** du wrapper éprouvé `NS-btmon` (`btmon.sh`),
//! déployé sur la carte sous le nom [`BTMON_BIN`]. Toutes les invocations passent par
//! `btmon` / `bluetoothctl` / `hcitool` / `hcidump` et exigent les droits root : on les
//! élève systématiquement via [`crate::syscmd::sudo_output`] (règles NOPASSWD de
//! `deploy/sudoers`). L'app elle-même tourne en utilisateur normal.
//!
//! Opérations exposées :
//! - [`info`]      : état du contrôleur (`bluetoothctl show`) ;
//! - [`scan`]      : découverte BLE bornée (capture btsnoop + décodage via `btdecode`) ;
//! - [`capture`]   : capture HCI btsnoop horodatée dans le dossier des captures ;
//! - [`advertise`] : annonce BLE locale bornée (auto-arrêt) ;
//! - [`lmp`]       : injection LMP brute (HCI fournisseur `0xFC58`).
//!
//! # SÉCURITÉ — ne JAMAIS abaisser hci0
//! NS-btmon documente un danger matériel : couper l'interface `hci0` (`hciconfig hci0 down`)
//! pendant qu'un lien ACL est actif peut **planter ou redémarrer la carte**. Ce module
//! n'abaisse jamais `hci0` et n'ajoute aucune opération de ce type : il ne fait que lire le
//! trafic (capture/scan) ou émettre (advertise/lmp) sans toucher à l'état `up/down` du
//! contrôleur. Toute évolution doit préserver cette invariance.

use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;

use crate::{status, syscmd};

/// Nom du wrapper NS-btmon déployé sur la carte. Invoqué en tant que programme `sudo -n`
/// (le chemin absolu autorisé dans sudoers est `/usr/local/sbin/nsdeck-btmon`, pour
/// refléter exactement `nsdeck-monitor`). `sudo` le résout via son `secure_path`.
const BTMON_BIN: &str = "nsdeck-btmon";

/// Longueur maximale (en chiffres hex) de la charge utile LMP : 15 octets, soit la borne
/// imposée par `lmp.py` (`build_packet`) et par `btmon.sh` (rejet au-delà de 30).
const MAX_LMP_HEX: usize = 30;

/// Une seule découverte BLE à la fois : la capture btsnoop, le scan `bluetoothctl` et le
/// scan btleplug de [`crate::gatt`] se disputeraient le contrôleur HCI (même logique de
/// verrou que `clients.rs`/`wifi.rs`). `tokio::sync::Mutex` (et non `std::sync::Mutex`) car
/// `gatt::connect` doit le tenir à travers des `.await` pendant sa phase de découverte.
pub(crate) static SCAN_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// État du contrôleur Bluetooth, extrait de `bluetoothctl show`.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct BtController {
    /// Adresse publique du contrôleur (`Controller XX:XX:… (public)`).
    pub address: String,
    /// Nom convivial (`Name:` / alias local).
    pub name: String,
    /// Version de BlueZ si elle apparaît dans la sortie, sinon `None`.
    /// Remarque : `bluetoothctl show` ne la publie pas toujours ; l'intégrateur peut la
    /// compléter via `bluetoothctl --version` s'il la veut garantie (cf. rapport).
    pub bluez_version: Option<String>,
    /// Contrôleur alimenté (`Powered: yes`).
    pub powered: bool,
    /// Contrôleur découvrable (`Discoverable: yes`).
    pub discoverable: bool,
}

/// Horodatage nanoseconde pour un nom de fichier temporaire unique.
fn unique_nanos() -> u128 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0)
}

/// Secondes Unix (pour les noms de capture persistés `bt_<epoch>.btsnoop`).
fn epoch_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Analyse la sortie de `bluetoothctl show` en [`BtController`].
///
/// Format attendu (lignes indentées par des tabulations, en-tête non indenté) :
/// ```text
/// Controller E4:5F:01:AB:CD:EF (public)
///     Name: nsdeck
///     Powered: yes
///     Discoverable: no
///     ...
/// ```
fn parse_info(text: &str) -> Result<BtController, String> {
    let mut address = String::new();
    let mut name = String::new();
    let mut bluez_version: Option<String> = None;
    let mut powered = false;
    let mut discoverable = false;

    for line in text.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("Controller ") {
            // « E4:5F:01:AB:CD:EF (public) » → premier jeton.
            address = rest.split_whitespace().next().unwrap_or_default().to_owned();
        } else if let Some(v) = t.strip_prefix("Name:") {
            name = v.trim().to_owned();
        } else if let Some(v) = t.strip_prefix("Powered:") {
            powered = v.trim().eq_ignore_ascii_case("yes");
        } else if let Some(v) = t.strip_prefix("Discoverable:") {
            discoverable = v.trim().eq_ignore_ascii_case("yes");
        } else if let Some(v) = t.strip_prefix("Version:") {
            // Rarement présent, mais on le capte si BlueZ l'expose.
            bluez_version = Some(v.trim().to_owned());
        }
    }

    if address.is_empty() {
        return Err("contrôleur Bluetooth introuvable (bluetoothctl show)".to_owned());
    }
    Ok(BtController { address, name, bluez_version, powered, discoverable })
}

/// État du contrôleur Bluetooth (`btmon.sh info` → `bluetoothctl show`).
pub fn info() -> Result<BtController, String> {
    let out = syscmd::sudo_output(BTMON_BIN, &["info"])?;
    parse_info(&out)
}

/// Découverte BLE bornée à `secs` secondes (ramené à 2..=30).
///
/// Implémentation retenue : la **capture-pendant-scan** du wrapper. `btmon.sh capture`
/// lance simultanément `btmon -w` (btsnoop) et `bluetoothctl scan on` : on écrit donc une
/// courte capture temporaire, puis on la décode via [`crate::btdecode::ble_devices`] (le
/// décodage des rapports publicitaires LE est mutualisé avec le reste de l'app). On ne
/// réécrit pas de parseur texte de `btmon.sh scan`.
///
/// Le fichier temporaire (et son journal `.log`) est supprimé dans tous les cas.
pub fn scan(secs: u64) -> Result<Vec<crate::btdecode::BleDevice>, String> {
    // `scan()` est appelée via `spawn_blocking` (thread dédié hors ordonnanceur async) :
    // `blocking_lock` y est sûr (cf. doc tokio) et n'a pas besoin d'être `.await`.
    let _guard = SCAN_LOCK.blocking_lock();
    let secs = secs.clamp(2, 30);

    let dir = crate::capture::capture_dir()?;
    let tmp = dir.join(format!("ble_scan_{}.btsnoop", unique_nanos()));
    let tmp_s = tmp.to_string_lossy().into_owned();
    let log = format!("{tmp_s}.log");

    let secs_s = secs.to_string();
    let result = syscmd::sudo_output(BTMON_BIN, &["capture", &secs_s, &tmp_s]);

    // Nettoyage systématique (le dossier appartient à l'utilisateur : il peut délier même
    // un fichier créé par root via btmon).
    let cleanup = || {
        let _ = std::fs::remove_file(&tmp);
        let _ = std::fs::remove_file(&log);
    };

    if let Err(error) = result {
        cleanup();
        return Err(error);
    }

    let devices = crate::btdecode::ble_devices(&tmp_s);
    cleanup();
    devices
}

/// Capture HCI btsnoop bornée à `secs` secondes (ramené à 1..=120).
///
/// Le fichier est écrit dans [`crate::capture::capture_dir`] sous `bt_<epoch>.btsnoop` et
/// renvoyé en [`status::CaptureFile`] pour qu'il apparaisse dans le gestionnaire de PCAP.
/// NB : btmon écrit le btsnoop en tant que root (0644 par défaut, lisible par l'utilisateur)
/// — à vérifier en live. Le journal `.log` de btmon est supprimé (ce n'est pas une capture).
pub fn capture(secs: u64) -> Result<status::CaptureFile, String> {
    let secs = secs.clamp(1, 120);

    let dir = crate::capture::capture_dir()?;
    let file = dir.join(format!("bt_{}.btsnoop", epoch_secs()));
    let file_s = file.to_string_lossy().into_owned();

    let secs_s = secs.to_string();
    syscmd::sudo_output(BTMON_BIN, &["capture", &secs_s, &file_s])?;

    // Journal btmon : on l'écarte du dossier des captures.
    let _ = std::fs::remove_file(format!("{file_s}.log"));

    let meta = std::fs::metadata(&file)
        .map_err(|error| format!("capture Bluetooth introuvable : {error}"))?;
    let modified = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);

    Ok(status::CaptureFile {
        name: file.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or(file_s.clone()),
        path: file_s,
        size: meta.len(),
        kind: "BLE".to_owned(),
        modified,
    })
}

/// Annonce BLE locale bornée à `secs` secondes (ramené à 1..=30).
///
/// `btmon.sh advertise` s'auto-arrête après le délai (`bluetoothctl --timeout … advertise on`).
///
/// # SÉCURITÉ
/// Émission RF locale : ne JAMAIS abaisser `hci0` pour l'arrêter — l'annonce s'éteint seule.
/// Couper `hci0` alors qu'un lien ACL est actif peut planter ou redémarrer la carte.
pub fn advertise(secs: u64) -> Result<(), String> {
    let secs = secs.clamp(1, 30);
    let secs_s = secs.to_string();
    syscmd::sudo_output(BTMON_BIN, &["advertise", &secs_s]).map(|_| ())
}

/// Valide les paramètres d'injection LMP sans rien émettre.
///
/// Renvoie `(opcode_hex, payload_hex)` normalisés (minuscules) : `opcode_hex` est l'opcode
/// LMP sur 2 chiffres hex, `payload_hex` la charge utile validée (peut être vide).
///
/// Contraintes (alignées sur `btmon.sh`/`lmp.py`) : opcode dans `0x00..=0xFF` ; charge de
/// longueur paire, ≤ [`MAX_LMP_HEX`] chiffres, uniquement hexadécimale.
fn validate_lmp(handle: u32, data_hex: &str) -> Result<(String, String), String> {
    if handle > 0xFF {
        return Err("opcode LMP hors plage (0x00..=0xFF)".to_owned());
    }
    let hex = data_hex.trim();
    if hex.len() > MAX_LMP_HEX {
        return Err(format!("données LMP trop longues (≤ {MAX_LMP_HEX} chiffres hex / 15 octets)"));
    }
    if hex.len() % 2 != 0 {
        return Err("données LMP : nombre impair de chiffres hexadécimaux".to_owned());
    }
    if !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("données LMP : caractères non hexadécimaux".to_owned());
    }
    Ok((format!("{handle:02x}"), hex.to_ascii_lowercase()))
}

/// Injection LMP brute via la commande HCI fournisseur `0xFC58` (`btmon.sh lmp`).
///
/// `handle` est passé comme **opcode LMP** au wrapper (0x00..=0xFF) : `btmon.sh`/`lmp.py`
/// sélectionnent automatiquement le premier lien ACL actif (`hcitool con`) comme cible, le
/// nom `handle` est conservé pour l'API d'intégration. `data_hex` est la charge LMP
/// (hex, longueur paire, ≤ 30 chiffres). La sortie brute de la commande est renvoyée.
///
/// # SÉCURITÉ
/// Opération offensive sur un lien ACL **réel** : à n'utiliser que sur du matériel dont on
/// a le contrôle. Ne JAMAIS abaisser `hci0` autour de cette injection — couper `hci0` avec
/// un lien actif peut planter ou redémarrer la carte. Ce wrapper n'émet que la commande HCI
/// fournisseur et ne modifie pas l'état `up/down` du contrôleur.
pub fn lmp(handle: u32, data_hex: String) -> Result<String, String> {
    let (opcode, payload) = validate_lmp(handle, &data_hex)?;
    syscmd::sudo_output(BTMON_BIN, &["lmp", &opcode, &payload])
}

/// Normalise une adresse Bluetooth au format `XX:XX:XX:XX:XX:XX`.
pub(crate) fn validate_address(address: &str) -> Result<String, String> {
    let address = address.trim().to_ascii_uppercase();
    let valid = address.len() == 17
        && address.bytes().enumerate().all(|(index, byte)| {
            if index % 3 == 2 { byte == b':' } else { byte.is_ascii_hexdigit() }
        });
    if valid { Ok(address) } else { Err("adresse Bluetooth invalide".to_owned()) }
}

/// Connecte un appareil BlueZ appairé via le wrapper root `nsdeck-btmon`.
pub fn connect(address: &str) -> Result<String, String> {
    let address = validate_address(address)?;
    syscmd::sudo_output(BTMON_BIN, &["connect", &address])
}

/// Nom du binaire `bdaddr` provisionné sur la carte (compilé depuis les sources BlueZ,
/// chemin absolu autorisé dans `deploy/sudoers`).
const BDADDR_BIN: &str = "bdaddr";

/// `true` si la sortie de `hcitool con` liste au moins un lien ACL actif (première ligne =
/// en-tête `Connections:`, les suivantes, non vides, décrivent un lien).
fn parse_has_connection(stdout: &str) -> bool {
    stdout.lines().skip(1).any(|line| !line.trim().is_empty())
}

/// `true` si `hcitool con` rapporte au moins un lien ACL actif (ne nécessite pas root).
fn has_active_connection() -> Result<bool, String> {
    let output = std::process::Command::new("hcitool")
        .arg("con")
        .output()
        .map_err(|error| format!("hcitool : {error}"))?;
    if !output.status.success() {
        return Err(format!("hcitool con : {}", String::from_utf8_lossy(&output.stderr).trim()));
    }
    Ok(parse_has_connection(&String::from_utf8_lossy(&output.stdout)))
}

/// F9 — change l'adresse BD_ADDR du contrôleur via `bdaddr` (compilé depuis les sources
/// BlueZ, chemin Broadcom : commande HCI fournisseur `0x0001` puis `-r` pour forcer le reset
/// qui applique le changement, cf. commentaire de tête de fichier).
///
/// # ⚠️ Verdict matériel (docs/jalon0-validation.md, V8) : INOPÉRANT sur ce BCM4356A3
/// Testé en direct sur la carte : la commande vendor est acceptée (rc=0) et `-r` déclenche
/// bien `HCI_Reset` + `ioctl(HCIDEVRESET)` (« Device reset successfully », hci0 reste UP
/// RUNNING, zéro erreur dmesg) — mais la **BD_ADDR ne change pas** (relu par deux voies
/// indépendantes : `hciconfig hci0` et `bdaddr -i hci0`). Adresse probablement figée en
/// OTP/NVRAM sur ce chip. Conséquence positive inattendue : le risque ACL redouté (le reset
/// coupe les liens actifs) ne se matérialise pas non plus, puisque l'écriture elle-même est
/// un no-op — mais la fonctionnalité F9 reste une impasse par cette voie sur cette carte.
///
/// # SÉCURITÉ — garde conservée malgré le no-op
/// La garde reste nécessaire : sur un contrôleur où l'écriture *appliquerait* réellement le
/// changement, le `HCI_Reset` qui suit couperait tout lien ACL actif (cf. invariant hci0 en
/// tête de module). **Refusé** si [`has_active_connection`] détecte un lien actif.
pub fn spoof_addr(addr: &str) -> Result<String, String> {
    let addr = validate_address(addr)?;
    if has_active_connection()? {
        return Err("lien Bluetooth actif : spoof d'adresse refusé (risque matériel)".to_owned());
    }
    syscmd::sudo_output(BDADDR_BIN, &["-i", "hci0", "-r", &addr])
}

// ─────────────────────────────────────────────────────────────────────────────
// Enrobages Tauri (commandes asynchrones). L'intégrateur les enregistre dans
// `main.rs` via `tauri::generate_handler![… bt::bt_info, bt::bt_scan, …]`.
// Les fonctions ci-dessus sont bloquantes : on les déporte sur un thread dédié
// pour ne pas geler le runtime async de Tauri (cf. `capture.rs`/`clients.rs`).
// ─────────────────────────────────────────────────────────────────────────────

#[tauri::command]
pub async fn bt_info() -> Result<BtController, String> {
    tauri::async_runtime::spawn_blocking(info).await.map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn bt_scan(secs: Option<u64>) -> Result<Vec<crate::btdecode::BleDevice>, String> {
    let secs = secs.unwrap_or(5);
    tauri::async_runtime::spawn_blocking(move || scan(secs)).await.map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn bt_capture(secs: Option<u64>) -> Result<status::CaptureFile, String> {
    let secs = secs.unwrap_or(10);
    tauri::async_runtime::spawn_blocking(move || capture(secs)).await.map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn bt_advertise(secs: Option<u64>) -> Result<(), String> {
    let secs = secs.unwrap_or(3);
    tauri::async_runtime::spawn_blocking(move || advertise(secs)).await.map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn bt_lmp(handle: u32, data_hex: String) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || lmp(handle, data_hex)).await.map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn bt_connect(address: String) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || connect(&address)).await.map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn bt_spoof(addr: String) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || spoof_addr(&addr)).await.map_err(|e| e.to_string())?
}

/// Garde-fou : n'autorise le décodage que d'un `.btsnoop` situé dans le dossier des captures.
fn ensure_btsnoop(path: &str) -> Result<(), String> {
    let dir = crate::capture::capture_dir()?;
    let p = std::path::Path::new(path);
    let ok = p.starts_with(&dir)
        && p.extension().is_some_and(|e| e == "btsnoop")
        && !path.contains("..");
    if ok { Ok(()) } else { Err("fichier de capture non autorisé".to_owned()) }
}

/// Décode une capture btsnoop (datalink 1002 H4 ou 2001 Monitor) en trames inspectables.
#[tauri::command]
pub async fn bt_decode(path: String) -> Result<Vec<crate::btdecode::BtFrame>, String> {
    ensure_btsnoop(&path)?;
    tauri::async_runtime::spawn_blocking(move || crate::btdecode::decode_btsnoop(&path))
        .await
        .map_err(|e| e.to_string())?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_no_active_connection() {
        assert!(!parse_has_connection("Connections:\n"));
        assert!(!parse_has_connection("Connections:\n\n"));
    }

    #[test]
    fn detects_active_connection() {
        // Format réel de `hcitool con` : "\t< ACL AA:BB:CC:DD:EE:FF handle 42 state 1 lm MASTER"
        let stdout = "Connections:\n\t< ACL AA:BB:CC:DD:EE:FF handle 42 state 1 lm MASTER\n";
        assert!(parse_has_connection(stdout));
    }

    #[test]
    fn spoof_rejects_invalid_address() {
        assert!(spoof_addr("not-an-address").is_err());
    }

    // Échantillon représentatif de `bluetoothctl show` (BlueZ 5.72 ; PII fictive).
    const SHOW_FIXTURE: &str = "\
Controller E4:5F:01:AB:CD:EF (public)
\tName: nsdeck
\tAlias: nsdeck
\tClass: 0x00000000 (0)
\tPowered: yes
\tPowerState: on
\tDiscoverable: no
\tDiscoverableTimeout: 0x000000b4
\tPairable: yes
\tUUID: Generic Access Profile    (00001800-0000-1000-8000-00805f9b34fb)
\tModalias: usb:v1D6Bp0246d0540";

    #[test]
    fn parses_controller_show() {
        let c = parse_info(SHOW_FIXTURE).unwrap();
        assert_eq!(c.address, "E4:5F:01:AB:CD:EF");
        assert_eq!(c.name, "nsdeck");
        assert!(c.powered);
        assert!(!c.discoverable);
        // bluetoothctl show n'expose pas la version → None.
        assert_eq!(c.bluez_version, None);
    }

    #[test]
    fn parses_powered_discoverable_flags() {
        let text = "Controller AA:BB:CC:DD:EE:FF (public)\n\tPowered: no\n\tDiscoverable: yes\n";
        let c = parse_info(text).unwrap();
        assert!(!c.powered);
        assert!(c.discoverable);
        assert_eq!(c.name, ""); // nom absent → vide, pas d'échec
    }

    #[test]
    fn rejects_missing_controller() {
        assert!(parse_info("Agent registered\nno controller here").is_err());
        assert!(parse_info("").is_err());
    }

    #[test]
    fn lmp_accepts_valid() {
        let (opcode, payload) = validate_lmp(1, "04").unwrap();
        assert_eq!(opcode, "01");
        assert_eq!(payload, "04");
        // Casse normalisée en minuscules.
        assert_eq!(validate_lmp(0xFC, "ABcd").unwrap(), ("fc".to_owned(), "abcd".to_owned()));
        // Charge vide autorisée (btmon.sh/lmp.py appliquent leur défaut).
        assert_eq!(validate_lmp(2, "").unwrap(), ("02".to_owned(), String::new()));
        // Longueur maximale (30 chiffres = 15 octets) acceptée.
        assert!(validate_lmp(1, &"ab".repeat(15)).is_ok());
    }

    #[test]
    fn lmp_rejects_odd_length() {
        assert!(validate_lmp(1, "abc").is_err());
        assert!(validate_lmp(1, "0").is_err());
    }

    #[test]
    fn lmp_rejects_non_hex() {
        assert!(validate_lmp(1, "zz").is_err());
        assert!(validate_lmp(1, "0g").is_err());
    }

    #[test]
    fn lmp_rejects_too_long() {
        // 32 chiffres > 30.
        assert!(validate_lmp(1, &"ab".repeat(16)).is_err());
    }

    #[test]
    fn lmp_rejects_handle_out_of_range() {
        assert!(validate_lmp(0x100, "04").is_err());
        assert!(validate_lmp(0xFF, "04").is_ok()); // borne haute valide
    }

    #[test]
    fn validates_bluetooth_addresses() {
        assert_eq!(validate_address("04:03:d6:bb:14:e9").unwrap(), "04:03:D6:BB:14:E9");
        assert!(validate_address("Joy-Con").is_err());
        assert!(validate_address("04:03:D6:BB:14").is_err());
    }
}
