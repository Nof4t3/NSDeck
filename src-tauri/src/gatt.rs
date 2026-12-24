//! F8 — GATT Explorer : connexion BLE (btleplug/BlueZ), énumération des services et
//! caractéristiques, lecture/écriture, souscription aux notifications.
//!
//! Portage de l'adaptateur `btleplug` de HacKor3 (`HacKor3/src/bluetooth.rs::BleAdapter`),
//! dont la connexion + énumération + notification GATT sont déjà **testées sur matériel
//! réel** (`bluetooth_adapter_receives_notification_mh_cb43`). btleplug est une API async
//! pure (BlueZ via D-Bus) : pas de parsing de sortie CLI, pas de `sudo`.
//!
//! # SÉCURITÉ — invariant hci0
//! Une session GATT ouvre un lien ACL actif. Ce module ne touche jamais à l'état up/down
//! du contrôleur `hci0` (cf. `bt.rs`) : ne JAMAIS l'abaisser pendant qu'une session GATT
//! (ou toute autre) est ouverte — crash/reboot possible.
//!
//! # Verrou radio
//! Résoudre une adresse en `Peripheral` exige un scan btleplug, qui se dispute le
//! contrôleur HCI avec le scan BLE existant (`bt::scan`, via `bluetoothctl`/btmon) : la
//! découverte + connexion tient [`crate::bt::SCAN_LOCK`] ; une fois connecté (plus de
//! scan), le verrou est relâché pour ne pas bloquer un `bt_scan` pendant toute la session.

use std::collections::HashMap;
use std::str::FromStr;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use btleplug::api::{
    BDAddr, Central as _, CharPropFlags, Characteristic, Manager as _, Peripheral as _, ScanFilter,
    WriteType,
};
use btleplug::platform::{Adapter, Manager, Peripheral};
use serde::Serialize;
use tokio::sync::OnceCell;

use crate::bt::{validate_address, SCAN_LOCK};

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct GattChar {
    pub uuid: String,
    pub properties: Vec<String>,
    pub descriptors: Vec<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct GattService {
    pub uuid: String,
    pub primary: bool,
    pub characteristics: Vec<GattChar>,
}

static ADAPTER: OnceCell<Adapter> = OnceCell::const_new();

/// Sessions GATT ouvertes, indexées par adresse normalisée (`XX:XX:XX:XX:XX:XX`).
fn connected() -> &'static Mutex<HashMap<String, Peripheral>> {
    static CONNECTED: OnceLock<Mutex<HashMap<String, Peripheral>>> = OnceLock::new();
    CONNECTED.get_or_init(|| Mutex::new(HashMap::new()))
}

async fn adapter() -> Result<Adapter, String> {
    let adapter = ADAPTER
        .get_or_try_init(|| async {
            let manager = Manager::new().await.map_err(|error| error.to_string())?;
            manager
                .adapters()
                .await
                .map_err(|error| error.to_string())?
                .into_iter()
                .next()
                .ok_or_else(|| "aucun adaptateur Bluetooth".to_owned())
        })
        .await?;
    Ok(adapter.clone())
}

/// Traduit les fanions `btleplug` en noms stables pour l'UI (ordre GATT standard).
fn char_properties(flags: CharPropFlags) -> Vec<String> {
    const TABLE: &[(CharPropFlags, &str)] = &[
        (CharPropFlags::BROADCAST, "broadcast"),
        (CharPropFlags::READ, "read"),
        (CharPropFlags::WRITE_WITHOUT_RESPONSE, "write_without_response"),
        (CharPropFlags::WRITE, "write"),
        (CharPropFlags::NOTIFY, "notify"),
        (CharPropFlags::INDICATE, "indicate"),
        (CharPropFlags::AUTHENTICATED_SIGNED_WRITES, "authenticated_signed_writes"),
        (CharPropFlags::EXTENDED_PROPERTIES, "extended_properties"),
    ];
    TABLE.iter().filter(|(flag, _)| flags.contains(*flag)).map(|(_, name)| (*name).to_owned()).collect()
}

fn hex_encode(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_decode(hex: &str) -> Result<Vec<u8>, String> {
    let hex = hex.trim();
    if hex.is_empty() {
        return Ok(Vec::new());
    }
    if hex.len() % 2 != 0 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("données hex invalides (longueur paire, hexadécimal)".to_owned());
    }
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).map_err(|error| error.to_string()))
        .collect()
}

/// Cherche l'appareil d'adresse `target` par scan borné à 8 s (même principe que
/// `HacKor3::BleAdapter::peripheral`, mais par **adresse** — seul identifiant stable déjà
/// connu de l'UI via `bt_scan` — plutôt que par nom annoncé).
async fn find_peripheral(adapter: &Adapter, target: BDAddr) -> Result<Peripheral, String> {
    adapter.start_scan(ScanFilter::default()).await.map_err(|error| error.to_string())?;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
    let found = loop {
        let peripherals = adapter.peripherals().await.map_err(|error| error.to_string())?;
        let mut hit = None;
        for peripheral in peripherals {
            if let Ok(Some(properties)) = peripheral.properties().await {
                if properties.address == target {
                    hit = Some(peripheral);
                    break;
                }
            }
        }
        if hit.is_some() || tokio::time::Instant::now() >= deadline {
            break hit;
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
    };
    let _ = adapter.stop_scan().await;
    found.ok_or_else(|| format!("périphérique BLE introuvable à l'adresse {target}"))
}

/// Connecte un appareil BLE par adresse et garde la session ouverte pour les appels
/// suivants (`enumerate`/`read`/`write`/`subscribe`).
pub async fn connect(address: &str) -> Result<(), String> {
    let address = validate_address(address)?;
    let target = BDAddr::from_str(&address).map_err(|error| error.to_string())?;

    let central = adapter().await?;
    let peripheral = {
        let _guard = SCAN_LOCK.lock().await;
        let peripheral = find_peripheral(&central, target).await?;
        peripheral.connect().await.map_err(|error| error.to_string())?;
        peripheral
    };

    connected().lock().unwrap_or_else(|poisoned| poisoned.into_inner()).insert(address, peripheral);
    Ok(())
}

fn session(address: &str) -> Result<Peripheral, String> {
    connected()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .get(address)
        .cloned()
        .ok_or_else(|| "aucune session GATT ouverte pour cette adresse (connecte d'abord)".to_owned())
}

/// Ferme la session GATT. Ne touche jamais à `hci0` (cf. invariant du module).
pub async fn disconnect(address: &str) -> Result<(), String> {
    let address = validate_address(address)?;
    let peripheral = session(&address)?;
    peripheral.disconnect().await.map_err(|error| error.to_string())?;
    connected().lock().unwrap_or_else(|poisoned| poisoned.into_inner()).remove(&address);
    Ok(())
}

/// Énumère services/caractéristiques/descripteurs d'une session déjà connectée.
pub async fn enumerate(address: &str) -> Result<Vec<GattService>, String> {
    let address = validate_address(address)?;
    let peripheral = session(&address)?;
    peripheral.discover_services().await.map_err(|error| error.to_string())?;

    Ok(peripheral
        .services()
        .into_iter()
        .map(|service| GattService {
            uuid: service.uuid.to_string(),
            primary: service.primary,
            characteristics: service
                .characteristics
                .into_iter()
                .map(|characteristic| GattChar {
                    uuid: characteristic.uuid.to_string(),
                    properties: char_properties(characteristic.properties),
                    descriptors: characteristic
                        .descriptors
                        .into_iter()
                        .map(|descriptor| descriptor.uuid.to_string())
                        .collect(),
                })
                .collect(),
        })
        .collect())
}

fn find_characteristic(peripheral: &Peripheral, char_uuid: &str) -> Result<Characteristic, String> {
    let uuid =
        uuid::Uuid::parse_str(char_uuid).map_err(|_| "UUID de caractéristique invalide".to_owned())?;
    peripheral
        .characteristics()
        .into_iter()
        .find(|characteristic| characteristic.uuid == uuid)
        .ok_or_else(|| "caractéristique introuvable (énumère d'abord)".to_owned())
}

/// Lit une caractéristique ; renvoie la valeur en hexadécimal minuscule.
pub async fn read(address: &str, char_uuid: &str) -> Result<String, String> {
    let address = validate_address(address)?;
    let peripheral = session(&address)?;
    let characteristic = find_characteristic(&peripheral, char_uuid)?;
    let data = peripheral.read(&characteristic).await.map_err(|error| error.to_string())?;
    Ok(hex_encode(&data))
}

/// Écrit une caractéristique (`hex` = charge en hexadécimal). Avec-réponse si la
/// caractéristique l'annonce (`WRITE`), sans-réponse sinon (`WRITE_WITHOUT_RESPONSE`).
pub async fn write(address: &str, char_uuid: &str, hex: &str) -> Result<(), String> {
    let address = validate_address(address)?;
    let peripheral = session(&address)?;
    let characteristic = find_characteristic(&peripheral, char_uuid)?;
    let data = hex_decode(hex)?;
    let write_type = if characteristic.properties.contains(CharPropFlags::WRITE) {
        WriteType::WithResponse
    } else {
        WriteType::WithoutResponse
    };
    peripheral.write(&characteristic, &data, write_type).await.map_err(|error| error.to_string())
}

/// Souscrit aux notifications/indications d'une caractéristique et les relaie vers l'UI
/// via l'évènement `nsdeck-gatt-notify` (`{ address, uuid, data_hex }`), jusqu'à
/// déconnexion ou désinscription (`unsubscribe` non exposé : l'UI ferme via `disconnect`,
/// ce qui met fin au flux de notifications sous-jacent).
pub async fn subscribe(app: tauri::AppHandle, address: &str, char_uuid: &str) -> Result<(), String> {
    use tauri::Emitter as _;

    let address = validate_address(address)?;
    let peripheral = session(&address)?;
    let characteristic = find_characteristic(&peripheral, char_uuid)?;
    peripheral.subscribe(&characteristic).await.map_err(|error| error.to_string())?;

    let mut notifications = peripheral.notifications().await.map_err(|error| error.to_string())?;
    let char_uuid = char_uuid.to_owned();
    tauri::async_runtime::spawn(async move {
        use futures_util::StreamExt as _;
        while let Some(notification) = notifications.next().await {
            if notification.uuid.to_string() != char_uuid {
                continue;
            }
            let _ = app.emit(
                "nsdeck-gatt-notify",
                serde_json::json!({
                    "address": address,
                    "uuid": char_uuid,
                    "data_hex": hex_encode(&notification.value),
                }),
            );
        }
    });
    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────────
// Enrobages Tauri (commandes async — directement, pas de `spawn_blocking` : tout le
// module est déjà non bloquant, cf. `bt.rs` pour le pattern inverse CLI/sudo).
// ─────────────────────────────────────────────────────────────────────────────

#[tauri::command]
pub async fn gatt_connect(address: String) -> Result<(), String> {
    connect(&address).await
}

#[tauri::command]
pub async fn gatt_disconnect(address: String) -> Result<(), String> {
    disconnect(&address).await
}

#[tauri::command]
pub async fn gatt_enumerate(address: String) -> Result<Vec<GattService>, String> {
    enumerate(&address).await
}

#[tauri::command]
pub async fn gatt_read(address: String, char_uuid: String) -> Result<String, String> {
    read(&address, &char_uuid).await
}

#[tauri::command]
pub async fn gatt_write(address: String, char_uuid: String, hex: String) -> Result<(), String> {
    write(&address, &char_uuid, &hex).await
}

#[tauri::command]
pub async fn gatt_subscribe(
    app: tauri::AppHandle,
    address: String,
    char_uuid: String,
) -> Result<(), String> {
    subscribe(app, &address, &char_uuid).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_char_prop_flags_to_stable_names() {
        assert_eq!(char_properties(CharPropFlags::READ), vec!["read"]);
        assert_eq!(
            char_properties(CharPropFlags::WRITE | CharPropFlags::NOTIFY),
            vec!["write", "notify"]
        );
        assert!(char_properties(CharPropFlags::empty()).is_empty());
        assert_eq!(
            char_properties(CharPropFlags::all()),
            vec![
                "broadcast",
                "read",
                "write_without_response",
                "write",
                "notify",
                "indicate",
                "authenticated_signed_writes",
                "extended_properties",
            ]
        );
    }

    #[test]
    fn hex_encode_decode_roundtrip() {
        assert_eq!(hex_encode(&[0x00, 0xab, 0xff]), "00abff");
        assert_eq!(hex_decode("00abFF").unwrap(), vec![0x00, 0xab, 0xff]);
        assert_eq!(hex_decode("").unwrap(), Vec::<u8>::new());
    }

    #[test]
    fn hex_decode_rejects_malformed_input() {
        assert!(hex_decode("abc").is_err()); // longueur impaire
        assert!(hex_decode("zz").is_err()); // non hex
    }

    #[test]
    fn session_rejects_unknown_address() {
        let error = session("00:11:22:33:44:55").unwrap_err();
        assert!(error.contains("aucune session"));
    }
}
