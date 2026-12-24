//! F7 — Rogue AP / point d'accès ouvert ou WPA2, via `hostapd` sur le firmware **station
//! stock** de `wlp1s0` (pas le firmware moniteur nexmon).
//!
//! # Validation matérielle (docs/jalon0-validation.md, V6)
//! `hostapd` pilote lui-même le passage managed→AP de l'interface via nl80211 (et le
//! restaure à l'arrêt) : confirmé **AP-ENABLED** en direct sur la carte, stable 12 s, sans
//! erreur driver. **Mode alterné obligatoire**, PAS de VIF concurrente : une tentative
//! d'ajout d'une 2e interface (`iw … interface add ap0 type __ap`) à côté de `wlp1s0` déjà
//! associé **wedge le firmware** (file de commandes dcmd/escan bloquée en continu), même si
//! `iw phy info` annonce la combinaison managed+AP comme supportée — combo publiée mais non
//! fonctionnelle en pratique sur ce pilote/firmware. Seule récupération : retrait/rescan PCIe
//! (documenté dans le jalon). Ce module n'ouvre donc **jamais** de VIF séparée : il réutilise
//! directement `wlp1s0`, et refuse si le mode moniteur nexmon est actif ([`monitor::active_channel`]).
use std::io::{BufRead, BufReader};
use std::process::{Child, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use serde::Serialize;

use crate::{monitor, syscmd};

const HOSTAPD_BIN: &str = "hostapd";

struct Session {
    child: Child,
    conf_path: std::path::PathBuf,
    info: ApInfo,
}

static SESSION: Mutex<Option<Session>> = Mutex::new(None);

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct ApInfo {
    pub ssid: String,
    pub channel: u32,
    pub open: bool,
}

pub fn status() -> Option<ApInfo> {
    SESSION.lock().ok().and_then(|slot| slot.as_ref().map(|session| session.info.clone()))
}

fn validate_ssid(ssid: &str) -> Result<String, String> {
    let ssid = ssid.trim();
    if ssid.is_empty() || ssid.len() > 32 {
        return Err("SSID : 1 à 32 caractères".to_owned());
    }
    if ssid.bytes().any(|byte| byte == b'\n' || byte == b'\r' || byte == b'"') {
        return Err("SSID : caractères invalides (saut de ligne ou guillemet)".to_owned());
    }
    Ok(ssid.to_owned())
}

/// Canaux retenus pour F7 (2.4 GHz uniquement, valeurs déjà relevées/sûres pour ce pilote
/// — cf. [`monitor::HOP_CHANNELS`] pour le détail des canaux 5 GHz exclus ailleurs).
fn validate_channel(channel: u32) -> Result<u32, String> {
    if (1..=11).contains(&channel) { Ok(channel) } else { Err("canal : 1 à 11 (2.4 GHz)".to_owned()) }
}

fn validate_passphrase(passphrase: &str) -> Result<String, String> {
    if (8..=63).contains(&passphrase.len()) {
        Ok(passphrase.to_owned())
    } else {
        Err("passphrase WPA2 : 8 à 63 caractères".to_owned())
    }
}

/// Construit la config `hostapd` minimale (ouverte, ou WPA2-PSK si `passphrase` fourni).
fn build_conf(ssid: &str, channel: u32, passphrase: Option<&str>) -> String {
    let mut conf = format!(
        "interface={iface}\ndriver=nl80211\nssid={ssid}\nhw_mode=g\nchannel={channel}\nwmm_enabled=1\nignore_broadcast_ssid=0\nauth_algs=1\n",
        iface = syscmd::WIFI_IF,
    );
    if let Some(passphrase) = passphrase {
        conf.push_str("wpa=2\nwpa_key_mgmt=WPA-PSK\nrsn_pairwise=CCMP\n");
        conf.push_str(&format!("wpa_passphrase={passphrase}\n"));
    }
    conf
}

/// Démarre le rogue AP (idempotent : refuse si déjà actif). Coupe d'abord NetworkManager de
/// `wlp1s0` (sinon il se dispute l'interface avec `hostapd`) ; ne touche jamais au moniteur.
pub fn start(ssid: String, channel: u32, passphrase: Option<String>) -> Result<ApInfo, String> {
    let ssid = validate_ssid(&ssid)?;
    let channel = validate_channel(channel)?;
    let passphrase = passphrase.map(|p| validate_passphrase(&p)).transpose()?;

    if monitor::active_channel().is_some() {
        return Err("mode moniteur actif : désactive-le d'abord (modes alternés, jamais concurrents)".to_owned());
    }
    let mut slot = SESSION.lock().map_err(|_| "verrou AP empoisonné")?;
    if slot.is_some() {
        return Err("rogue AP déjà actif : arrête-le d'abord".to_owned());
    }

    let conf_path = std::env::temp_dir().join(format!("nsdeck-ap-{}.conf", std::process::id()));
    let conf = build_conf(&ssid, channel, passphrase.as_deref());
    std::fs::write(&conf_path, conf).map_err(|error| format!("écriture config hostapd : {error}"))?;

    // Libère l'interface de NetworkManager : sinon il tente de la ré-associer sous hostapd.
    let _ = syscmd::sudo_output("nmcli", &["dev", "set", syscmd::WIFI_IF, "managed", "no"]);

    let mut child = syscmd::sudo(HOSTAPD_BIN)
        .arg(&conf_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("hostapd : {error}"))?;

    // Attend soit "AP-ENABLED" (succès), soit la sortie du process (échec), borné à 5 s.
    let enabled = Arc::new(AtomicBool::new(false));
    let failed = Arc::new(AtomicBool::new(false));
    if let Some(stdout) = child.stdout.take() {
        let (enabled, failed) = (enabled.clone(), failed.clone());
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if line.contains("AP-ENABLED") {
                    enabled.store(true, Ordering::Relaxed);
                }
                if line.contains("AP-DISABLED") || line.to_ascii_lowercase().contains("error") {
                    failed.store(true, Ordering::Relaxed);
                }
            }
        });
    }
    drop(child.stderr.take()); // ignoré : hostapd écrit son état sur stdout

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while std::time::Instant::now() < deadline {
        if enabled.load(Ordering::Relaxed) {
            break;
        }
        if failed.load(Ordering::Relaxed) || matches!(child.try_wait(), Ok(Some(_))) {
            let _ = child.kill();
            let _ = child.wait();
            let _ = std::fs::remove_file(&conf_path);
            let _ = syscmd::sudo_output("nmcli", &["dev", "set", syscmd::WIFI_IF, "managed", "yes"]);
            return Err("hostapd n'a pas démarré (config refusée ou interface indisponible)".to_owned());
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }

    let info = ApInfo { ssid, channel, open: passphrase.is_none() };
    let result = info.clone();
    *slot = Some(Session { child, conf_path, info });
    Ok(result)
}

/// Arrête le rogue AP (idempotent) : `sudo pkill -x hostapd` (même schéma que
/// `capture::stop` — le process sudo n'est pas tuable directement par le PID local), puis
/// rend l'interface à NetworkManager.
pub fn stop() {
    let session = SESSION.lock().ok().and_then(|mut slot| slot.take());
    if let Some(mut session) = session {
        let _ = syscmd::sudo("pkill").args(["-TERM", "-x", HOSTAPD_BIN]).output();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(4);
        while std::time::Instant::now() < deadline {
            if matches!(session.child.try_wait(), Ok(Some(_))) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        let _ = syscmd::sudo("pkill").args(["-KILL", "-x", HOSTAPD_BIN]).output();
        let _ = session.child.wait();
        let _ = std::fs::remove_file(&session.conf_path);
        let _ = syscmd::sudo_output("nmcli", &["dev", "set", syscmd::WIFI_IF, "managed", "yes"]);
    }
}

#[tauri::command]
pub async fn ap_start(ssid: String, channel: u32, passphrase: Option<String>) -> Result<ApInfo, String> {
    tauri::async_runtime::spawn_blocking(move || start(ssid, channel, passphrase))
        .await
        .map_err(|error| error.to_string())?
}

#[tauri::command]
pub async fn ap_stop() -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(stop).await.map_err(|error| error.to_string())
}

#[tauri::command]
pub async fn ap_status() -> Result<Option<ApInfo>, String> {
    tauri::async_runtime::spawn_blocking(status).await.map_err(|error| error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_empty_or_oversized_ssid() {
        assert!(validate_ssid("").is_err());
        assert!(validate_ssid(&"A".repeat(33)).is_err());
        assert!(validate_ssid("LabAP").is_ok());
    }

    #[test]
    fn rejects_ssid_with_control_chars() {
        assert!(validate_ssid("Lab\nAP").is_err());
        assert!(validate_ssid("Lab\"AP").is_err());
    }

    #[test]
    fn rejects_out_of_range_channel() {
        assert!(validate_channel(0).is_err());
        assert!(validate_channel(12).is_err());
        assert!(validate_channel(6).is_ok());
    }

    #[test]
    fn rejects_short_or_long_passphrase() {
        assert!(validate_passphrase("short").is_err());
        assert!(validate_passphrase(&"a".repeat(64)).is_err());
        assert!(validate_passphrase("longenough").is_ok());
    }

    #[test]
    fn open_conf_has_no_wpa_lines() {
        let conf = build_conf("LabAP", 6, None);
        assert!(conf.contains("ssid=LabAP"));
        assert!(conf.contains("channel=6"));
        assert!(!conf.contains("wpa="));
    }

    #[test]
    fn wpa_conf_includes_passphrase() {
        let conf = build_conf("LabAP", 6, Some("longenough"));
        assert!(conf.contains("wpa=2"));
        assert!(conf.contains("wpa_passphrase=longenough"));
    }
}
