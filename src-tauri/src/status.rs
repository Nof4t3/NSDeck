//! État système léger pour l'en-tête et le Hub : batterie réelle, espace de
//! stockage des captures, interface Wi-Fi et canal moniteur courant.
//! Tout est en lecture seule (sysfs + `df`), sans privilège, à l'exception de
//! `delete_capture` qui retire un fichier de `captures/`.

use serde::Serialize;
use std::fs;
use std::path::Path;
use std::process::Command;

const BATTERY: &str = "/sys/class/power_supply/battery";

#[derive(Serialize)]
pub struct SystemStatus {
    /// Niveau de batterie en pourcentage (None si indisponible).
    pub battery_percent: Option<u8>,
    /// État brut sysfs : `Charging`, `Discharging`, `Full`, `Not charging`…
    pub battery_status: String,
    /// Interface Wi-Fi (toujours `wlp1s0` sur cette carte).
    pub iface: String,
    /// Canal moniteur actif, ou None si l'interface est en mode managed.
    pub monitor_channel: Option<u32>,
    /// Octets libres sur le système de fichiers des captures.
    pub free_bytes: u64,
    /// Octets utilisés par les fichiers de capture enregistrés.
    pub used_bytes: u64,
    /// Luminosité du rétroéclairage en pourcentage (None si indisponible).
    pub brightness_percent: Option<u8>,
}

const BACKLIGHT: &str = "/sys/class/backlight/backlight";

/// Lit la luminosité réelle du panneau (brightness / max_brightness).
fn brightness() -> Option<u8> {
    let cur: f64 = fs::read_to_string(format!("{BACKLIGHT}/brightness")).ok()?.trim().parse().ok()?;
    let max: f64 = fs::read_to_string(format!("{BACKLIGHT}/max_brightness")).ok()?.trim().parse().ok()?;
    if max <= 0.0 {
        return None;
    }
    Some((cur / max * 100.0).round().clamp(0.0, 100.0) as u8)
}

/// Un fichier de capture enregistré (dossier `captures/`).
#[derive(Serialize)]
pub struct CaptureFile {
    pub name: String,
    pub path: String,
    pub size: u64,
    /// Famille déduite de l'extension : `802.11`, `EAPOL`, `BLE`, `PCAP`.
    pub kind: String,
    /// Date de modification en secondes Unix (pour le tri et l'affichage).
    pub modified: u64,
}

/// Lit `/sys/class/power_supply/battery/{capacity,status}`.
fn battery() -> (Option<u8>, String) {
    let percent = fs::read_to_string(format!("{BATTERY}/capacity"))
        .ok()
        .and_then(|s| s.trim().parse::<u8>().ok());
    let status = fs::read_to_string(format!("{BATTERY}/status"))
        .ok()
        .map(|s| s.trim().to_owned())
        .unwrap_or_default();
    (percent, status)
}

/// Octets libres du système de fichiers contenant `dir`, via `df -B1`.
fn free_bytes(dir: &Path) -> u64 {
    let out = Command::new("df")
        .args(["-B1", "--output=avail"])
        .arg(dir)
        .output();
    match out {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout)
            .lines()
            .nth(1)
            .and_then(|l| l.trim().parse::<u64>().ok())
            .unwrap_or(0),
        _ => 0,
    }
}

/// Famille d'une capture d'après son extension / nom.
fn kind_of(name: &str) -> &'static str {
    let lower = name.to_ascii_lowercase();
    if lower.ends_with(".22000") || lower.ends_with(".hc22000") || lower.contains("handshake") || lower.contains("eapol") {
        "EAPOL"
    } else if lower.contains("ble") || lower.contains("btle") || lower.contains("bt_") {
        "BLE"
    } else {
        "802.11"
    }
}

/// Liste les captures enregistrées, les plus récentes d'abord.
pub fn list_captures() -> Vec<CaptureFile> {
    let dir = match crate::capture::capture_dir() {
        Ok(d) => d,
        Err(_) => return Vec::new(),
    };
    let mut files: Vec<CaptureFile> = Vec::new();
    let entries = match fs::read_dir(&dir) {
        Ok(e) => e,
        Err(_) => return files,
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let ext_ok = path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| matches!(e.to_ascii_lowercase().as_str(), "pcap" | "pcapng" | "22000" | "hc22000" | "btsnoop"))
            .unwrap_or(false);
        if !ext_ok {
            continue;
        }
        let meta = match entry.metadata() {
            Ok(m) => m,
            Err(_) => continue,
        };
        let name = entry.file_name().to_string_lossy().into_owned();
        let modified = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);
        files.push(CaptureFile {
            kind: kind_of(&name).to_owned(),
            path: path.to_string_lossy().into_owned(),
            name,
            size: meta.len(),
            modified,
        });
    }
    files.sort_by(|a, b| b.modified.cmp(&a.modified));
    files
}

/// Supprime une capture enregistrée. `name` doit être un nom de fichier nu
/// (jamais un chemin) : tout séparateur ou `..` est refusé, et le fichier doit
/// rester dans `captures/` avec une extension connue — même garde que
/// `bt::ensure_btsnoop`, pour ne jamais sortir du dossier de captures.
pub fn delete_capture(name: &str) -> Result<(), String> {
    if name.is_empty() || name.contains('/') || name.contains('\\') || name.contains("..") {
        return Err("nom de fichier invalide".to_owned());
    }
    let ext_ok = Path::new(name)
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| matches!(e.to_ascii_lowercase().as_str(), "pcap" | "pcapng" | "22000" | "hc22000" | "btsnoop"))
        .unwrap_or(false);
    if !ext_ok {
        return Err("type de fichier non autorisé".to_owned());
    }
    let dir = crate::capture::capture_dir()?;
    let path = dir.join(name);
    if !path.starts_with(&dir) {
        return Err("fichier de capture non autorisé".to_owned());
    }
    fs::remove_file(&path).map_err(|error| error.to_string())
}

/// Agrège l'état système pour l'UI.
pub fn status() -> SystemStatus {
    let (battery_percent, battery_status) = battery();
    let dir = crate::capture::capture_dir().ok();
    let free = dir.as_deref().map(free_bytes).unwrap_or(0);
    let used: u64 = list_captures().iter().map(|f| f.size).sum();
    SystemStatus {
        battery_percent,
        battery_status,
        iface: crate::syscmd::WIFI_IF.to_owned(),
        monitor_channel: crate::monitor::active_channel(),
        free_bytes: free,
        used_bytes: used,
        brightness_percent: brightness(),
    }
}
