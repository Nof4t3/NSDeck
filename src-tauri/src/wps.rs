//! F5 (volet passif) — détection WPS via `wash`, sur une capture déjà enregistrée
//! (`wash -f <pcap> -a -j`, mode par défaut « survey » : relecture pure, **aucune**
//! émission). Le mode `-s/--scan` de `wash` sonde activement les AP (transmet) : **jamais
//! utilisé ici**, volontairement — même contrainte transversale n°1 que le reste de F5
//! (Pixie-Dust/brute-force `reaver`/`bully`, hors périmètre tant que l'injection standard
//! n'est pas validée sur ce nexmon, cf. `docs/jalon0-validation.md`).
//!
//! Format JSON (une ligne par AP, `-j`) vérifié en direct sur la carte contre de vraies
//! captures contenant du trafic WPS réel : un AP réellement WPS porte un champ
//! `wps_state`, absent des AP sans WPS (qui n'ont alors que `wps_locked`/`dummy`, valeur
//! `wps_locked:2` générique de « non détecté ») — c'est ce champ qui sert de critère de
//! présence WPS, pas `wps_locked` seul.

use serde::Serialize;
use serde_json::Value;

use crate::inspect::ensure_capture_file;

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct WpsTarget {
    pub bssid: String,
    pub essid: String,
    pub channel: u32,
    /// `true` si `wps_locked == 1` (configuration WPS verrouillée par l'AP).
    pub locked: bool,
    pub manufacturer: Option<String>,
    pub model_name: Option<String>,
    pub device_name: Option<String>,
}

/// Parse la sortie JSON-lines de `wash -j` ; ne garde que les AP avec WPS réellement
/// détecté (présence de `wps_state`), pas les entrées génériques `-a` sans WPS.
pub fn parse_wash_json(ndjson: &str) -> Vec<WpsTarget> {
    ndjson
        .lines()
        .filter_map(|line| {
            let line = line.trim();
            if line.is_empty() {
                return None;
            }
            let value: Value = serde_json::from_str(line).ok()?;
            value.get("wps_state")?;
            let bssid = value.get("bssid")?.as_str()?.to_owned();
            let essid = value.get("essid").and_then(Value::as_str).unwrap_or("").to_owned();
            let channel = value.get("channel").and_then(Value::as_u64).unwrap_or(0) as u32;
            let locked = value.get("wps_locked").and_then(Value::as_u64) == Some(1);
            let manufacturer = value.get("wps_manufacturer").and_then(Value::as_str).map(str::to_owned);
            let model_name = value.get("wps_model_name").and_then(Value::as_str).map(str::to_owned);
            let device_name = value.get("wps_device_name").and_then(Value::as_str).map(str::to_owned);
            Some(WpsTarget { bssid, essid, channel, locked, manufacturer, model_name, device_name })
        })
        .collect()
}

/// Analyse hors-ligne d'une capture déjà enregistrée : aucune émission (mode `-u` par
/// défaut de `wash`, fichier déjà capturé). `-a` pour voir tous les AP (filtré ensuite sur
/// `wps_state` par [`parse_wash_json`]), `-j` pour le JSON stable plutôt que le tableau TTY.
pub fn scan(file: &str) -> Result<Vec<WpsTarget>, String> {
    ensure_capture_file(file)?;
    let output = std::process::Command::new("wash")
        .args(["-f", file, "-a", "-j"])
        .output()
        .map_err(|error| format!("wash introuvable ou inexécutable : {error}"))?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    Ok(parse_wash_json(&stdout))
}

#[tauri::command]
pub async fn wps_scan(file: String) -> Result<Vec<WpsTarget>, String> {
    tauri::async_runtime::spawn_blocking(move || scan(&file)).await.map_err(|error| error.to_string())?
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Format réel (anonymisé — BSSID/UUID/série fictifs, structure et champs d'origine).
    const FIXTURE: &str = "\
{\"bssid\" : \"DE:AD:BE:EF:00:01\", \"essid\" : \"LabAP\", \"channel\" : 6, \"rssi\" : 0, \"wps_locked\" : 2, \"dummy\": 0}
{\"bssid\" : \"DE:AD:BE:EF:00:02\", \"essid\" : \"LabPrinter\", \"channel\" : 11, \"rssi\" : 0, \"wps_version\" : 32, \"wps_state\" : 2, \"wps_locked\" : 2, \"wps_manufacturer\" : \"Acme\", \"wps_model_name\" : \"Acme Printer\", \"wps_model_number\" : \"X1\", \"wps_device_name\" : \"AcmePrinter\", \"wps_serial\" : \"000000\", \"wps_uuid\" : \"00000000000000000000000000000000\", \"wps_response_type\" : \"03\", \"wps_primary_device_type\" : \"00030050f2040001\", \"wps_config_methods\" : \"4008\", \"dummy\": 0}
{\"bssid\" : \"DE:AD:BE:EF:00:03\", \"essid\" : \"LabRouter\", \"channel\" : 1, \"rssi\" : 0, \"wps_version\" : 32, \"wps_state\" : 2, \"wps_locked\" : 1, \"wps_manufacturer\" : \"Acme\", \"wps_model_name\" : \"Acme Router\", \"wps_model_number\" : \"9\", \"wps_device_name\" : \"AcmeRouter\", \"wps_serial\" : \"000000\", \"wps_uuid\" : \"00000000000000000000000000000000\", \"wps_response_type\" : \"03\", \"wps_primary_device_type\" : \"00060050f2040001\", \"wps_config_methods\" : \"0000\", \"dummy\": 0}";

    #[test]
    fn keeps_only_aps_with_detected_wps_state() {
        let targets = parse_wash_json(FIXTURE);
        assert_eq!(targets.len(), 2); // LabAP exclu : pas de wps_state

        let printer = targets.iter().find(|t| t.essid == "LabPrinter").unwrap();
        assert_eq!(printer.bssid, "DE:AD:BE:EF:00:02");
        assert_eq!(printer.channel, 11);
        assert!(!printer.locked); // wps_locked:2 -> pas verrouillé (seul 1 l'est)
        assert_eq!(printer.manufacturer.as_deref(), Some("Acme"));
        assert_eq!(printer.model_name.as_deref(), Some("Acme Printer"));
    }

    #[test]
    fn detects_locked_wps() {
        let targets = parse_wash_json(FIXTURE);
        let router = targets.iter().find(|t| t.essid == "LabRouter").unwrap();
        assert!(router.locked); // wps_locked:1
    }

    #[test]
    fn ignores_malformed_lines() {
        let targets = parse_wash_json("not json\n\n{\"no_bssid\": true, \"wps_state\": 2}\n");
        assert!(targets.is_empty());
    }
}
