//! F4 (volet passif) — récolte de probe-requests sur une capture déjà enregistrée :
//! liste les appareils à proximité (adresse source) et, quand ils ne sondent pas en
//! wildcard, le SSID recherché (PNL — Preferred Network List). Purement passif (relecture
//! d'un `.pcap` via `tshark`, aucune émission radio) : ne dépend pas de `mdk4` ni de la
//! validation de l'injection standard (contrairement aux autres volets de F4).
//!
//! Format de la colonne Info vérifié en direct sur la carte (tshark 4.2.2, vrai trafic
//! capturé) :
//! ```text
//! Probe Request, SN=625, FN=0, Flags=........, SSID=Wildcard (Broadcast)
//! Probe Request, SN=217, FN=0, Flags=........, SSID=Wildcard (Broadcast)[Malformed Packet]
//! ```
//! Les suffixes `[Malformed Packet...]` sont fréquents sur ce tshark/cette carte (bruit de
//! dissection, pas une vraie erreur) : on tronque dessus. Aucune capture réelle disponible
//! avec un SSID nommé (tous les appareils à proximité sondent en wildcard, comportement
//! courant des téléphones modernes) — le format `SSID=<nom>` suit la même convention, géré
//! symétriquement mais non revalidé contre un vrai appareil.

use std::collections::BTreeMap;

use serde::Serialize;

use crate::capture::parse_summary_line;
use crate::inspect::{ensure_capture_file, tshark};

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct ProbeSighting {
    pub station: String,
    /// SSID recherché (PNL), absent si la station sonde en wildcard (broadcast).
    pub ssid: Option<String>,
    pub count: u32,
}

/// Extrait le SSID de la colonne Info, `None` pour un sondage wildcard/broadcast.
fn parse_ssid_field(info: &str) -> Option<String> {
    let rest = info.split("SSID=").nth(1)?;
    let rest = rest.split('[').next().unwrap_or(rest).trim();
    if rest.is_empty() || rest == "Wildcard (Broadcast)" {
        None
    } else {
        Some(rest.to_owned())
    }
}

/// Regroupe les probe-requests d'un résumé tshark par (station, SSID demandé) et compte
/// les occurrences. Une même station sondant plusieurs SSID donne une entrée par SSID.
pub fn parse_probes(summary: &str) -> Vec<ProbeSighting> {
    let mut counts: BTreeMap<(String, Option<String>), u32> = BTreeMap::new();
    for line in summary.lines() {
        let Some(packet) = parse_summary_line(line) else { continue };
        if packet.proto != "802.11" || !packet.info.starts_with("Probe Request") {
            continue;
        }
        let ssid = parse_ssid_field(&packet.info);
        *counts.entry((packet.src.clone(), ssid)).or_insert(0) += 1;
    }
    counts
        .into_iter()
        .map(|((station, ssid), count)| ProbeSighting { station, ssid, count })
        .collect()
}

/// Analyse hors-ligne d'une capture déjà enregistrée (même garde et même appel `tshark`
/// que `inspect.rs`/`handshake.rs` : pas de duplication).
pub fn harvest(file: &str) -> Result<Vec<ProbeSighting>, String> {
    ensure_capture_file(file)?;
    let summary = tshark(&["-r", file, "-n", "-Y", "wlan.fc.type_subtype==0x04"])?;
    Ok(parse_probes(&summary))
}

#[tauri::command]
pub async fn probe_harvest(file: String) -> Result<Vec<ProbeSighting>, String> {
    tauri::async_runtime::spawn_blocking(move || harvest(&file)).await.map_err(|error| error.to_string())?
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Lignes réelles, capturées sur la carte (tshark 4.2.2 contre du vrai trafic).
    const REAL_FIXTURE: &str = "\
   154  10.516243 dc:97:ba:6f:f1:71 → ff:ff:ff:ff:ff:ff 802.11 286 Probe Request, SN=625, FN=0, Flags=........, SSID=Wildcard (Broadcast)[Malformed Packet: length of contained item exceeds length of containing item]
   158  10.531678 dc:97:ba:6f:f1:71 → ff:ff:ff:ff:ff:ff 802.11 286 Probe Request, SN=626, FN=0, Flags=........, SSID=Wildcard (Broadcast)
   186  11.265155 2e:de:c7:5d:1c:43 → ff:ff:ff:ff:ff:ff 802.11 120 Probe Request, SN=217, FN=0, Flags=........, SSID=Wildcard (Broadcast)
   200  12.000000 dc:97:ba:6f:f1:71 → ff:ff:ff:ff:ff:ff 802.11 128 Beacon frame, SN=10, SSID=\"LabWPA2\"";

    #[test]
    fn counts_wildcard_probes_per_station() {
        let sightings = parse_probes(REAL_FIXTURE);
        assert_eq!(sightings.len(), 2); // 2 stations distinctes, toutes en wildcard

        let s1 = sightings.iter().find(|s| s.station == "dc:97:ba:6f:f1:71").unwrap();
        assert_eq!(s1.ssid, None);
        assert_eq!(s1.count, 2); // 2 probes de cette station dans la fixture

        let s2 = sightings.iter().find(|s| s.station == "2e:de:c7:5d:1c:43").unwrap();
        assert_eq!(s2.ssid, None);
        assert_eq!(s2.count, 1);
    }

    #[test]
    fn ignores_non_probe_frames() {
        // Le Beacon de la fixture (proto 802.11 aussi) ne doit pas être compté.
        let sightings = parse_probes(REAL_FIXTURE);
        let total: u32 = sightings.iter().map(|s| s.count).sum();
        assert_eq!(total, 3); // 2 + 1 probes, le beacon exclu
    }

    #[test]
    fn extracts_named_ssid_pnl() {
        // Format symétrique au cas wildcard, non revalidé contre un vrai appareil (cf. doc
        // du module : aucune capture réelle disponible avec un SSID nommé).
        let line = "   10  1.000000 aa:bb:cc:dd:ee:ff → ff:ff:ff:ff:ff:ff 802.11 120 Probe Request, SN=1, FN=0, Flags=........, SSID=MonReseau[Malformed Packet]";
        let sightings = parse_probes(line);
        assert_eq!(sightings, vec![ProbeSighting {
            station: "aa:bb:cc:dd:ee:ff".to_owned(),
            ssid: Some("MonReseau".to_owned()),
            count: 1,
        }]);
    }

    #[test]
    fn parses_ssid_field_variants() {
        assert_eq!(parse_ssid_field("SSID=Wildcard (Broadcast)"), None);
        assert_eq!(parse_ssid_field("SSID=MaBox[Malformed Packet]"), Some("MaBox".to_owned()));
        assert_eq!(parse_ssid_field("SSID="), None);
        assert_eq!(parse_ssid_field("no ssid here"), None);
    }
}
