//! F3 — export « crack handoff » (format hashcat `-m 22000`). NSDeck ne crack pas (GPU
//! faible côté carte) : ce module produit le fichier `.22000` à déporter sur une machine
//! GPU (`hashcat -m 22000 fichier.22000 wordlist.txt`). Unifie PMKID (F1) et handshakes
//! EAPOL (F2) via le même outil, `hcxpcapngtool` (installé en utilisateur, pas de sudo).
//!
//! # DLT 105 → radiotap minimal (vérifié en direct sur la carte)
//! `capture::DLT_PATCH` force nos `.pcap` en DLT 105 (IEEE 802.11 **sans** radiotap).
//! Testé contre `hcxpcapngtool` réel sur la carte : il **refuse catégoriquement** ce
//! format (« not available due to missing radiotap header » / « radiotap header is
//! missing! », zéro hash écrit, même avec du vrai trafic WPA dans le fichier). On préfixe
//! donc un en-tête radiotap **minimal** (8 octets, aucun champ présent) à chaque trame
//! avant conversion — revalidé en direct : le fichier patché est alors reconnu
//! (`DLT_IEEE802_11_RADIO (127)`, « 802.11 with radiotap header »). Un `.pcapng` (une
//! autre source, future) est passé tel quel : on suppose son link-type déjà correct.
//!
//! # Comptage des résultats
//! Le récap texte de `hcxpcapngtool` est verbeux et sa formulation varie selon version —
//! pas de fixture carte avec un vrai hash positif pour la figer avec confiance. On compte
//! donc directement les lignes du `.22000` produit (format hashcat stable, un hash par
//! ligne, `WPA*<type>*…` où `01` = PMKID, `02` = EAPOL), plus fiable que parser le récap.
//! `hcxpcapngtool` renvoie un code de sortie non nul même quand il tourne normalement mais
//! ne trouve rien à écrire (vérifié) : on ne traite donc pas ça comme une erreur — seul un
//! échec de lancement du processus l'est. L'absence du fichier de sortie vaut 0 hash.

use std::path::{Path, PathBuf};
use std::process::Command;

use serde::Serialize;

const RADIOTAP_MINIMAL: [u8; 8] = [0, 0, 8, 0, 0, 0, 0, 0]; // version,pad,len=8(LE),present=0(LE)
const DLT_IEEE802_11: u32 = 105;
const DLT_IEEE802_11_RADIO: u32 = 127;
const PCAP_MAGIC_MICRO: u32 = 0xa1b2_c3d4;
const PCAP_MAGIC_NANO: u32 = 0xa1b2_3c4d;

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct ExportResult {
    pub out_path: String,
    pub pmkid_count: usize,
    pub eapol_count: usize,
    pub total_count: usize,
}

/// Réécrit un `.pcap` DLT 105 en DLT 127 en préfixant un en-tête radiotap minimal (8 o,
/// aucun champ présent) devant chaque trame. Sans effet si déjà en DLT 127. Erreur sur
/// tout autre format (magic ou link-type inattendus) — pas de pcapng ici (en-tête distinct).
fn add_minimal_radiotap(bytes: &[u8]) -> Result<Vec<u8>, String> {
    if bytes.len() < 24 {
        return Err("pcap trop court (en-tête global manquant)".to_owned());
    }
    let magic = u32::from_le_bytes(bytes[0..4].try_into().unwrap());
    if magic != PCAP_MAGIC_MICRO && magic != PCAP_MAGIC_NANO {
        return Err("format pcap non reconnu (magic inattendu)".to_owned());
    }
    let linktype = u32::from_le_bytes(bytes[20..24].try_into().unwrap());
    if linktype == DLT_IEEE802_11_RADIO {
        return Ok(bytes.to_vec()); // déjà radiotap : rien à faire
    }
    if linktype != DLT_IEEE802_11 {
        return Err(format!(
            "link-type {linktype} non pris en charge pour l'export (105 ou 127 attendu)"
        ));
    }

    let mut out = Vec::with_capacity(bytes.len() + bytes.len() / 20 + 8);
    out.extend_from_slice(&bytes[0..20]);
    out.extend_from_slice(&DLT_IEEE802_11_RADIO.to_le_bytes());

    let mut offset = 24;
    while offset + 16 <= bytes.len() {
        let ts_sec = &bytes[offset..offset + 4];
        let ts_usec = &bytes[offset + 4..offset + 8];
        let incl_len = u32::from_le_bytes(bytes[offset + 8..offset + 12].try_into().unwrap());
        let orig_len = u32::from_le_bytes(bytes[offset + 12..offset + 16].try_into().unwrap());
        offset += 16;
        let incl_len = incl_len as usize;
        if offset + incl_len > bytes.len() {
            break; // dernier enregistrement tronqué (capture coupée en cours d'écriture) : ignoré
        }
        let packet = &bytes[offset..offset + incl_len];
        offset += incl_len;

        out.extend_from_slice(ts_sec);
        out.extend_from_slice(ts_usec);
        out.extend_from_slice(&(incl_len as u32 + 8).to_le_bytes());
        out.extend_from_slice(&(orig_len + 8).to_le_bytes());
        out.extend_from_slice(&RADIOTAP_MINIMAL);
        out.extend_from_slice(packet);
    }
    Ok(out)
}

/// Compte les lignes `.22000` par type (`01` PMKID, `02` EAPOL) ; `total_count` inclut
/// aussi les types non reconnus (format hashcat susceptible d'évoluer).
fn parse_22000_counts(text: &str) -> (usize, usize, usize) {
    let mut pmkid = 0;
    let mut eapol = 0;
    let mut total = 0;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let mut fields = line.split('*');
        if fields.next() != Some("WPA") {
            continue;
        }
        total += 1;
        match fields.next() {
            Some("01") => pmkid += 1,
            Some("02") => eapol += 1,
            _ => {}
        }
    }
    (pmkid, eapol, total)
}

/// Exporte une capture déjà enregistrée en `.22000` (hashcat `-m 22000`), à côté d'elle
/// (même dossier, même nom de base). `.pcap` → patché en radiotap minimal avant conversion
/// (cf. doc du module) ; `.pcapng` → passé tel quel.
pub fn to_22000(pcap_path: &str) -> Result<ExportResult, String> {
    crate::inspect::ensure_capture_file(pcap_path)?;

    let path = Path::new(pcap_path);
    let is_pcapng = path.extension().is_some_and(|e| e == "pcapng");

    let (input_path, tmp_to_clean): (PathBuf, Option<PathBuf>) = if is_pcapng {
        (path.to_path_buf(), None)
    } else {
        let bytes = std::fs::read(path).map_err(|error| format!("lecture pcap : {error}"))?;
        let patched = add_minimal_radiotap(&bytes)?;
        let tmp = path.with_extension("radiotap.tmp.pcap");
        std::fs::write(&tmp, &patched)
            .map_err(|error| format!("écriture du fichier temporaire : {error}"))?;
        (tmp.clone(), Some(tmp))
    };

    let out_path = path.with_extension("22000");
    let out_path_s = out_path.to_string_lossy().into_owned();

    let spawn_result = Command::new("hcxpcapngtool").arg("-o").arg(&out_path).arg(&input_path).output();

    if let Some(tmp) = tmp_to_clean {
        let _ = std::fs::remove_file(tmp);
    }

    // Seul un échec de LANCEMENT (binaire absent, etc.) est une erreur ; un code de sortie
    // non nul sans ça ne l'est pas (cf. doc du module : hcxpcapngtool le fait même sans
    // problème réel, simplement quand il ne trouve rien à écrire).
    spawn_result.map_err(|error| format!("hcxpcapngtool introuvable ou inexécutable : {error}"))?;

    let (pmkid_count, eapol_count, total_count) = match std::fs::read_to_string(&out_path) {
        Ok(text) => parse_22000_counts(&text),
        Err(_) => (0, 0, 0), // pas de fichier écrit = 0 hash, pas une erreur
    };

    Ok(ExportResult { out_path: out_path_s, pmkid_count, eapol_count, total_count })
}

// ─────────────────────────────────────────────────────────────────────────────
// Enrobage Tauri.
// ─────────────────────────────────────────────────────────────────────────────

#[tauri::command]
pub async fn export_22000(path: String) -> Result<ExportResult, String> {
    tauri::async_runtime::spawn_blocking(move || to_22000(&path))
        .await
        .map_err(|error| error.to_string())?
}

#[cfg(test)]
mod tests {
    use super::*;

    fn minimal_pcap(linktype: u32, packets: &[&[u8]]) -> Vec<u8> {
        let mut data = Vec::new();
        data.extend_from_slice(&PCAP_MAGIC_MICRO.to_le_bytes());
        data.extend_from_slice(&2u16.to_le_bytes()); // version major
        data.extend_from_slice(&4u16.to_le_bytes()); // version minor
        data.extend_from_slice(&0i32.to_le_bytes()); // thiszone
        data.extend_from_slice(&0u32.to_le_bytes()); // sigfigs
        data.extend_from_slice(&262144u32.to_le_bytes()); // snaplen
        data.extend_from_slice(&linktype.to_le_bytes());
        for packet in packets {
            data.extend_from_slice(&0u32.to_le_bytes()); // ts_sec
            data.extend_from_slice(&0u32.to_le_bytes()); // ts_usec
            data.extend_from_slice(&(packet.len() as u32).to_le_bytes()); // incl_len
            data.extend_from_slice(&(packet.len() as u32).to_le_bytes()); // orig_len
            data.extend_from_slice(packet);
        }
        data
    }

    #[test]
    fn prefixes_minimal_radiotap_and_patches_linktype() {
        let input = minimal_pcap(DLT_IEEE802_11, &[&[0xAA, 0xBB, 0xCC], &[0x01]]);
        let patched = add_minimal_radiotap(&input).unwrap();

        // Link-type patché en tête.
        assert_eq!(u32::from_le_bytes(patched[20..24].try_into().unwrap()), DLT_IEEE802_11_RADIO);

        // 1er enregistrement : radiotap (8 o) + trame d'origine (3 o).
        let incl_len = u32::from_le_bytes(patched[24 + 8..24 + 12].try_into().unwrap());
        assert_eq!(incl_len, 8 + 3);
        assert_eq!(&patched[24 + 16..24 + 16 + 8], &RADIOTAP_MINIMAL);
        assert_eq!(&patched[24 + 16 + 8..24 + 16 + 8 + 3], &[0xAA, 0xBB, 0xCC]);
    }

    #[test]
    fn leaves_already_radiotap_pcap_untouched() {
        let input = minimal_pcap(DLT_IEEE802_11_RADIO, &[&[0x01, 0x02]]);
        let patched = add_minimal_radiotap(&input).unwrap();
        assert_eq!(patched, input);
    }

    #[test]
    fn rejects_unsupported_linktype() {
        let input = minimal_pcap(1, &[&[0x00]]); // DLT_EN10MB, hors périmètre
        assert!(add_minimal_radiotap(&input).is_err());
    }

    #[test]
    fn ignores_truncated_trailing_record() {
        let mut input = minimal_pcap(DLT_IEEE802_11, &[&[0xAA, 0xBB]]);
        input.extend_from_slice(&0u32.to_le_bytes()); // ts_sec d'un 2e enregistrement
        input.extend_from_slice(&0u32.to_le_bytes()); // ts_usec
        input.extend_from_slice(&100u32.to_le_bytes()); // incl_len annoncé, jamais fourni
        input.extend_from_slice(&100u32.to_le_bytes());
        // pas de données : enregistrement tronqué, doit être ignoré sans paniquer.
        let patched = add_minimal_radiotap(&input).unwrap();
        let incl_len = u32::from_le_bytes(patched[24 + 8..24 + 12].try_into().unwrap());
        assert_eq!(incl_len, 8 + 2); // seul le 1er enregistrement est présent
    }

    #[test]
    fn counts_22000_lines_by_type() {
        let text = "\
WPA*01*aabbcc*deadbeefca00*112233445566*4c6162*6162636465*0102030405*00
WPA*02*ddeeff*deadbeefca00*112233445567*4c6162*6162636465*0102030405*01
WPA*02*112233*deadbeefca00*112233445568*4c6162*6162636465*0102030405*00

";
        let (pmkid, eapol, total) = parse_22000_counts(text);
        assert_eq!((pmkid, eapol, total), (1, 2, 3));
    }

    #[test]
    fn counts_zero_on_empty_output() {
        assert_eq!(parse_22000_counts(""), (0, 0, 0));
    }
}
