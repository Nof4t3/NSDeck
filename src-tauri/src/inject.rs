//! Primitive d'injection native nexmon (`nexutil -s408`, format « rec »), partagée.
//!
//! Seule voie d'émission 802.11 **prouvée** sur ce build : l'injection standard
//! (libpcap/nl80211) est KO sur nexmon (docs/jalon0-validation.md §V2 — ni
//! aireplay-ng, ni mdk4, ni reaver/bully, ni hcxdumptool ne transmettent), alors
//! que `nexutil -I wlp1s0 -s408 -l <len> -b -v <base64>` émet bien (démontré par
//! le deauth). Le payload est le record « rec » de
//! `tools/nexmon-monitor/tools/inject.py` : radiotap minimal + trame 802.11,
//! encapsulées dans l'enveloppe `rec`.
//!
//! Ce module expose la primitive de façon générique pour que les features natives
//! à venir (PMKID actif, floods, WPS — cf. docs/specs-features-hacktricks.md)
//! composent leurs trames sans redériver le format :
//!
//! - [`radiotap`] : en-tête radiotap minimal (version 0, longueur 9, champ « rate » seul) ;
//! - [`record`]   : enveloppe « rec » nexmon (u16 longueur, 0, type=1, trame, 4×0) ;
//! - [`base64`]   : encodage base64 attendu par `nexutil -v` ;
//! - [`parse_mac`]: « aa:bb:cc:dd:ee:ff » → `[u8; 6]` ;
//! - [`send`]     : émission ponctuelle d'une trame complète (radiotap incluse).
//!
//! [`send`] ne règle PAS le canal : le moniteur doit être actif au canal cible
//! auparavant ([`crate::monitor::on`]) — le canal est global (`nexutil -k`), pas
//! par trame.
use crate::syscmd;

/// Décode une adresse MAC « xx:xx:xx:xx:xx:xx » en 6 octets.
pub fn parse_mac(text: &str) -> Result<[u8; 6], String> {
    let parts: Vec<&str> = text.split(':').collect();
    if parts.len() != 6 {
        return Err(format!("adresse MAC invalide : {text}"));
    }
    let mut mac = [0u8; 6];
    for (i, part) in parts.iter().enumerate() {
        mac[i] = u8::from_str_radix(part, 16).map_err(|_| format!("adresse MAC invalide : {text}"))?;
    }
    Ok(mac)
}

/// Radiotap minimal : version 0, longueur 9, champ « rate » présent (0.5 Mb/s unités).
pub fn radiotap(rate: u8) -> Vec<u8> {
    let mut v = vec![0u8, 0u8];
    v.extend_from_slice(&9u16.to_le_bytes());
    v.extend_from_slice(&0x0000_0004u32.to_le_bytes());
    v.push(rate);
    v
}

/// Enveloppe d'injection nexmon (format `rec` d'inject.py) : u16 len, 0, type=1, trame, 4×0.
pub fn record(frame: &[u8]) -> Vec<u8> {
    let mut r = Vec::with_capacity(8 + frame.len());
    let len = (4 + frame.len()) as u16;
    r.extend_from_slice(&len.to_le_bytes());
    r.push(0);
    r.push(1);
    r.extend_from_slice(frame);
    r.extend_from_slice(&[0, 0, 0, 0]);
    r
}

/// Encodage base64 (sans dépendance) pour le payload `nexutil -v`.
pub fn base64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(T[(n >> 18 & 63) as usize] as char);
        out.push(T[(n >> 12 & 63) as usize] as char);
        out.push(if chunk.len() > 1 { T[(n >> 6 & 63) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { T[(n & 63) as usize] as char } else { '=' });
    }
    out
}

/// Émet une trame 802.11 complète (radiotap + trame MAC, ex. `[radiotap(0x02), …].concat()`)
/// via `nexutil -s408`. Renvoie l'erreur du contrôleur (stderr de nexutil) si l'émission
/// échoue — contrairement au flood de `deauth` (best-effort), les appelants séquentiels
/// veulent connaître l'échec.
pub fn send(frame: &[u8]) -> Result<(), String> {
    let rec = record(frame);
    let length = rec.len().to_string();
    let payload = base64(&rec);
    let output = syscmd::sudo("nexutil")
        .args(["-I", syscmd::WIFI_IF, "-s408", "-l", &length, "-b", "-v", &payload])
        .output()
        .map_err(|error| format!("nexutil : {error}"))?;
    if output.status.success() {
        Ok(())
    } else {
        let err = String::from_utf8_lossy(&output.stderr);
        Err(format!("nexutil -s408 : {}", err.trim()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mac_parsing() {
        assert_eq!(parse_mac("ac:de:48:00:11:22").unwrap(), [0xac, 0xde, 0x48, 0x00, 0x11, 0x22]);
        assert!(parse_mac("nope").is_err());
        assert!(parse_mac("ac:de:48:00:11").is_err());
    }

    #[test]
    fn base64_matches_known_vectors() {
        assert_eq!(base64(b"M"), "TQ==");
        assert_eq!(base64(b"Ma"), "TWE=");
        assert_eq!(base64(b"Man"), "TWFu");
        assert_eq!(base64(&[0x00, 0xff, 0x10]), "AP8Q");
    }

    #[test]
    fn radiotap_minimal_layout() {
        let rt = radiotap(0x02);
        assert_eq!(rt.len(), 9);
        assert_eq!(rt[0], 0); // version
        assert_eq!(u16::from_le_bytes([rt[2], rt[3]]), 9); // longueur totale
        assert_eq!(u32::from_le_bytes([rt[4], rt[5], rt[6], rt[7]]), 4); // bitmap : champ rate seul
        assert_eq!(rt[8], 0x02); // rate 1 Mb/s
    }

    #[test]
    fn record_wraps_frame_with_rec_header() {
        let frame = vec![0xAA, 0xBB, 0xCC, 0xDD];
        let rec = record(&frame);
        assert_eq!(rec.len(), 8 + frame.len());
        assert_eq!(u16::from_le_bytes([rec[0], rec[1]]), 4 + frame.len() as u16);
        assert_eq!(rec[2], 0);
        assert_eq!(rec[3], 1); // type
        assert_eq!(&rec[4..4 + frame.len()], &frame);
        assert_eq!(&rec[4 + frame.len()..], &[0, 0, 0, 0]);
    }

    #[test]
    fn send_payload_is_record_of_full_frame() {
        // Composition attendue des appelants : radiotap + trame, puis enveloppe rec.
        let frame = [radiotap(0x02), vec![0xC0u8, 0x00, 0x00, 0x00]].concat();
        let rec = record(&frame);
        assert_eq!(u16::from_le_bytes([rec[0], rec[1]]), 4 + frame.len() as u16);
        assert_eq!(&rec[4..4 + 9], &radiotap(0x02)); // radiotap en tête du record
    }
}