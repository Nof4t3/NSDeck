//! Scan Wi-Fi 802.11 via `iw dev <if> scan` (mode station, sans moniteur).
//! Parsing porté du code carte : SSID, BSSID, canal/bande (dérivés de la fréquence),
//! RSSI et sécurité (ouvert / WEP / WPA / WPA2 / WPA2-ENT / WPA3).
use std::fs;
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use crate::syscmd;

/// Protected Management Frames (802.11w), lu dans les RSN Capabilities du scan.
/// Un deauth classique (trame unicast) est ignoré par un AP `Required`, souvent
/// aussi par un AP `Capable` si le client l'a négocié — cf. `F6` des specs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Pmf {
    None,
    Capable,
    Required,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Network {
    pub ssid: String,
    pub bssid: String,
    pub band: String,
    pub channel: u32,
    pub rssi: i32,
    pub security: String,
    pub pmf: Pmf,
}

/// Un seul `iw scan` à la fois (le journal et les scans manuels se disputeraient la radio).
static SCAN_LOCK: Mutex<()> = Mutex::new(());

/// Erreur de scan transitoire (radio momentanément occupée), qui justifie une reprise :
/// EBUSY (-16, « resource busy ») et EAGAIN (-11, « temporarily unavailable »).
fn is_transient_scan_error(error: &str) -> bool {
    let e = error.to_lowercase();
    e.contains("busy") || e.contains("temporarily unavailable") || e.contains("(-16)") || e.contains("(-11)")
}

pub fn scan() -> Result<Vec<Network>, String> {
    let _guard = SCAN_LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    let interface = interface()?;
    let stdout = scan_output(&interface)?;
    let mut networks = parse_scan(&stdout);
    networks.sort_by_key(|network| std::cmp::Reverse(network.rssi));
    Ok(networks)
}

/// `iw scan` robuste. Le supplicant déclenche ses propres scans et tente des associations :
/// un scan manuel simultané échoue alors de façon transitoire — « Device or resource busy
/// (-16) » ou « Resource temporarily unavailable (-11) ». On réessaie quelques fois, puis on
/// retombe sur le cache `scan dump` (sans toucher la radio) pour afficher les derniers
/// résultats plutôt qu'une erreur.
fn scan_output(interface: &str) -> Result<String, String> {
    let mut last = String::new();
    for attempt in 0..4u64 {
        match syscmd::sudo_output("iw", &["dev", interface, "scan"]) {
            Ok(out) => return Ok(out),
            Err(error) => {
                let transient = is_transient_scan_error(&error);
                last = error;
                if !transient {
                    return Err(last); // erreur non transitoire : on remonte telle quelle
                }
                std::thread::sleep(std::time::Duration::from_millis(500 * (attempt + 1)));
            }
        }
    }
    // Radio encore occupée après plusieurs tentatives : résultats en cache.
    match syscmd::sudo_output("iw", &["dev", interface, "scan", "dump"]) {
        Ok(out) if !parse_scan(&out).is_empty() => Ok(out),
        _ => Err(last),
    }
}

/// Première interface sans fil gérée ; `NSDECK_WIFI_IF` prioritaire, interfaces moniteur exclues.
pub fn interface() -> Result<String, String> {
    if let Ok(name) = std::env::var("NSDECK_WIFI_IF") {
        if !name.is_empty() {
            return Ok(name);
        }
    }
    let names: Vec<String> = fs::read_dir("/sys/class/net")
        .map_err(|error| error.to_string())?
        .flatten()
        .filter(|entry| entry.path().join("wireless").exists())
        .filter_map(|entry| entry.file_name().into_string().ok())
        .collect();
    pick_interface(names).ok_or_else(|| "aucune interface Wi-Fi détectée".to_owned())
}

fn pick_interface(mut names: Vec<String>) -> Option<String> {
    names.retain(|name| !name.starts_with("nsdeckmon"));
    names.sort();
    names.into_iter().next()
}

fn channel_from_freq(freq: u32) -> (u32, &'static str) {
    match freq {
        2484 => (14, "24g"),
        2400..=2483 => ((freq - 2407) / 5, "24g"),
        5000..=5924 => ((freq - 5000) / 5, "5g"),
        5925..=7125 => ((freq - 5950) / 5, "6g"),
        _ => (0, "5g"),
    }
}

fn decode_ssid(raw: &str) -> String {
    let mut bytes = Vec::with_capacity(raw.len());
    let source = raw.as_bytes();
    let mut index = 0;
    while index < source.len() {
        let escaped = source[index] == b'\\'
            && source.get(index + 1) == Some(&b'x')
            && index + 3 < source.len()
            && source[index + 2].is_ascii_hexdigit()
            && source[index + 3].is_ascii_hexdigit();
        if escaped {
            let value = u8::from_str_radix(&raw[index + 2..index + 4], 16).unwrap_or(0);
            bytes.push(value);
            index += 4;
        } else {
            bytes.push(source[index]);
            index += 1;
        }
    }
    let text = String::from_utf8_lossy(&bytes).into_owned();
    if text.chars().all(|c| c == '\0' || c.is_whitespace()) { String::new() } else { text }
}

fn parse_scan(output: &str) -> Vec<Network> {
    let mut networks: Vec<Network> = Vec::new();
    // (WPA3, WPA2, WPA1, WEP/Privacy, entreprise)
    let mut flags = [false; 5];
    let mut in_rsn = false;
    let mut pmf = Pmf::None;

    fn finish(networks: &mut [Network], flags: &[bool; 5], pmf: Pmf) {
        if let Some(network) = networks.last_mut() {
            network.security = match flags {
                [true, ..] => "WPA3",
                [_, _, _, _, true] => "WPA2-ENT",
                [_, true, ..] => "WPA2",
                [_, _, true, ..] => "WPA",
                [_, _, _, true, _] => "WEP",
                _ => "ouvert",
            }
            .to_owned();
            network.pmf = pmf;
        }
    }

    /// RSN Capabilities : tokens `MFP-required`/`MFP-capable` quand `iw` les imprime,
    /// sinon décodage binaire du mot `(0x....)` (bit6 = MFPR, bit7 = MFPC — 802.11).
    fn parse_pmf_capabilities(line: &str) -> Pmf {
        if line.contains("MFP-required") {
            return Pmf::Required;
        }
        if line.contains("MFP-capable") {
            return Pmf::Capable;
        }
        let hex = line
            .rsplit('(')
            .next()
            .and_then(|s| s.strip_prefix("0x"))
            .and_then(|s| s.split(')').next())
            .and_then(|s| u32::from_str_radix(s, 16).ok());
        match hex {
            Some(value) if value & 0x0040 != 0 => Pmf::Required,
            Some(value) if value & 0x0080 != 0 => Pmf::Capable,
            _ => Pmf::None,
        }
    }

    for line in output.lines() {
        let trimmed = line.trim();
        // En-tête BSS : « BSS aa:bb:..(on wlp1s0) » en colonne 0. On exclut l'IE indentée
        // « BSS Load: » (élément d'info) qui commence aussi par « BSS ».
        let is_bss_header = !line.starts_with([' ', '\t'])
            && trimmed.strip_prefix("BSS ").is_some_and(|r| r.starts_with(|c: char| c.is_ascii_hexdigit()));
        if is_bss_header {
            let rest = trimmed.strip_prefix("BSS ").unwrap();
            finish(&mut networks, &flags, pmf);
            flags = [false; 5];
            in_rsn = false;
            pmf = Pmf::None;
            let bssid = rest
                .split(|c: char| c == '(' || c.is_whitespace())
                .next()
                .unwrap_or_default()
                .to_owned();
            networks.push(Network {
                ssid: String::new(),
                bssid,
                band: "24g".to_owned(),
                channel: 0,
                rssi: 0,
                security: "ouvert".to_owned(),
                pmf: Pmf::None,
            });
            continue;
        }
        let Some(network) = networks.last_mut() else { continue; };
        if let Some(ssid) = trimmed.strip_prefix("SSID: ") {
            network.ssid = decode_ssid(ssid);
        } else if let Some(freq) = trimmed.strip_prefix("freq: ") {
            let freq = freq.split('.').next().unwrap_or_default();
            if let Ok(freq) = freq.trim().parse::<u32>() {
                let (channel, band) = channel_from_freq(freq);
                network.channel = channel;
                network.band = band.to_owned();
            }
        } else if let Some(rssi) = trimmed.strip_prefix("signal: ") {
            if let Some(Ok(value)) = rssi.split_whitespace().next().map(str::parse::<f64>) {
                network.rssi = value.round() as i32;
            }
        } else if trimmed.starts_with("RSN:") {
            in_rsn = true;
            flags[1] = true;
        } else if trimmed.starts_with("WPA:") {
            in_rsn = false;
            flags[2] = true;
        } else if trimmed.starts_with("capability:") && trimmed.contains("Privacy") {
            flags[3] = true;
        } else if let Some(suites) = trimmed.strip_prefix("* Authentication suites:") {
            if in_rsn {
                flags[0] |= suites.contains("SAE");
                flags[4] |= suites.contains("IEEE 802.1X");
            }
        } else if in_rsn && trimmed.starts_with("* Capabilities:") {
            pmf = parse_pmf_capabilities(trimmed);
        }
    }
    finish(&mut networks, &flags, pmf);
    networks
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_bss_channel_security() {
        let out = "BSS 11:22:33:44:55:66(on wlp1s0)\n\tfreq: 5180.0\n\tcapability: ESS Privacy (0x0411)\n\tsignal: -42.00 dBm\n\tSSID: Lab\n\tBSS Load:\n\t\t * station count: 5\n\tRSN:\t * Version: 1\n\t\t * Authentication suites: PSK SAE\nBSS 77:88:99:aa:bb:cc(on wlp1s0)\n\tfreq: 2437\n\tsignal: -70 dBm\n\tSSID: Open";
        let nets = parse_scan(out);
        // L'IE indentée « BSS Load: » ne doit PAS créer un réseau fantôme.
        assert_eq!(nets.len(), 2);
        assert_eq!(nets[0].bssid, "11:22:33:44:55:66");
        assert_eq!(nets[0].channel, 36);
        assert_eq!(nets[0].band, "5g");
        assert_eq!(nets[0].security, "WPA3");
        assert_eq!(nets[0].rssi, -42);
        assert_eq!(nets[1].security, "ouvert");
        assert_eq!(nets[1].channel, 6);
        // Aucune ligne « * Capabilities: » dans la fixture -> pas de PMF.
        assert_eq!(nets[0].pmf, Pmf::None);
        assert_eq!(nets[1].pmf, Pmf::None);
    }

    #[test]
    fn detects_pmf_from_token_or_bitfield() {
        // Relevé réel carte (cf. jalon0) : pas de PMF, juste les RC des deux clés.
        let no_pmf = "BSS 11:11:11:11:11:11(on wlp1s0)\n\tSSID: NoPMF\n\tfreq: 2412\n\tsignal: -50 dBm\n\tRSN:\t * Version: 1\n\t\t * Authentication suites: PSK\n\t\t * Capabilities: 16-PTKSA-RC 1-GTKSA-RC (0x000c)";
        assert_eq!(parse_scan(no_pmf)[0].pmf, Pmf::None);

        // Token explicite, tel qu'imprimé par certaines versions de `iw`.
        let capable = "BSS 22:22:22:22:22:22(on wlp1s0)\n\tSSID: Cap\n\tfreq: 2412\n\tsignal: -50 dBm\n\tRSN:\t * Version: 1\n\t\t * Authentication suites: PSK\n\t\t * Capabilities: 16-PTKSA-RC 1-GTKSA-RC MFP-capable (0x008c)";
        assert_eq!(parse_scan(capable)[0].pmf, Pmf::Capable);

        let required = "BSS 33:33:33:33:33:33(on wlp1s0)\n\tSSID: Req\n\tfreq: 2412\n\tsignal: -50 dBm\n\tRSN:\t * Version: 1\n\t\t * Authentication suites: SAE\n\t\t * Capabilities: 16-PTKSA-RC 1-GTKSA-RC MFP-required MFP-capable (0x00cc)";
        assert_eq!(parse_scan(required)[0].pmf, Pmf::Required);

        // Pas de token, décodage binaire : bit7 seul (0x0080) -> capable.
        let bit_capable = "BSS 44:44:44:44:44:44(on wlp1s0)\n\tSSID: BitCap\n\tfreq: 2412\n\tsignal: -50 dBm\n\tRSN:\t * Version: 1\n\t\t * Authentication suites: PSK\n\t\t * Capabilities: (0x0080)";
        assert_eq!(parse_scan(bit_capable)[0].pmf, Pmf::Capable);

        // Bit6 (0x0040) -> required, même sans bit7 et sans mot-clé.
        let bit_required = "BSS 55:55:55:55:55:55(on wlp1s0)\n\tSSID: BitReq\n\tfreq: 2412\n\tsignal: -50 dBm\n\tRSN:\t * Version: 1\n\t\t * Authentication suites: SAE\n\t\t * Capabilities: (0x0040)";
        assert_eq!(parse_scan(bit_required)[0].pmf, Pmf::Required);

        // Hors RSN (WPA1 pur) : la ligne Capabilities ne doit pas compter.
        let wpa1_only = "BSS 66:66:66:66:66:66(on wlp1s0)\n\tSSID: Legacy\n\tfreq: 2412\n\tsignal: -50 dBm\n\tWPA:\t * Version: 1\n\t\t * Capabilities: (0x00cc)";
        assert_eq!(parse_scan(wpa1_only)[0].pmf, Pmf::None);
    }

    /// Fixture carte (`docs/fixtures/iw-scan-pmf.txt`, hors arbre buildé : contenu copié ici
    /// pour ne pas dépendre d'un chemin relatif au runtime des tests).
    #[test]
    fn matches_card_fixture_iw_scan_pmf() {
        let out = "BSS de:ad:be:ef:00:01(on wlp1s0)\n\tfreq: 2437\n\tsignal: -48.00 dBm\n\tSSID: LabOpen\n\tcapability: ESS (0x0401)\nBSS de:ad:be:ef:00:02(on wlp1s0)\n\tfreq: 2437\n\tsignal: -52.00 dBm\n\tSSID: LabWPA2\n\tcapability: ESS Privacy (0x0411)\n\tRSN:\t * Version: 1\n\t\t * Pairwise ciphers: CCMP\n\t\t * Authentication suites: PSK\n\t\t * Capabilities: 16-PTKSA-RC 1-GTKSA-RC (0x000c)\nBSS de:ad:be:ef:00:03(on wlp1s0)\n\tfreq: 5200\n\tsignal: -60.00 dBm\n\tSSID: LabWPA2-PMFcap\n\tcapability: ESS Privacy (0x0411)\n\tRSN:\t * Version: 1\n\t\t * Pairwise ciphers: CCMP\n\t\t * Authentication suites: PSK\n\t\t * Capabilities: 16-PTKSA-RC 1-GTKSA-RC MFP-capable (0x008c)\nBSS de:ad:be:ef:00:04(on wlp1s0)\n\tfreq: 5220\n\tsignal: -55.00 dBm\n\tSSID: LabWPA3\n\tcapability: ESS Privacy (0x0411)\n\tRSN:\t * Version: 1\n\t\t * Pairwise ciphers: CCMP\n\t\t * Authentication suites: SAE\n\t\t * Capabilities: 16-PTKSA-RC 1-GTKSA-RC MFP-required MFP-capable (0x00cc)";
        let nets = parse_scan(out);
        assert_eq!(nets.len(), 4);
        assert_eq!(nets[0].ssid, "LabOpen");
        assert_eq!(nets[0].pmf, Pmf::None);
        assert_eq!(nets[1].ssid, "LabWPA2");
        assert_eq!(nets[1].security, "WPA2");
        assert_eq!(nets[1].pmf, Pmf::None);
        assert_eq!(nets[2].ssid, "LabWPA2-PMFcap");
        assert_eq!(nets[2].pmf, Pmf::Capable);
        assert_eq!(nets[3].ssid, "LabWPA3");
        assert_eq!(nets[3].security, "WPA3");
        assert_eq!(nets[3].pmf, Pmf::Required);
    }

    #[test]
    fn interface_pick_skips_monitor() {
        assert_eq!(pick_interface(vec!["nsdeckmon0".into(), "wlp1s0".into()]).as_deref(), Some("wlp1s0"));
        assert_eq!(pick_interface(vec!["nsdeckmon0".into()]), None);
    }

    #[test]
    fn decodes_escaped_ssid() {
        assert_eq!(decode_ssid("Caf\\xc3\\xa9"), "Café");
        assert_eq!(decode_ssid("\\x00\\x00"), "");
    }

    #[test]
    fn classifies_transient_scan_errors() {
        assert!(is_transient_scan_error("iw : command failed: Device or resource busy (-16)"));
        assert!(is_transient_scan_error("iw : command failed: Resource temporarily unavailable (-11)"));
        assert!(!is_transient_scan_error("iw : command failed: No such device (-19)"));
        assert!(!is_transient_scan_error("aucune interface Wi-Fi détectée"));
    }
}
