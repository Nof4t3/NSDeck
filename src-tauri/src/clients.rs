//! Énumération des stations (clients) associées à un BSSID.
//!
//! Méthode « airodump » : on passe en moniteur sur le canal de l'AP, on capture
//! quelques secondes, puis on extrait via tshark les adresses émettrices/réceptrices
//! (`wlan.ta`/`wlan.ra`) des trames dont le BSSID est la cible. Les stations sont
//! toutes les MAC qui dialoguent avec le BSSID sans être le BSSID lui-même, ni une
//! adresse de diffusion/multicast.

use serde::Serialize;
use std::collections::HashMap;
use std::process::Command;
use std::time::Duration;

#[derive(Serialize)]
pub struct Client {
    /// Adresse MAC de la station.
    pub mac: String,
    /// Nombre de trames vues échangées avec le BSSID (indicateur d'activité).
    pub packets: u32,
}

/// Vrai pour une MAC `aa:bb:cc:dd:ee:ff` bien formée.
fn is_mac(s: &str) -> bool {
    let parts: Vec<&str> = s.split(':').collect();
    parts.len() == 6 && parts.iter().all(|p| p.len() == 2 && p.chars().all(|c| c.is_ascii_hexdigit()))
}

/// Vrai pour broadcast (ff:ff:…) ou toute adresse multicast (bit de poids faible
/// du premier octet à 1).
fn is_group(mac: &str) -> bool {
    match u8::from_str_radix(&mac[0..2], 16) {
        Ok(first) => first & 0x01 == 1,
        Err(_) => true,
    }
}

/// Scanne les clients de `bssid` sur `channel` pendant `secs` secondes (2..=20).
pub fn scan(bssid: String, channel: u32, secs: u64) -> Result<Vec<Client>, String> {
    let bssid = bssid.trim().to_lowercase();
    if !is_mac(&bssid) {
        return Err("BSSID invalide".to_owned());
    }
    if !(1..=233).contains(&channel) {
        return Err("canal invalide".to_owned());
    }
    let secs = secs.clamp(2, 20);

    // Moniteur sur le canal cible (bascule nexmon si nécessaire).
    crate::monitor::on(channel)?;

    let dir = crate::capture::capture_dir()?;
    let tmp = dir.join("clients_scan.pcap");
    let tmp_s = tmp.to_string_lossy().into_owned();

    // Capture bornée : tcpdump (sudo) → patch DLT 105 → fichier temporaire.
    let pipeline = format!(
        "LC_ALL=C sudo -n tcpdump -i {iface} -U -w - -s0 2>/dev/null | perl -e '{patch}' > '{tmp}'",
        iface = crate::syscmd::WIFI_IF,
        patch = crate::capture::DLT_PATCH,
        tmp = tmp_s,
    );
    let mut child = Command::new("sh")
        .arg("-c")
        .arg(&pipeline)
        .spawn()
        .map_err(|e| format!("capture clients : {e}"))?;

    std::thread::sleep(Duration::from_secs(secs));

    // Arrêt : tcpdump est le seul process élevé ; la cascade EOF arrête le reste.
    let _ = crate::syscmd::sudo("pkill").args(["-TERM", "-x", "tcpdump"]).status();
    std::thread::sleep(Duration::from_millis(300));
    let _ = crate::syscmd::sudo("pkill").args(["-KILL", "-x", "tcpdump"]).status();
    let _ = child.kill();
    let _ = child.wait();

    // Extraction des stations : adresses TA/RA des trames du BSSID (lecture sans sudo,
    // le fichier appartient à l'utilisateur).
    let output = Command::new("tshark")
        .args([
            "-r",
            &tmp_s,
            "-n",
            "-Y",
            &format!("wlan.bssid=={bssid}"),
            "-T",
            "fields",
            "-e",
            "wlan.ta",
            "-e",
            "wlan.ra",
        ])
        .output()
        .map_err(|e| format!("tshark : {e}"))?;

    let text = String::from_utf8_lossy(&output.stdout);
    let mut counts: HashMap<String, u32> = HashMap::new();
    for line in text.lines() {
        for token in line.split_whitespace() {
            let mac = token.to_lowercase();
            if is_mac(&mac) && mac != bssid && !is_group(&mac) {
                *counts.entry(mac).or_insert(0) += 1;
            }
        }
    }

    let _ = std::fs::remove_file(&tmp);

    let mut clients: Vec<Client> = counts
        .into_iter()
        .map(|(mac, packets)| Client { mac, packets })
        .collect();
    clients.sort_by(|a, b| b.packets.cmp(&a.packets).then(a.mac.cmp(&b.mac)));
    Ok(clients)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mac_validation() {
        assert!(is_mac("aa:bb:cc:dd:ee:ff"));
        assert!(is_mac("00:11:22:33:44:55"));
        assert!(!is_mac("aa:bb:cc:dd:ee"));
        assert!(!is_mac("gg:bb:cc:dd:ee:ff"));
        assert!(!is_mac("aabbccddeeff"));
    }

    #[test]
    fn group_detection() {
        assert!(is_group("ff:ff:ff:ff:ff:ff")); // broadcast
        assert!(is_group("01:00:5e:00:00:fb")); // multicast IPv4
        assert!(is_group("33:33:00:00:00:01")); // multicast IPv6
        assert!(!is_group("a4:2b:8c:19:4f:02")); // unicast
        assert!(!is_group("d8:32:14:d2:12:f1")); // unicast
    }
}
