//! F2 — détection et validation du handshake WPA (4-way) sur une capture déjà
//! enregistrée. Réutilise le pipeline existant : même garde de chemin et même
//! appel `tshark` qu'[`crate::inspect`] (le pcap appartient à l'utilisateur,
//! pas besoin de sudo).
use serde::Serialize;
use std::collections::BTreeMap;

use crate::capture::parse_summary_line;
use crate::inspect::{ensure_capture_file, tshark};

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct HandshakeStatus {
    pub ap: String,
    pub client: String,
    /// Sous-ensemble de {1,2,3,4} vu, trié.
    pub messages: Vec<u8>,
    pub complete: bool,
}

/// Numéro de message EAPOL d'après la colonne Info de tshark, p.ex.
/// « Key (Message 2 of 4) » -> `Some(2)`.
fn message_number(info: &str) -> Option<u8> {
    let after = info.split("Message ").nth(1)?;
    let digits = after.split(|c: char| !c.is_ascii_digit()).next()?;
    digits.parse().ok()
}

/// Regroupe les trames EAPOL d'un résumé tshark par couple (AP, client) et
/// construit l'état du handshake pour chacun. Les messages impairs (M1, M3)
/// viennent de l'AP ; les pairs (M2, M4) du client — convention 4-way WPA.
pub fn parse_handshakes(summary: &str) -> Vec<HandshakeStatus> {
    let mut pairs: BTreeMap<(String, String), Vec<u8>> = BTreeMap::new();
    for line in summary.lines() {
        let Some(packet) = parse_summary_line(line) else { continue };
        if packet.proto != "EAPOL" {
            continue;
        }
        let Some(n) = message_number(&packet.info) else { continue };
        let key = if n % 2 == 1 {
            (packet.src.clone(), packet.dst.clone()) // M1/M3 : src = AP
        } else {
            (packet.dst.clone(), packet.src.clone()) // M2/M4 : dst = AP
        };
        let messages = pairs.entry(key).or_default();
        if !messages.contains(&n) {
            messages.push(n);
        }
    }
    pairs
        .into_iter()
        .map(|((ap, client), mut messages)| {
            messages.sort_unstable();
            let complete = [1u8, 2, 3, 4].iter().all(|m| messages.contains(m));
            HandshakeStatus { ap, client, messages, complete }
        })
        .collect()
}

/// Validation hors-ligne : relit le pcap entier (pas seulement la fenêtre de
/// capture live) et rend l'état de chaque couple (AP, client) observé.
pub fn handshake_check(file: &str) -> Result<Vec<HandshakeStatus>, String> {
    ensure_capture_file(file)?;
    let summary = tshark(&["-r", file, "-n", "-Y", "eapol"])?;
    Ok(parse_handshakes(&summary))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Fixture carte (`docs/fixtures/tshark-eapol.txt`) : 1 handshake complet,
    /// 1 partiel (M1+M2 seulement), du bruit non-EAPOL à ignorer.
    const FIXTURE: &str = "   100 5.100000 de:ad:be:ef:00:02 → ff:ff:ff:ff:ff:ff 802.11 248 Beacon frame, SN=1, SSID=\"LabWPA2\"\n   101 5.123456 de:ad:be:ef:00:02 → 11:22:33:44:55:66 EAPOL 155 Key (Message 1 of 4)\n   102 5.223456 11:22:33:44:55:66 → de:ad:be:ef:00:02 EAPOL 213 Key (Message 2 of 4)\n   103 5.243456 de:ad:be:ef:00:02 → 11:22:33:44:55:66 EAPOL 189 Key (Message 3 of 4)\n   104 5.263456 11:22:33:44:55:66 → de:ad:be:ef:00:02 EAPOL 155 Key (Message 4 of 4)\n   118 5.900000 11:22:33:44:55:66 → de:ad:be:ef:00:02 802.11 86 QoS Data, SN=10\n   120 6.000000 de:ad:be:ef:00:03 → 99:88:77:66:55:44 EAPOL 155 Key (Message 1 of 4)\n   121 6.100000 99:88:77:66:55:44 → de:ad:be:ef:00:03 EAPOL 213 Key (Message 2 of 4)";

    #[test]
    fn extracts_message_number() {
        assert_eq!(message_number("Key (Message 1 of 4)"), Some(1));
        assert_eq!(message_number("Key (Message 4 of 4)"), Some(4));
        assert_eq!(message_number("Beacon frame, SN=1"), None);
    }

    #[test]
    fn matches_card_fixture_complete_and_partial() {
        let statuses = parse_handshakes(FIXTURE);
        assert_eq!(statuses.len(), 2);

        let complete = statuses.iter().find(|s| s.ap == "de:ad:be:ef:00:02").unwrap();
        assert_eq!(complete.client, "11:22:33:44:55:66");
        assert_eq!(complete.messages, vec![1, 2, 3, 4]);
        assert!(complete.complete);

        let partial = statuses.iter().find(|s| s.ap == "de:ad:be:ef:00:03").unwrap();
        assert_eq!(partial.client, "99:88:77:66:55:44");
        assert_eq!(partial.messages, vec![1, 2]);
        assert!(!partial.complete);
    }

    #[test]
    fn ignores_non_eapol_and_dedupes_replays() {
        // Un M1 rejoué deux fois (retransmission AP) ne doit pas fausser l'etat.
        let replay = "   1 0.0 aa:aa:aa:aa:aa:aa → bb:bb:bb:bb:bb:bb EAPOL 155 Key (Message 1 of 4)\n   2 0.1 aa:aa:aa:aa:aa:aa → bb:bb:bb:bb:bb:bb EAPOL 155 Key (Message 1 of 4)";
        let statuses = parse_handshakes(replay);
        assert_eq!(statuses.len(), 1);
        assert_eq!(statuses[0].messages, vec![1]);
        assert!(!statuses[0].complete);
    }
}
