//! Décodage autonome de captures Bluetooth HCI au format **btsnoop**.
//!
//! Ce module est **indépendant de la plate-forme** : il ne lit qu'un fichier btsnoop déjà
//! enregistré, sans aucune dépendance matérielle ni réseau (pas de `pcap`, `btleplug`,
//! `tokio`…). La logique de décodage est **reprise du crate HacKor3** (`src/bluetooth.rs`
//! et `src/capture.rs`) puis intégrée ici en autonome : parseur btsnoop, structure `Frame`,
//! `decode_h4` et ses sous-décodeurs HCI / L2CAP / ATT / SMP / GAP. On en a retiré tout ce
//! qui touchait à libpcap, btleplug, AES/Mars Hydro et au CRC Modbus (hors sujet).
//!
//! Deux ajouts par rapport à HacKor3 : le rapport d'advertising LE expose aussi
//! l'**adresse**, le **type d'adresse** et le **RSSI** (nécessaires pour lister les
//! périphériques BLE) ; et le parseur btsnoop lit en plus les **drapeaux** (sens Tx/Rx) et
//! l'**horodatage** de chaque enregistrement (pour l'offset temporel affiché).
//!
//! Sorties sérialisables (serde) à destination de l'interface :
//! - [`BtFrame`] : une trame décodée, analogue au `Decoded` de `inspect.rs` (numéro, offset
//!   temporel, protocole, résumé lisible, arbre de champs, hexdump) ;
//! - [`BleDevice`] : un périphérique BLE unique agrégé depuis les rapports d'advertising.
//!
//! Formats pris en charge (le datalink est lu dans l'en-tête btsnoop, octets 12..16) :
//! - **H4 / HCI UART (1002)** : chaque charge utile commence déjà par l'octet indicateur H4
//!   (0x01 commande, 0x02 données ACL, 0x04 évènement) ; le sens Tx/Rx vient du bit 0 des
//!   drapeaux. Cas des captures `hcidump`/Android classiques.
//! - **BlueZ Monitor (2001)** : la charge utile ne porte PAS d'indicateur H4 ; le type de
//!   paquet et le sens sont encodés dans l'opcode des drapeaux (`opcode = flags & 0xffff`).
//!   On synthétise l'indicateur H4 depuis l'opcode, puis on décode comme en H4. Les
//!   enregistrements de contrôle/métadonnées (NEW_INDEX, SYSTEM_NOTE, CTRL_*…) sont écartés.
//!   Cas des captures `btmon`.
//!
//! Tout autre datalink est traité comme du H4 (hypothèse par défaut, indicateur présent).

use serde::Serialize;
use std::collections::HashMap;

use crate::btdecode_uuids::SIG_UUIDS;

// ───────────────────────────── Types repris de HacKor3 (capture.rs) ─────────────────────────────

/// Statut de décodage d'une trame (repris de `capture::DecodeStatus` de HacKor3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DecodeStatus {
    Ok,
    Partial,
    Malformed,
    Unsupported,
}

impl DecodeStatus {
    /// Étiquette courte pour l'interface.
    fn label(self) -> &'static str {
        match self {
            DecodeStatus::Ok => "ok",
            DecodeStatus::Partial => "partiel",
            DecodeStatus::Malformed => "malformé",
            DecodeStatus::Unsupported => "non supporté",
        }
    }
}

/// Une trame brute et sa longueur d'origine (repris de `capture::Frame` de HacKor3, sans
/// la partie libpcap). `is_truncated` distingue une trame rognée (snaplen) d'une complète.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Frame {
    bytes: Vec<u8>,
    original_length: usize,
}

impl Frame {
    fn new(bytes: Vec<u8>, original_length: usize) -> Self {
        Self {
            bytes,
            original_length,
        }
    }

    fn is_truncated(&self) -> bool {
        self.bytes.len() < self.original_length
    }
}

/// Un enregistrement btsnoop **brut**, tel que lu du fichier : la charge utile (sans
/// interprétation) et les métadonnées de l'en-tête d'enregistrement.
struct BtsnoopRecord {
    /// Charge utile brute (en H4/1002 elle commence déjà par l'indicateur ; en Monitor/2001
    /// non — l'indicateur est synthétisé plus tard).
    frame: Frame,
    /// Champ « flags » de l'enregistrement. Son sens dépend du datalink :
    /// - H4/1002 : bit 0 = sens (0 = Tx hôte→contrôleur, 1 = Rx).
    /// - Monitor/2001 : `(adapter_index << 16) | opcode`, avec `opcode = flags & 0xffff`.
    flags: u32,
    /// Horodatage en microsecondes (base btsnoop) ; sert à calculer l'offset relatif.
    time_us: i64,
}

/// Une trame HCI **normalisée**, prête pour [`decode_h4`] : sa charge utile commence par
/// l'indicateur H4 (présent en 1002, synthétisé en 2001). Le sens Tx/Rx est déjà résolu selon
/// les règles propres au datalink.
struct HciRecord {
    frame: Frame,
    /// Vrai = Tx (hôte→contrôleur), faux = Rx (contrôleur→hôte).
    sent: bool,
    /// Horodatage en microsecondes (base btsnoop).
    time_us: i64,
}

// ───────────────────────────── Parseur btsnoop (adapté de HacKor3) ─────────────────────────────

/// Parse un conteneur btsnoop en mémoire. Adapté de `capture::BtsnoopAdapter::from_reader`
/// de HacKor3 : même en-tête et même en-tête d'enregistrement 24 o, mais on lit aussi le
/// datalink (octets 12..16 de l'en-tête), les drapeaux (octets 8..12 de chaque enregistrement)
/// et l'horodatage (octets 16..24), tous en gros-boutien. Renvoie le datalink et les
/// enregistrements bruts ; l'interprétation H4 vs Monitor est faite par [`to_hci_records`].
fn parse_btsnoop(data: &[u8]) -> Result<(u32, Vec<BtsnoopRecord>), String> {
    let header = data
        .get(..16)
        .ok_or("en-tête btsnoop trop court")?;
    if &header[..8] != b"btsnoop\0" {
        return Err("en-tête btsnoop invalide".to_owned());
    }
    // header[8..12] = version (attendu 1).
    let datalink = u32::from_be_bytes(header[12..16].try_into().unwrap());

    let mut records = Vec::new();
    let mut offset = 16;
    while offset < data.len() {
        let record_header = data
            .get(offset..offset + 24)
            .ok_or("enregistrement btsnoop tronqué")?;
        let original_length = u32::from_be_bytes(record_header[0..4].try_into().unwrap()) as usize;
        let captured_length = u32::from_be_bytes(record_header[4..8].try_into().unwrap()) as usize;
        let flags = u32::from_be_bytes(record_header[8..12].try_into().unwrap());
        // record_header[12..16] = cumulative drops (ignoré).
        let time_us = i64::from_be_bytes(record_header[16..24].try_into().unwrap());
        offset += 24;
        let bytes = data
            .get(offset..offset + captured_length)
            .ok_or("frame btsnoop tronquée")?
            .to_vec();
        records.push(BtsnoopRecord {
            frame: Frame::new(bytes, original_length),
            flags,
            time_us,
        });
        offset += captured_length;
    }
    Ok((datalink, records))
}

/// Datalink btsnoop du format BlueZ Monitor (`btmon`), où la charge utile ne porte PAS
/// d'indicateur H4 et où le type de paquet est encodé dans l'opcode des drapeaux.
const DATALINK_MONITOR: u32 = 2001;

/// Mappe un opcode du format Monitor (2001) vers `(indicateur H4, sent)`.
///
/// Renvoie `None` pour les enregistrements de contrôle / métadonnées (NEW/DEL_INDEX,
/// OPEN/CLOSE_INDEX, INDEX_INFO, VENDOR_DIAG, SYSTEM_NOTE, USER_LOGGING, CTRL_*…) : ce ne sont
/// pas des paquets HCI et ils doivent être ignorés.
fn monitor_opcode_to_h4(opcode: u16) -> Option<(u8, bool)> {
    match opcode {
        2 => Some((0x01, true)),   // COMMAND_PKT -> HCI command, Tx (hôte→contrôleur)
        3 => Some((0x04, false)),  // EVENT_PKT   -> HCI event,   Rx (contrôleur→hôte)
        4 => Some((0x02, true)),   // ACL_TX_PKT  -> ACL,         Tx
        5 => Some((0x02, false)),  // ACL_RX_PKT  -> ACL,         Rx
        6 => Some((0x03, true)),   // SCO_TX_PKT  -> SCO,         Tx
        7 => Some((0x03, false)),  // SCO_RX_PKT  -> SCO,         Rx
        18 => Some((0x05, true)),  // ISO_TX_PKT  -> ISO,         Tx
        19 => Some((0x05, false)), // ISO_RX_PKT  -> ISO,         Rx
        _ => None,                 // enregistrement de contrôle/métadonnées : ignoré
    }
}

/// Normalise des enregistrements btsnoop bruts en trames HCI prêtes à décoder, selon le
/// datalink du conteneur.
///
/// - **Monitor (2001)** : l'opcode (`flags & 0xffff`) donne le type de paquet et le sens
///   (table [`monitor_opcode_to_h4`]) ; l'indicateur H4 correspondant est **synthétisé** en
///   tête de charge utile. Les enregistrements de contrôle/métadonnées sont **écartés**.
/// - **H4 / HCI UART (1002)** et, par défaut, tout autre datalink : la charge utile commence
///   déjà par l'indicateur H4 ; le sens vient du bit 0 des drapeaux.
fn to_hci_records(datalink: u32, records: Vec<BtsnoopRecord>) -> Vec<HciRecord> {
    match datalink {
        DATALINK_MONITOR => records
            .into_iter()
            .filter_map(|record| {
                let opcode = (record.flags & 0xffff) as u16;
                let (indicator, sent) = monitor_opcode_to_h4(opcode)?;
                // Synthétise l'indicateur H4 en tête pour aligner les offsets sur le H4.
                let mut bytes = Vec::with_capacity(record.frame.bytes.len() + 1);
                bytes.push(indicator);
                bytes.extend_from_slice(&record.frame.bytes);
                let original_length = record.frame.original_length + 1;
                Some(HciRecord {
                    frame: Frame::new(bytes, original_length),
                    sent,
                    time_us: record.time_us,
                })
            })
            .collect(),
        _ => records
            .into_iter()
            .map(|record| HciRecord {
                sent: record.flags & 0x01 == 0,
                frame: record.frame,
                time_us: record.time_us,
            })
            .collect(),
    }
}

// ───────────────────────────── Décodage H4 / HCI (repris de HacKor3 bluetooth.rs) ─────────────────────────────

/// Résultat du décodage champ par champ d'une trame H4 (repris de `bluetooth::Packet` de
/// HacKor3). Ajouts par rapport à l'original : `gap_address`, `gap_addr_type`, `gap_rssi`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Packet {
    status: DecodeStatus,
    /// Indicateur H4 : 0x01 commande, 0x02 données ACL, 0x04 évènement.
    packet_type: Option<u8>,
    event_code: Option<u8>,
    opcode: Option<u16>,
    /// Identifiant de canal L2CAP d'un paquet de données ACL.
    l2cap_cid: Option<u16>,
    att_opcode: Option<u8>,
    att_handle: Option<u16>,
    att_error: Option<u8>,
    smp_code: Option<u8>,
    smp_reason: Option<u8>,
    /// Type d'évènement d'advertising d'un LE Advertising Report (LE Meta).
    gap_event_type: Option<u8>,
    gap_flags: Option<u8>,
    gap_name: Option<String>,
    /// Adresse publicitaire formatée `aa:bb:cc:dd:ee:ff` (ajout NSDeck).
    gap_address: Option<String>,
    /// Type d'adresse : 0 publique, 1 aléatoire (ajout NSDeck).
    gap_addr_type: Option<u8>,
    /// RSSI du rapport d'advertising, en dBm (octet signé ; ajout NSDeck).
    gap_rssi: Option<i32>,
}

/// Un paquet ne portant qu'un statut et, si connu, son indicateur H4.
fn bare(status: DecodeStatus, packet_type: Option<u8>) -> Packet {
    Packet {
        status,
        packet_type,
        event_code: None,
        opcode: None,
        l2cap_cid: None,
        att_opcode: None,
        att_handle: None,
        att_error: None,
        smp_code: None,
        smp_reason: None,
        gap_event_type: None,
        gap_flags: None,
        gap_name: None,
        gap_address: None,
        gap_addr_type: None,
        gap_rssi: None,
    }
}

/// Décode une trame H4 selon son octet indicateur (repris de HacKor3).
fn decode_h4(frame: &Frame) -> Packet {
    let Some(&indicator) = frame.bytes.first() else {
        return bare(DecodeStatus::Malformed, None);
    };
    match indicator {
        0x01 => decode_hci_command(frame),
        0x04 => decode_hci_event(frame),
        0x02 => decode_acl_att(frame),
        other => bare(DecodeStatus::Unsupported, Some(other)),
    }
}

/// Décode un paquet de commande HCI (indicateur 0x01) jusqu'à son opcode.
fn decode_hci_command(frame: &Frame) -> Packet {
    let bytes = &frame.bytes;
    if bytes.len() < 3 {
        return bare(DecodeStatus::Malformed, Some(0x01));
    }
    let base = Packet {
        opcode: Some(u16::from_le_bytes([bytes[1], bytes[2]])),
        ..bare(DecodeStatus::Unsupported, Some(0x01))
    };

    let Some(&declared_length) = bytes.get(3) else {
        return Packet {
            status: DecodeStatus::Malformed,
            ..base
        };
    };
    if frame.is_truncated() || declared_length as usize + 4 > bytes.len() {
        return Packet {
            status: DecodeStatus::Partial,
            ..base
        };
    }

    Packet {
        status: DecodeStatus::Ok,
        ..base
    }
}

/// Décode un évènement HCI (indicateur 0x04).
fn decode_hci_event(frame: &Frame) -> Packet {
    let bytes = &frame.bytes;
    if bytes.len() < 3 {
        return bare(DecodeStatus::Malformed, Some(0x04));
    }

    let event_code = bytes[1];
    let declared_length = bytes[2] as usize;
    let base = Packet {
        event_code: Some(event_code),
        ..bare(DecodeStatus::Unsupported, Some(0x04))
    };

    // Évènements décodés plus loin : Command Complete (0x0e) et LE Meta (0x3e).
    let decoded = matches!(event_code, 0x0e | 0x3e);
    if frame.is_truncated() || declared_length + 3 > bytes.len() {
        return if decoded {
            Packet {
                status: DecodeStatus::Partial,
                ..base
            }
        } else {
            base
        };
    }

    match event_code {
        0x0e => decode_command_complete(bytes, base, declared_length),
        0x3e => decode_le_meta(bytes, base),
        _ => base,
    }
}

/// Décode un évènement Command Complete (0x0e) jusqu'à son opcode de commande.
fn decode_command_complete(bytes: &[u8], base: Packet, declared_length: usize) -> Packet {
    let opcode = if declared_length >= 4 {
        Some(u16::from_le_bytes([bytes[4], bytes[5]]))
    } else {
        None
    };

    Packet {
        status: DecodeStatus::Ok,
        opcode,
        ..base
    }
}

/// Décode un évènement LE Meta (0x3e). Seul le sous-évènement LE Advertising Report (0x02)
/// est analysé ; les autres restent « non supporté ».
fn decode_le_meta(bytes: &[u8], base: Packet) -> Packet {
    if bytes.get(3) != Some(&0x02) {
        return base;
    }
    decode_adv_report(bytes, base)
}

/// Décode le premier rapport d'un LE Advertising Report. Repris de HacKor3 (type d'évènement,
/// Flags, Local Name) **et étendu** pour extraire l'adresse, son type et le RSSI.
fn decode_adv_report(bytes: &[u8], base: Packet) -> Packet {
    // Disposition après l'en-tête d'évènement (octet 3) : subevent(3), num_reports(4),
    // event_type(5), address_type(6), address(7..13), data_length(13),
    // advertising data(14..14+len), puis RSSI (octet signé).
    let Some(&event_type) = bytes.get(5) else {
        return Packet {
            status: DecodeStatus::Malformed,
            ..base
        };
    };
    let Some(&addr_type) = bytes.get(6) else {
        return Packet {
            status: DecodeStatus::Malformed,
            ..base
        };
    };
    let Some(address_bytes) = bytes.get(7..13) else {
        return Packet {
            status: DecodeStatus::Malformed,
            ..base
        };
    };
    let Some(&data_length) = bytes.get(13) else {
        return Packet {
            status: DecodeStatus::Malformed,
            ..base
        };
    };
    let Some(data) = bytes.get(14..14 + data_length as usize) else {
        return Packet {
            status: DecodeStatus::Malformed,
            ..base
        };
    };
    // L'adresse HCI est en petit-boutien : on l'inverse pour l'afficher `aa:bb:…:ff`.
    let address = format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        address_bytes[5],
        address_bytes[4],
        address_bytes[3],
        address_bytes[2],
        address_bytes[1],
        address_bytes[0],
    );
    // Le RSSI (octet signé) suit immédiatement les données d'advertising, s'il est présent.
    let rssi = bytes
        .get(14 + data_length as usize)
        .map(|&byte| i32::from(byte as i8));

    let mut flags = None;
    let mut name = None;
    let mut index = 0;
    while index < data.len() {
        let field_length = data[index] as usize;
        if field_length == 0 {
            break; // une longueur nulle marque la fin des données d'advertising
        }
        let Some(&ad_type) = data.get(index + 1) else {
            break;
        };
        let value = &data[index + 2..(index + 1 + field_length).min(data.len())];
        match ad_type {
            // Les Flags tiennent sur un seul octet significatif.
            0x01 => flags = value.first().copied(),
            // Local Name abrégé (0x08) ou complet (0x09).
            0x08 | 0x09 => name = std::str::from_utf8(value).ok().map(str::to_owned),
            _ => {}
        }
        index += 1 + field_length;
    }

    Packet {
        status: DecodeStatus::Ok,
        gap_event_type: Some(event_type),
        gap_flags: flags,
        gap_name: name,
        gap_address: Some(address),
        gap_addr_type: Some(addr_type),
        gap_rssi: rssi,
        ..base
    }
}

/// Décode un paquet de données ACL (indicateur 0x02) et route selon le canal L2CAP.
fn decode_acl_att(frame: &Frame) -> Packet {
    let bytes = &frame.bytes;
    if frame.is_truncated() {
        return bare(DecodeStatus::Partial, Some(0x02));
    }
    // En-tête ACL (indicateur + handle/flags + longueur) = 5 o ; l'en-tête L2CAP de base
    // (longueur + canal) en ajoute 4.
    if bytes.len() < 9 {
        return bare(DecodeStatus::Malformed, Some(0x02));
    }

    let cid = u16::from_le_bytes([bytes[7], bytes[8]]);
    let acl = Packet {
        l2cap_cid: Some(cid),
        ..bare(DecodeStatus::Unsupported, Some(0x02))
    };

    // Canaux décodés jusqu'à leur charge utile : ATT (0x0004) et SMP (0x0006).
    match cid {
        0x0004 => decode_att(frame, acl),
        0x0006 => decode_smp(frame, acl),
        _ => acl,
    }
}

/// Décode la charge utile du protocole d'attributs (canal 0x0004).
fn decode_att(frame: &Frame, acl: Packet) -> Packet {
    let bytes = &frame.bytes;
    let Some(&att_opcode) = bytes.get(9) else {
        return Packet {
            status: DecodeStatus::Malformed,
            ..acl
        };
    };
    let with_opcode = Packet {
        att_opcode: Some(att_opcode),
        ..acl
    };

    match att_opcode {
        // Error Response : opcode de requête (1) + handle (2) + code d'erreur (1).
        0x01 => {
            if bytes.len() < 14 {
                return Packet {
                    status: DecodeStatus::Malformed,
                    ..with_opcode
                };
            }
            Packet {
                status: DecodeStatus::Ok,
                att_handle: Some(u16::from_le_bytes([bytes[11], bytes[12]])),
                att_error: Some(bytes[13]),
                ..with_opcode
            }
        }
        // Opcodes dont la charge utile débute par un handle d'attribut sur 2 octets.
        0x0a | 0x0c | 0x12 | 0x16 | 0x1b | 0x1d | 0x52 => {
            if bytes.len() < 12 {
                return Packet {
                    status: DecodeStatus::Malformed,
                    ..with_opcode
                };
            }
            Packet {
                status: DecodeStatus::Ok,
                att_handle: Some(u16::from_le_bytes([bytes[10], bytes[11]])),
                ..with_opcode
            }
        }
        // Opcode reconnu mais charge utile non décodée plus loin.
        _ => with_opcode,
    }
}

/// Décode la charge utile du gestionnaire de sécurité (canal 0x0006).
fn decode_smp(frame: &Frame, acl: Packet) -> Packet {
    let bytes = &frame.bytes;
    let Some(&code) = bytes.get(9) else {
        return Packet {
            status: DecodeStatus::Malformed,
            ..acl
        };
    };
    let with_code = Packet {
        smp_code: Some(code),
        ..acl
    };

    // Pairing Failed (0x05) porte un unique octet de raison.
    if code == 0x05 {
        let Some(&reason) = bytes.get(10) else {
            return Packet {
                status: DecodeStatus::Malformed,
                ..with_code
            };
        };
        return Packet {
            status: DecodeStatus::Ok,
            smp_reason: Some(reason),
            ..with_code
        };
    }

    with_code
}

// ───────────────────────────── Libellés lisibles (écrits pour NSDeck) ─────────────────────────────

/// Étiquette de protocole d'une trame décodée (`"HCI CMD"`, `"GAP ADV"`, `"ATT"`…).
fn protocol_label(p: &Packet) -> &'static str {
    match p.packet_type {
        Some(0x01) => "HCI CMD",
        Some(0x04) => {
            if p.gap_event_type.is_some() {
                "GAP ADV"
            } else {
                "HCI EVT"
            }
        }
        Some(0x02) => {
            if p.att_opcode.is_some() {
                "ATT"
            } else if p.smp_code.is_some() {
                "SMP"
            } else {
                "L2CAP"
            }
        }
        _ => "HCI",
    }
}

/// Sens de la trame (déjà résolu par [`to_hci_records`] selon le datalink).
fn direction_label(sent: bool) -> &'static str {
    if sent {
        "Tx (hôte→contrôleur)"
    } else {
        "Rx (contrôleur→hôte)"
    }
}

/// Type d'évènement d'advertising LE → sigle lisible.
fn adv_type_label(event_type: u8) -> &'static str {
    match event_type {
        0x00 => "ADV_IND",
        0x01 => "ADV_DIRECT_IND",
        0x02 => "ADV_SCAN_IND",
        0x03 => "ADV_NONCONN_IND",
        0x04 => "SCAN_RSP",
        _ => "ADV_?",
    }
}

/// Type d'adresse Bluetooth LE → libellé.
fn addr_type_label(addr_type: u8) -> &'static str {
    match addr_type {
        0 => "publique",
        1 => "aléatoire",
        _ => "?",
    }
}

/// Nom d'un évènement HCI reconnu.
fn hci_event_name(code: u8) -> &'static str {
    match code {
        0x0e => "Command Complete",
        0x0f => "Command Status",
        0x3e => "LE Meta",
        _ => "Évènement",
    }
}

/// Nom d'un opcode ATT reconnu (sous-ensemble courant).
fn att_opcode_name(opcode: u8) -> &'static str {
    match opcode {
        0x01 => "Error Response",
        0x02 => "Exchange MTU Request",
        0x03 => "Exchange MTU Response",
        0x04 => "Find Information Request",
        0x08 => "Read By Type Request",
        0x09 => "Read By Type Response",
        0x0a => "Read Request",
        0x0b => "Read Response",
        0x0c => "Read Blob Request",
        0x10 => "Read By Group Type Request",
        0x11 => "Read By Group Type Response",
        0x12 => "Write Request",
        0x13 => "Write Response",
        0x16 => "Prepare Write Request",
        0x1b => "Handle Value Notification",
        0x1d => "Handle Value Indication",
        0x52 => "Write Command",
        _ => "Opcode ATT",
    }
}

/// Nom d'une commande SMP reconnue (sous-ensemble courant).
fn smp_code_name(code: u8) -> &'static str {
    match code {
        0x01 => "Pairing Request",
        0x02 => "Pairing Response",
        0x03 => "Pairing Confirm",
        0x04 => "Pairing Random",
        0x05 => "Pairing Failed",
        0x06 => "Encryption Information",
        0x0b => "Pairing Public Key",
        0x0c => "Pairing DHKey Check",
        _ => "Commande SMP",
    }
}

const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

/// Dump hexadécimal canonique (offset, 16 octets/ligne, colonne ASCII) d'une trame.
///
/// Écrit les octets directement (table de nibbles), sans `format!` par octet ni par ligne :
/// une capture volumineuse (ex. 50 000 trames ACL) sinon alloue/libère des millions de
/// `String` jetables rien que pour un dump souvent jamais regardé (docs/revue-performance.md §1).
fn hexdump(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let lines = bytes.len().div_ceil(16);
    let mut out = String::with_capacity(lines * 68);
    let mut hex = String::with_capacity(49);
    let mut ascii = String::with_capacity(16);
    for (i, chunk) in bytes.chunks(16).enumerate() {
        hex.clear();
        ascii.clear();
        for (j, &byte) in chunk.iter().enumerate() {
            if j == 8 {
                hex.push(' ');
            }
            hex.push(HEX_DIGITS[(byte >> 4) as usize] as char);
            hex.push(HEX_DIGITS[(byte & 0x0f) as usize] as char);
            hex.push(' ');
            ascii.push(if (0x20..0x7f).contains(&byte) {
                byte as char
            } else {
                '.'
            });
        }
        let _ = write!(out, "{:04x}  {:<49} {}\n", i * 16, hex, ascii);
    }
    out
}

// ───────────────────────────── Structures sérialisées pour l'interface ─────────────────────────────

/// Un couple (nom, valeur) de l'arbre de champs d'une trame décodée.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct BtField {
    pub name: String,
    pub value: String,
}

impl BtField {
    fn new(name: &str, value: impl Into<String>) -> Self {
        Self {
            name: name.to_owned(),
            value: value.into(),
        }
    }
}

/// Une trame Bluetooth décodée, analogue au `Decoded` de `inspect.rs` mais structurée :
/// numéro, offset temporel (s), protocole, statut, résumé d'une ligne, arbre de champs, hex.
///
/// Sérialisation JSON : champs en snake_case (convention des autres modules NSDeck, qui
/// n'utilisent pas `rename_all`).
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct BtFrame {
    /// Numéro de trame (1-indexé, ordre du fichier).
    pub number: u32,
    /// Offset temporel en secondes relativement à la première trame.
    pub time_offset: f64,
    /// Étiquette de protocole : `HCI CMD`, `HCI EVT`, `L2CAP`, `ATT`, `SMP`, `GAP ADV`.
    pub protocol: String,
    /// Statut de décodage : `ok`, `partiel`, `malformé`, `non supporté`.
    pub status: String,
    /// Résumé lisible d'une ligne.
    pub summary: String,
    /// Arbre (liste) de champs (nom, valeur).
    pub fields: Vec<BtField>,
    /// Dump hexadécimal de la trame.
    pub hex: String,
}

/// Un périphérique BLE unique agrégé depuis les rapports d'advertising LE.
///
/// **Contrat partagé** : un autre module (`crate::bt`) appelle [`ble_devices`] et consomme
/// ce type. Ne pas renommer le type ni ses champs sans coordination.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct BleDevice {
    /// Adresse publicitaire `aa:bb:cc:dd:ee:ff`.
    pub address: String,
    /// Local Name résolu (abrégé ou complet), si vu au moins une fois.
    pub name: Option<String>,
    /// Dernier RSSI observé, en dBm.
    pub rssi: Option<i32>,
    /// Type d'adresse : `publique`, `aléatoire` ou `?`.
    pub addr_type: String,
    /// Dernier type d'évènement d'advertising : `ADV_IND`, `SCAN_RSP`…
    pub adv_type: String,
    /// Nombre de rapports d'advertising vus pour cette adresse.
    pub packets: u32,
}

// ───────────────────────────── Construction d'une BtFrame ─────────────────────────────

/// Construit le résumé et les champs d'une trame décodée.
fn build_frame(number: u32, time_offset: f64, record: &HciRecord, p: &Packet) -> BtFrame {
    let protocol = protocol_label(p);
    let direction = direction_label(record.sent);
    let mut fields = vec![BtField::new("Sens", direction)];
    let summary;

    match protocol {
        "HCI CMD" => {
            let opcode = p.opcode.unwrap_or(0);
            fields.push(BtField::new("Opcode", format!("0x{opcode:04x}")));
            // OGF = 6 bits de poids fort, OCF = 10 bits de poids faible.
            fields.push(BtField::new("OGF", format!("0x{:02x}", opcode >> 10)));
            fields.push(BtField::new("OCF", format!("0x{:03x}", opcode & 0x03ff)));
            summary = format!("Commande HCI opcode 0x{opcode:04x}");
        }
        "HCI EVT" => {
            let code = p.event_code.unwrap_or(0);
            fields.push(BtField::new(
                "Évènement",
                format!("{} (0x{code:02x})", hci_event_name(code)),
            ));
            if let Some(opcode) = p.opcode {
                fields.push(BtField::new("Opcode", format!("0x{opcode:04x}")));
            }
            summary = match p.opcode {
                Some(opcode) => format!("{} — opcode 0x{opcode:04x}", hci_event_name(code)),
                None => format!("Évènement HCI {} (0x{code:02x})", hci_event_name(code)),
            };
        }
        "GAP ADV" => {
            let address = p.gap_address.clone().unwrap_or_default();
            fields.push(BtField::new("Adresse", address.as_str()));
            if let Some(at) = p.gap_addr_type {
                fields.push(BtField::new(
                    "Type d'adresse",
                    format!("{} ({at})", addr_type_label(at)),
                ));
            }
            if let Some(et) = p.gap_event_type {
                fields.push(BtField::new(
                    "Type d'advertising",
                    format!("{} (0x{et:02x})", adv_type_label(et)),
                ));
            }
            if let Some(flags) = p.gap_flags {
                fields.push(BtField::new("Flags", format!("0x{flags:02x}")));
            }
            if let Some(name) = &p.gap_name {
                fields.push(BtField::new("Nom", name.as_str()));
            }
            if let Some(rssi) = p.gap_rssi {
                fields.push(BtField::new("RSSI", format!("{rssi} dBm")));
            }
            let name = p.gap_name.as_deref().unwrap_or("(sans nom)");
            let rssi = p
                .gap_rssi
                .map(|r| format!("{r} dBm"))
                .unwrap_or_else(|| "?".to_owned());
            summary = format!("ADV {address} « {name} » {rssi}");
        }
        "ATT" => {
            if let Some(cid) = p.l2cap_cid {
                fields.push(BtField::new("Canal L2CAP", format!("0x{cid:04x}")));
            }
            let opcode = p.att_opcode.unwrap_or(0);
            fields.push(BtField::new(
                "Opcode ATT",
                format!("{} (0x{opcode:02x})", att_opcode_name(opcode)),
            ));
            if let Some(handle) = p.att_handle {
                fields.push(BtField::new("Handle", format!("0x{handle:04x}")));
            }
            if let Some(error) = p.att_error {
                fields.push(BtField::new("Erreur", format!("0x{error:02x}")));
            }
            summary = match p.att_handle {
                Some(handle) => format!("{} handle 0x{handle:04x}", att_opcode_name(opcode)),
                None => att_opcode_name(opcode).to_owned(),
            };
        }
        "SMP" => {
            if let Some(cid) = p.l2cap_cid {
                fields.push(BtField::new("Canal L2CAP", format!("0x{cid:04x}")));
            }
            let code = p.smp_code.unwrap_or(0);
            fields.push(BtField::new(
                "Commande SMP",
                format!("{} (0x{code:02x})", smp_code_name(code)),
            ));
            if let Some(reason) = p.smp_reason {
                fields.push(BtField::new("Raison", format!("0x{reason:02x}")));
            }
            summary = smp_code_name(code).to_owned();
        }
        _ => {
            // L2CAP (autre canal) ou trame non reconnue.
            if let Some(cid) = p.l2cap_cid {
                fields.push(BtField::new("Canal L2CAP", format!("0x{cid:04x}")));
                summary = format!("L2CAP canal 0x{cid:04x}");
            } else if let Some(indicator) = p.packet_type {
                summary = format!("Trame H4 indicateur 0x{indicator:02x}");
            } else {
                summary = "Trame non décodée".to_owned();
            }
        }
    }

    BtFrame {
        number,
        time_offset,
        protocol: protocol.to_owned(),
        status: p.status.label().to_owned(),
        summary,
        fields,
        hex: hexdump(&record.frame.bytes),
    }
}

// ───────────────────────────── API publique ─────────────────────────────

/// Lit le fichier btsnoop à `path`, parse le conteneur et décode chaque trame HCI.
///
/// Gère les deux datalinks courants : H4/HCI UART (1002) et BlueZ Monitor (2001). En Monitor,
/// l'indicateur H4 est synthétisé et les enregistrements de contrôle/métadonnées sont écartés
/// (ils ne produisent pas de `BtFrame`). Les trames malformées ou non supportées sont
/// **marquées**, jamais abandonnées : une trame illisible n'interrompt pas l'inspection du reste.
pub fn decode_btsnoop(path: &str) -> Result<Vec<BtFrame>, String> {
    let data = std::fs::read(path).map_err(|error| format!("lecture {path} : {error}"))?;
    let (datalink, raw) = parse_btsnoop(&data)?;
    let records = to_hci_records(datalink, raw);
    let base_time = records.first().map(|r| r.time_us).unwrap_or(0);

    let frames = records
        .iter()
        .enumerate()
        .map(|(index, record)| {
            let packet = decode_h4(&record.frame);
            let offset = (record.time_us - base_time) as f64 / 1_000_000.0;
            build_frame(index as u32 + 1, offset, record, &packet)
        })
        .collect();
    Ok(frames)
}

/// Parse une capture btsnoop et collecte les périphériques BLE **uniques** issus des rapports
/// d'advertising LE. Déduplication par adresse ; on conserve le Local Name résolu, le dernier
/// RSSI vu et le dernier type d'advertising ; on compte les rapports par adresse. Tri par RSSI
/// décroissant (adresses sans RSSI en dernier), puis par adresse croissante.
///
/// **Contrat partagé** : signature et type [`BleDevice`] appelés depuis `crate::bt`.
pub fn ble_devices(path: &str) -> Result<Vec<BleDevice>, String> {
    let data = std::fs::read(path).map_err(|error| format!("lecture {path} : {error}"))?;
    let (datalink, raw) = parse_btsnoop(&data)?;
    let records = to_hci_records(datalink, raw);

    let mut devices: HashMap<String, BleDevice> = HashMap::new();
    for record in &records {
        let packet = decode_h4(&record.frame);
        let Some(address) = packet.gap_address.clone() else {
            continue; // seuls les rapports d'advertising LE exposent une adresse
        };
        let entry = devices.entry(address.clone()).or_insert_with(|| BleDevice {
            address,
            name: None,
            rssi: None,
            addr_type: packet
                .gap_addr_type
                .map(|t| addr_type_label(t).to_owned())
                .unwrap_or_else(|| "?".to_owned()),
            adv_type: packet
                .gap_event_type
                .map(|t| adv_type_label(t).to_owned())
                .unwrap_or_else(|| "?".to_owned()),
            packets: 0,
        });
        entry.packets += 1;
        // Le nom résolu est conservé dès qu'on le voit ; on garde le plus récent non vide.
        if let Some(name) = packet.gap_name {
            if !name.is_empty() {
                entry.name = Some(name);
            }
        }
        // RSSI : on garde la dernière valeur observée.
        if let Some(rssi) = packet.gap_rssi {
            entry.rssi = Some(rssi);
        }
        // Type d'adresse / d'advertising : on reflète la dernière observation.
        if let Some(t) = packet.gap_addr_type {
            entry.addr_type = addr_type_label(t).to_owned();
        }
        if let Some(t) = packet.gap_event_type {
            entry.adv_type = adv_type_label(t).to_owned();
        }
    }

    let mut devices: Vec<BleDevice> = devices.into_values().collect();
    // Tri : RSSI décroissant (None = le plus faible), puis adresse croissante.
    devices.sort_by(|a, b| {
        b.rssi
            .unwrap_or(i32::MIN)
            .cmp(&a.rssi.unwrap_or(i32::MIN))
            .then_with(|| a.address.cmp(&b.address))
    });
    Ok(devices)
}

/// Résout un UUID Bluetooth SIG vers son nom lisible via le catalogue [`SIG_UUIDS`].
///
/// Accepte : `"0x180D"`, `"180d"`, `"180D"` (16 bits), `"0000180d"` (32 bits haut nul) et la
/// forme 128 bits de base SIG `"0000180d-0000-1000-8000-00805f9b34fb"`. Renvoie `None` pour un
/// UUID absent du catalogue ou hors de cette base.
pub fn uuid_name(uuid: &str) -> Option<&'static str> {
    let normalized = uuid.trim().to_ascii_lowercase();
    let normalized = normalized.strip_prefix("0x").unwrap_or(&normalized);

    let short: &str = match normalized.len() {
        4 => normalized,
        8 if normalized.starts_with("0000") => &normalized[4..8],
        36 if normalized.starts_with("0000")
            && &normalized[8..] == "-0000-1000-8000-00805f9b34fb" =>
        {
            &normalized[4..8]
        }
        _ => return None,
    };
    if !short.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }

    SIG_UUIDS
        .binary_search_by(|&(catalog, _)| catalog.cmp(short))
        .ok()
        .map(|index| SIG_UUIDS[index].1)
}

// ───────────────────────────── Tests ─────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hexdump_formats_two_lines_with_offset_padding_and_ascii() {
        let mut bytes: Vec<u8> = (0u8..20).collect(); // 20 o -> 2 lignes (16 + 4)
        bytes[1] = b'A'; // 0x41, imprimable
        let out = hexdump(&bytes);
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].starts_with("0000  00 41 02 03 04 05 06 07  08 09 0a 0b 0c 0d 0e 0f "));
        assert!(lines[0].ends_with(".A.............."));
        assert!(lines[1].starts_with("0010  10 11 12 13"));
    }

    #[test]
    fn hexdump_empty_input_produces_empty_string() {
        assert_eq!(hexdump(&[]), "");
    }

    /// Construit un conteneur btsnoop minimal en mémoire à partir d'enregistrements
    /// `(flags, time_us, payload)`.
    fn make_btsnoop(records: &[(u32, i64, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"btsnoop\0");
        out.extend_from_slice(&1u32.to_be_bytes()); // version
        out.extend_from_slice(&1002u32.to_be_bytes()); // datalink H4
        for &(flags, time_us, payload) in records {
            let len = payload.len() as u32;
            out.extend_from_slice(&len.to_be_bytes()); // original length
            out.extend_from_slice(&len.to_be_bytes()); // included length
            out.extend_from_slice(&flags.to_be_bytes()); // flags
            out.extend_from_slice(&0u32.to_be_bytes()); // cumulative drops
            out.extend_from_slice(&time_us.to_be_bytes()); // timestamp µs
            out.extend_from_slice(payload);
        }
        out
    }

    /// Construit un conteneur btsnoop au format **Monitor (2001)** à partir d'enregistrements
    /// `(opcode, time_us, payload)`. Le `payload` ne porte PAS d'indicateur H4 ; l'opcode est
    /// écrit dans le champ flags (adapter_index = 0).
    fn make_monitor_btsnoop(records: &[(u16, i64, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"btsnoop\0");
        out.extend_from_slice(&1u32.to_be_bytes()); // version
        out.extend_from_slice(&2001u32.to_be_bytes()); // datalink Monitor
        for &(opcode, time_us, payload) in records {
            let len = payload.len() as u32;
            out.extend_from_slice(&len.to_be_bytes()); // original length
            out.extend_from_slice(&len.to_be_bytes()); // included length
            out.extend_from_slice(&(opcode as u32).to_be_bytes()); // flags = (0 << 16) | opcode
            out.extend_from_slice(&0u32.to_be_bytes()); // cumulative drops
            out.extend_from_slice(&time_us.to_be_bytes()); // timestamp µs
            out.extend_from_slice(payload);
        }
        out
    }

    // HCI command : opcode 0x2013 (LE Set Advertising Data), longueur 5, 5 paramètres.
    const HCI_COMMAND: &[u8] = &[0x01, 0x13, 0x20, 0x05, 0x01, 0x02, 0x03, 0x04, 0x05];
    // HCI Command Complete (évènement 0x0e) pour l'opcode 0x0003.
    const HCI_EVENT: &[u8] = &[0x04, 0x0e, 0x04, 0x01, 0x03, 0x00, 0x00];
    // LE Advertising Report (évènement 0x3e, sous-évènement 0x02) : adresse LE 01..06,
    // type publique, Flags 0x06, Local Name complet « MH », RSSI 0xc3 = -61 dBm.
    const LE_ADV_REPORT: &[u8] = &[
        0x04, 0x3e, 0x13, 0x02, 0x01, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x02,
        0x01, 0x06, 0x03, 0x09, 0x4d, 0x48, 0xc3,
    ];

    // Mêmes trames que ci-dessus mais SANS l'indicateur H4 (format Monitor 2001 : l'indicateur
    // est synthétisé depuis l'opcode). `MON_COMMAND` = `HCI_COMMAND[1..]`, `MON_ADV_REPORT`
    // = `LE_ADV_REPORT[1..]`.
    const MON_COMMAND: &[u8] = &[0x13, 0x20, 0x05, 0x01, 0x02, 0x03, 0x04, 0x05];
    const MON_ADV_REPORT: &[u8] = &[
        0x3e, 0x13, 0x02, 0x01, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x02, 0x01,
        0x06, 0x03, 0x09, 0x4d, 0x48, 0xc3,
    ];

    fn sample_capture() -> Vec<u8> {
        make_btsnoop(&[
            (0x02, 0, HCI_COMMAND),         // Tx, commande/évènement
            (0x03, 500_000, HCI_EVENT),     // Rx, commande/évènement, +0,5 s
            (0x03, 1_000_000, LE_ADV_REPORT), // Rx, advertising, +1 s
        ])
    }

    fn write_capture(bytes: &[u8]) -> std::path::PathBuf {
        let mut path = std::env::temp_dir();
        let unique = format!(
            "nsdeck_btdecode_{}_{}.btsnoop",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        path.push(unique);
        std::fs::write(&path, bytes).unwrap();
        path
    }

    #[test]
    fn parse_btsnoop_reads_header_flags_and_time() {
        let (datalink, records) = parse_btsnoop(&sample_capture()).unwrap();
        assert_eq!(datalink, 1002);
        assert_eq!(records.len(), 3);
        assert_eq!(records[0].frame.bytes, HCI_COMMAND);
        assert_eq!(records[0].flags, 0x02);
        assert_eq!(records[0].time_us, 0);
        assert_eq!(records[2].flags, 0x03);
        assert_eq!(records[2].time_us, 1_000_000);
    }

    #[test]
    fn parse_btsnoop_rejects_bad_magic() {
        let mut bytes = sample_capture();
        bytes[0] = b'x';
        assert!(parse_btsnoop(&bytes).is_err());
        // En-tête trop court.
        assert!(parse_btsnoop(b"btsnoop").is_err());
    }

    #[test]
    fn decode_btsnoop_decodes_each_frame() {
        let path = write_capture(&sample_capture());
        let frames = decode_btsnoop(path.to_str().unwrap()).unwrap();
        let _ = std::fs::remove_file(&path);

        assert_eq!(frames.len(), 3);

        // Trame 1 : commande HCI.
        assert_eq!(frames[0].number, 1);
        assert_eq!(frames[0].protocol, "HCI CMD");
        assert_eq!(frames[0].status, "ok");
        assert_eq!(frames[0].time_offset, 0.0);
        assert!(frames[0].fields.iter().any(|f| f.name == "Opcode" && f.value == "0x2013"));

        // Trame 2 : Command Complete.
        assert_eq!(frames[1].protocol, "HCI EVT");
        assert_eq!(frames[1].time_offset, 0.5);
        assert!(frames[1].fields.iter().any(|f| f.value == "0x0003"));

        // Trame 3 : rapport d'advertising LE.
        assert_eq!(frames[2].protocol, "GAP ADV");
        assert_eq!(frames[2].time_offset, 1.0);
        assert!(frames[2].fields.iter().any(|f| f.name == "Adresse" && f.value == "06:05:04:03:02:01"));
        assert!(frames[2].fields.iter().any(|f| f.name == "Nom" && f.value == "MH"));
        assert!(frames[2].fields.iter().any(|f| f.name == "RSSI" && f.value == "-61 dBm"));
    }

    #[test]
    fn ble_devices_dedupes_and_aggregates() {
        // Deux rapports de la même adresse : le compteur doit valoir 2, un seul périphérique.
        let path = write_capture(&make_btsnoop(&[
            (0x03, 0, LE_ADV_REPORT),
            (0x02, 0, HCI_COMMAND), // ignoré (pas d'adresse)
            (0x03, 1_000_000, LE_ADV_REPORT),
        ]));
        let devices = ble_devices(path.to_str().unwrap()).unwrap();
        let _ = std::fs::remove_file(&path);

        assert_eq!(devices.len(), 1);
        let d = &devices[0];
        assert_eq!(d.address, "06:05:04:03:02:01");
        assert_eq!(d.name.as_deref(), Some("MH"));
        assert_eq!(d.rssi, Some(-61));
        assert_eq!(d.addr_type, "publique");
        assert_eq!(d.adv_type, "ADV_IND");
        assert_eq!(d.packets, 2);
    }

    #[test]
    fn ble_devices_sorts_by_rssi_descending() {
        // Deux adresses distinctes avec des RSSI différents : -40 doit précéder -80.
        let mut strong = LE_ADV_REPORT.to_vec();
        strong[7] = 0xaa; // adresse différente
        strong[21] = 0xd8; // RSSI -40
        let mut weak = LE_ADV_REPORT.to_vec();
        weak[7] = 0xbb;
        weak[21] = 0xb0; // RSSI -80

        let path = write_capture(&make_btsnoop(&[
            (0x03, 0, &weak),
            (0x03, 0, &strong),
        ]));
        let devices = ble_devices(path.to_str().unwrap()).unwrap();
        let _ = std::fs::remove_file(&path);

        assert_eq!(devices.len(), 2);
        assert_eq!(devices[0].rssi, Some(-40));
        assert_eq!(devices[1].rssi, Some(-80));
    }

    #[test]
    fn uuid_name_accepts_all_forms() {
        assert_eq!(uuid_name("0x180D"), Some("Heart Rate"));
        assert_eq!(uuid_name("180d"), Some("Heart Rate"));
        assert_eq!(uuid_name("180D"), Some("Heart Rate"));
        assert_eq!(uuid_name("0000180d"), Some("Heart Rate"));
        assert_eq!(
            uuid_name("0000180d-0000-1000-8000-00805f9b34fb"),
            Some("Heart Rate")
        );
        assert_eq!(uuid_name("2a37"), Some("Heart Rate Measurement"));
        // Absent du catalogue / hors base SIG.
        assert_eq!(uuid_name("ff01"), None);
        assert_eq!(uuid_name("zzzz"), None);
        assert_eq!(uuid_name("0000180d-0000-1000-8000-ffffffffffff"), None);
    }

    #[test]
    fn uuid_catalog_is_sorted_for_binary_search() {
        assert!(SIG_UUIDS.windows(2).all(|w| w[0].0 < w[1].0));
    }

    #[test]
    fn monitor_2001_synthesizes_indicator_and_skips_metadata() {
        // Capture Monitor : un enregistrement de contrôle (SYSTEM_NOTE=12) à écarter, une
        // COMMAND_PKT (opcode 2) et une EVENT_PKT (opcode 3) portant un LE Advertising Report.
        let path = write_capture(&make_monitor_btsnoop(&[
            (12, 0, b"capture ouverte"),       // SYSTEM_NOTE -> ignoré
            (2, 0, MON_COMMAND),               // COMMAND_PKT -> HCI CMD, Tx
            (3, 1_000_000, MON_ADV_REPORT),    // EVENT_PKT   -> GAP ADV, Rx, +1 s
        ]));
        let frames = decode_btsnoop(path.to_str().unwrap()).unwrap();

        // L'enregistrement de contrôle ne produit pas de BtFrame : il reste 2 trames.
        assert_eq!(frames.len(), 2);

        // Trame 1 : commande HCI, sens Tx déduit de l'opcode (pas des flags), opcode synthétisé.
        assert_eq!(frames[0].protocol, "HCI CMD");
        assert_eq!(frames[0].status, "ok");
        assert_eq!(frames[0].time_offset, 0.0);
        assert!(frames[0]
            .fields
            .iter()
            .any(|f| f.name == "Sens" && f.value.starts_with("Tx")));
        assert!(frames[0]
            .fields
            .iter()
            .any(|f| f.name == "Opcode" && f.value == "0x2013"));

        // Trame 2 : rapport d'advertising LE décodé après synthèse de l'indicateur 0x04.
        assert_eq!(frames[1].protocol, "GAP ADV");
        assert_eq!(frames[1].time_offset, 1.0);
        assert!(frames[1]
            .fields
            .iter()
            .any(|f| f.name == "Sens" && f.value.starts_with("Rx")));
        assert!(frames[1]
            .fields
            .iter()
            .any(|f| f.name == "Adresse" && f.value == "06:05:04:03:02:01"));
        assert!(frames[1].fields.iter().any(|f| f.name == "Nom" && f.value == "MH"));
        assert!(frames[1].fields.iter().any(|f| f.name == "RSSI" && f.value == "-61 dBm"));

        // ble_devices doit aussi fonctionner en 2001.
        let devices = ble_devices(path.to_str().unwrap()).unwrap();
        let _ = std::fs::remove_file(&path);
        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0].address, "06:05:04:03:02:01");
        assert_eq!(devices[0].name.as_deref(), Some("MH"));
        assert_eq!(devices[0].rssi, Some(-61));
        assert_eq!(devices[0].adv_type, "ADV_IND");
    }

    #[test]
    fn monitor_opcode_mapping_covers_packet_types_and_skips_control() {
        assert_eq!(monitor_opcode_to_h4(2), Some((0x01, true)));
        assert_eq!(monitor_opcode_to_h4(3), Some((0x04, false)));
        assert_eq!(monitor_opcode_to_h4(4), Some((0x02, true)));
        assert_eq!(monitor_opcode_to_h4(5), Some((0x02, false)));
        assert_eq!(monitor_opcode_to_h4(18), Some((0x05, true)));
        // Enregistrements de contrôle / métadonnées : aucun paquet HCI.
        for control in [0u16, 1, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17] {
            assert_eq!(monitor_opcode_to_h4(control), None);
        }
    }

    #[test]
    fn empty_capture_decodes_to_nothing() {
        let path = write_capture(&make_btsnoop(&[]));
        assert!(decode_btsnoop(path.to_str().unwrap()).unwrap().is_empty());
        assert!(ble_devices(path.to_str().unwrap()).unwrap().is_empty());
        let _ = std::fs::remove_file(&path);
    }
}
