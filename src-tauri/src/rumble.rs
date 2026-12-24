//! Vibration des Joy-Con / Pro Controller via le retour de force evdev (`FF_RUMBLE`, pilote hid-nintendo).
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::fd::AsRawFd;
use std::thread;
use std::time::Duration;

use serde::Serialize;

const FF_RUMBLE: u16 = 0x50;
const EV_FF: u16 = 0x15;
const EFFECT_SIZE: usize = 48; // sizeof(struct ff_effect) sur Linux 64 bits
const EVENT_SIZE: usize = 24; // sizeof(struct input_event) sur Linux 64 bits
/// _IOW('E', 0x80, struct ff_effect) et _IOW('E', 0x81, int)
const EVIOCSFF: u64 = (1 << 30) | ((EFFECT_SIZE as u64) << 16) | (0x45 << 8) | 0x80;
const EVIOCRMFF: u64 = (1 << 30) | (4 << 16) | (0x45 << 8) | 0x81;

#[derive(Debug, Serialize, Clone, PartialEq)]
pub struct RumbleDevice {
    pub name: String,
    pub path: String,
}

#[derive(Debug, Serialize)]
pub struct RumbleResult {
    pub devices: Vec<String>,
}

fn is_rumble_candidate(name: &str, ff_capabilities: &str) -> bool {
    let nintendo = name.contains("Joy-Con") || name.contains("Pro Controller");
    let has_ff = ff_capabilities
        .split_whitespace()
        .any(|word| u64::from_str_radix(word, 16).is_ok_and(|bits| bits != 0));
    nintendo && has_ff
}

/// Manette Nintendo détectée dans `/sys/class/input` (nœuds IMU exclus).
#[derive(Debug, Serialize, Clone, PartialEq)]
pub struct NintendoDevice {
    pub name: String,
    pub path: String,
    /// "left" | "right" | "other"
    pub side: &'static str,
    pub rumble: bool,
}

/// Côté d'une manette d'après son nom evdev. Un nœud IMU n'est pas un côté jouable.
pub(crate) fn side_from_name(name: &str) -> &'static str {
    if name.contains("(IMU)") {
        "other"
    } else if name.contains("Left Joy-Con") {
        "left"
    } else if name.contains("Right Joy-Con") {
        "right"
    } else {
        "other"
    }
}

pub fn scan_nintendo() -> Vec<NintendoDevice> {
    let Ok(entries) = fs::read_dir("/sys/class/input") else {
        return Vec::new();
    };
    let mut devices: Vec<NintendoDevice> = entries
        .flatten()
        .filter_map(|entry| {
            let file_name = entry.file_name().into_string().ok()?;
            if !file_name.starts_with("event") {
                return None;
            }
            let base = entry.path().join("device");
            let name = fs::read_to_string(base.join("name")).ok()?.trim().to_owned();
            if !(name.contains("Joy-Con") || name.contains("Pro Controller")) || name.contains("(IMU)") {
                return None;
            }
            let ff = fs::read_to_string(base.join("capabilities/ff")).unwrap_or_default();
            let side = side_from_name(&name);
            Some(NintendoDevice { rumble: is_rumble_candidate(&name, &ff), path: format!("/dev/input/{file_name}"), side, name })
        })
        .collect();
    devices.sort_by(|a, b| a.path.cmp(&b.path));
    devices
}

pub fn find_devices() -> Vec<RumbleDevice> {
    let Ok(entries) = fs::read_dir("/sys/class/input") else {
        return Vec::new();
    };
    let mut devices: Vec<RumbleDevice> = entries
        .flatten()
        .filter_map(|entry| {
            let file_name = entry.file_name().into_string().ok()?;
            if !file_name.starts_with("event") {
                return None;
            }
            let base = entry.path().join("device");
            let name = fs::read_to_string(base.join("name")).ok()?.trim().to_owned();
            let ff = fs::read_to_string(base.join("capabilities/ff")).ok()?;
            is_rumble_candidate(&name, &ff).then(|| RumbleDevice { name, path: format!("/dev/input/{file_name}") })
        })
        .collect();
    devices.sort_by(|a, b| a.path.cmp(&b.path));
    devices
}

/// `struct ff_effect` pour un effet RUMBLE (id -1 = à attribuer par le noyau).
fn build_rumble_effect(strong: u16, weak: u16, length_ms: u16) -> [u8; EFFECT_SIZE] {
    let mut bytes = [0_u8; EFFECT_SIZE];
    bytes[0..2].copy_from_slice(&FF_RUMBLE.to_ne_bytes());
    bytes[2..4].copy_from_slice(&(-1_i16).to_ne_bytes());
    bytes[10..12].copy_from_slice(&length_ms.to_ne_bytes()); // replay.length
    bytes[16..18].copy_from_slice(&strong.to_ne_bytes());
    bytes[18..20].copy_from_slice(&weak.to_ne_bytes());
    bytes
}

fn ff_event(effect_id: i16, value: i32) -> [u8; EVENT_SIZE] {
    let mut bytes = [0_u8; EVENT_SIZE]; // horodatage laissé à zéro : le noyau le remplit
    bytes[16..18].copy_from_slice(&EV_FF.to_ne_bytes());
    bytes[18..20].copy_from_slice(&(effect_id as u16).to_ne_bytes());
    bytes[20..24].copy_from_slice(&value.to_ne_bytes());
    bytes
}

fn pulse(device: &RumbleDevice, strong: u16, weak: u16, duration: Duration) -> Result<(), String> {
    if std::mem::size_of::<usize>() != 8 {
        return Err("vibration supportée uniquement sur Linux 64 bits".to_owned());
    }
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&device.path)
        .map_err(|error| format!("{} : {error}", device.path))?;
    let fd = file.as_raw_fd();
    let mut effect = build_rumble_effect(strong, weak, duration.as_millis().min(u16::MAX as u128) as u16);
    // SAFETY: `effect` est un tampon de la taille exacte de `struct ff_effect` (64 bits) ;
    // le noyau y écrit l'identifiant attribué.
    let rc = unsafe { libc::ioctl(fd, EVIOCSFF as _, effect.as_mut_ptr()) };
    if rc < 0 {
        return Err(format!("{} : retour de force refusé ({})", device.name, std::io::Error::last_os_error()));
    }
    let id = i16::from_ne_bytes([effect[2], effect[3]]);
    let played = file.write_all(&ff_event(id, 1));
    if played.is_ok() {
        thread::sleep(duration);
        let _ = file.write_all(&ff_event(id, 0));
    }
    // SAFETY: EVIOCRMFF prend l'identifiant de l'effet par valeur ; l'effet est libéré dans tous les cas.
    unsafe { libc::ioctl(fd, EVIOCRMFF as _, id as libc::c_int) };
    played.map_err(|error| format!("{} : {error}", device.name))
}

/// Fait vibrer chaque manette trouvée, l'une après l'autre.
pub fn test() -> Result<RumbleResult, String> {
    let devices = find_devices();
    if devices.is_empty() {
        return Err("aucune manette avec retour de force détectée (hid_nintendo chargé ?)".to_owned());
    }
    let mut done = Vec::new();
    let mut errors = Vec::new();
    for device in &devices {
        match pulse(device, 0xC000, 0x8000, Duration::from_millis(400)) {
            Ok(()) => done.push(device.name.clone()),
            Err(error) => errors.push(error),
        }
        thread::sleep(Duration::from_millis(150));
    }
    if done.is_empty() {
        return Err(errors.join(" ; "));
    }
    Ok(RumbleResult { devices: done })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ioctl_numbers_match_linux_headers() {
        assert_eq!(EVIOCSFF, 0x4030_4580);
        assert_eq!(EVIOCRMFF, 0x4004_4581);
    }

    #[test]
    fn effect_layout() {
        let e = build_rumble_effect(0xC000, 0x8000, 400);
        assert_eq!(u16::from_ne_bytes([e[0], e[1]]), FF_RUMBLE);
        assert_eq!(i16::from_ne_bytes([e[2], e[3]]), -1);
        assert_eq!(u16::from_ne_bytes([e[10], e[11]]), 400);
        assert_eq!(u16::from_ne_bytes([e[16], e[17]]), 0xC000);
        assert_eq!(u16::from_ne_bytes([e[18], e[19]]), 0x8000);
    }

    #[test]
    fn play_and_stop_events() {
        let play = ff_event(3, 1);
        assert_eq!(u16::from_ne_bytes([play[16], play[17]]), EV_FF);
        assert_eq!(u16::from_ne_bytes([play[18], play[19]]), 3);
        assert_eq!(i32::from_ne_bytes([play[20], play[21], play[22], play[23]]), 1);
    }

    #[test]
    fn side_detection() {
        assert_eq!(side_from_name("Nintendo Switch Left Joy-Con"), "left");
        assert_eq!(side_from_name("Nintendo Switch Right Joy-Con"), "right");
        assert_eq!(side_from_name("Nintendo Switch Right Joy-Con (IMU)"), "other");
        assert_eq!(side_from_name("Nintendo Switch Pro Controller"), "other");
    }

    #[test]
    fn filters_nintendo_devices_with_force_feedback() {
        assert!(is_rumble_candidate("Nintendo Switch Left Joy-Con", "10000\n"));
        assert!(is_rumble_candidate("Nintendo Switch Pro Controller", "0 10000"));
        assert!(!is_rumble_candidate("Nintendo Switch Left Joy-Con", "0\n"));
        assert!(!is_rumble_candidate("gpio-keys", "10000"));
        // IMU Joy-Con (pas de FF) : exclu même si le nom correspond.
        assert!(!is_rumble_candidate("Nintendo Switch Left Joy-Con (IMU)", "0"));
    }
}
