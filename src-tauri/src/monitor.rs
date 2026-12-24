//! Gestion de l'état « mode moniteur » de la puce BCM4356 (nexmon).
//!
//! `nsdeck-monitor on <canal>` bascule le firmware/pilote nexmon et active le moniteur
//! (`nexutil -m2`), `off` restaure le Wi-Fi station stock. L'opération est lente
//! (rechargement du pilote, ~15-20 s) et coupe le Wi-Fi station — à piloter via Ethernet.
//! On garde un état global pour la rendre idempotente : capture et injection la partagent.
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::syscmd;

static STATE: Mutex<Option<u32>> = Mutex::new(None); // Some(canal) si moniteur actif
static HOP: Mutex<Option<Arc<AtomicBool>>> = Mutex::new(None); // flag du thread de hop

/// Canaux balayés en mode « channel hopping » (2.4 GHz + 5 GHz 20 MHz sûrs).
/// On évite les canaux 5 GHz hauts (149-161) mal interprétés par ce build nexmon.
pub const HOP_CHANNELS: [u32; 7] = [1, 6, 11, 36, 40, 44, 48];

/// Active le moniteur sur `channel` (idempotent). Si déjà actif sur un autre canal,
/// change seulement le canal (`nexutil -k`), sans recharger le pilote.
pub fn on(channel: u32) -> Result<(), String> {
    let mut state = STATE.lock().map_err(|_| "verrou moniteur empoisonné")?;
    match *state {
        Some(current) if current == channel => Ok(()),
        Some(_) => {
            // Déjà en moniteur : changer de canal à chaud.
            syscmd::sudo_output("nexutil", &["-I", syscmd::WIFI_IF, &format!("-k{channel}")])?;
            *state = Some(channel);
            Ok(())
        }
        None => {
            syscmd::sudo_output("nsdeck-monitor", &["on", &channel.to_string()])?;
            *state = Some(channel);
            Ok(())
        }
    }
}

/// Restaure le Wi-Fi station stock (idempotent).
pub fn off() -> Result<(), String> {
    hop_stop(); // coupe tout balayage de canaux avant de restaurer le stock
    let mut state = STATE.lock().map_err(|_| "verrou moniteur empoisonné")?;
    if state.is_none() {
        return Ok(());
    }
    let result = syscmd::sudo_output("nsdeck-monitor", &["off"]).map(|_| ());
    *state = None; // on considère le moniteur relâché même si la restauration a bronché
    result
}

pub fn active_channel() -> Option<u32> {
    STATE.lock().ok().and_then(|s| *s)
}

/// Vrai si le balayage de canaux (channel hopping) est actif.
pub fn hopping() -> bool {
    HOP.lock().map(|h| h.is_some()).unwrap_or(false)
}

/// Démarre le balayage de canaux pendant une capture : un thread change le canal
/// (`nexutil -k`) toutes les `dwell_ms`. Nécessite un moniteur déjà actif (capture
/// en cours). Idempotent.
pub fn hop_start(dwell_ms: u64) -> Result<(), String> {
    {
        let state = STATE.lock().map_err(|_| "verrou moniteur empoisonné")?;
        if state.is_none() {
            return Err("moniteur inactif : lance une capture d'abord".to_owned());
        }
    }
    let mut slot = HOP.lock().map_err(|_| "verrou hop empoisonné")?;
    if slot.is_some() {
        return Ok(()); // déjà en balayage
    }
    let running = Arc::new(AtomicBool::new(true));
    *slot = Some(running.clone());
    drop(slot);

    let dwell = dwell_ms.clamp(150, 5000);
    std::thread::spawn(move || {
        let mut i = 0usize;
        while running.load(Ordering::Relaxed) {
            let ch = HOP_CHANNELS[i % HOP_CHANNELS.len()];
            let _ = syscmd::sudo_output("nexutil", &["-I", syscmd::WIFI_IF, &format!("-k{ch}")]);
            // Reflète le canal courant pour l'affichage, sans ressusciter un moniteur arrêté.
            if let Ok(mut st) = STATE.lock() {
                if st.is_some() {
                    *st = Some(ch);
                }
            }
            i += 1;
            // Sommeil fractionné pour un arrêt réactif.
            let mut slept = 0u64;
            while slept < dwell && running.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(100));
                slept += 100;
            }
        }
    });
    Ok(())
}

/// Arrête le balayage de canaux (idempotent).
pub fn hop_stop() {
    if let Ok(mut slot) = HOP.lock() {
        if let Some(flag) = slot.take() {
            flag.store(false, Ordering::Relaxed);
        }
    }
}
