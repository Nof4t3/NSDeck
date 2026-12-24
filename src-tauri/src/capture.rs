//! Capture 802.11 live en mode moniteur (nexmon).
//!
//! La puce BCM4356 nexmon n'expose que le type de liaison EN10MB : elle livre des trames
//! 802.11 brutes (sans radiotap) mais étiquetées « Ethernet ». On corrige à la volée via un
//! pipeline : `tcpdump -w -` (pcap classique) → un patch Perl qui réécrit le link-type de
//! l'en-tête pcap en 105 (IEEE 802.11) → `tee` (pcap sauvegardé, appartenant à l'utilisateur,
//! lisible par l'inspecteur sans sudo) → `tshark -r -` qui imprime un résumé 802.11 par trame.
//! Seul `tcpdump` est élevé (sudo -n) ; le reste tourne en utilisateur. Le moniteur est géré
//! par [`crate::monitor`] ; l'arrêt tue tcpdump (la cascade EOF arrête le reste).
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::Serialize;
use tauri::{AppHandle, Emitter};

use crate::syscmd;

/// Patch Perl : lit l'en-tête pcap (24 o, lecture robuste) et force le link-type à 105
/// (IEEE 802.11), puis recopie le flux en continu (autoflush indispensable pour le temps réel).
/// Partagé avec [`crate::clients`] qui capture le même flux nexmon mal étiqueté.
pub const DLT_PATCH: &str = r#"$|=1;binmode STDIN;binmode STDOUT;$h="";while(length($h)<24){$n=read(STDIN,$c,24-length($h));last unless $n;$h.=$c}substr($h,20,4)=pack("V",105);print $h;while(read(STDIN,$b,2048)){print $b}"#;

const FLUSH_INTERVAL: Duration = Duration::from_millis(250);
const MAX_BATCH: usize = 200;

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Packet {
    pub no: u64,
    pub time: String,
    pub src: String,
    pub dst: String,
    pub proto: String,
    pub len: u32,
    pub info: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct CaptureInfo {
    pub interface: String,
    pub channel: u32,
    pub file: String,
}

struct Session {
    child: Child,
    running: Arc<AtomicBool>,
    info: CaptureInfo,
}

static SESSION: Mutex<Option<Session>> = Mutex::new(None);

fn next_token(text: &str) -> Option<(&str, &str)> {
    let text = text.trim_start();
    if text.is_empty() {
        return None;
    }
    let end = text.find(char::is_whitespace).unwrap_or(text.len());
    Some((&text[..end], &text[end..]))
}

/// Ligne de résumé tshark : `No. Temps Source → Destination Proto Longueur Info…`
pub fn parse_summary_line(line: &str) -> Option<Packet> {
    let (no, rest) = next_token(line)?;
    let (time, rest) = next_token(rest)?;
    let (src, rest) = next_token(rest)?;
    let (arrow, rest) = next_token(rest)?;
    if arrow != "→" && arrow != "->" && arrow != "<-" {
        return None;
    }
    let (dst, rest) = next_token(rest)?;
    let (proto, rest) = next_token(rest)?;
    let (len, rest) = next_token(rest)?;
    Some(Packet {
        no: no.parse().ok()?,
        time: time.to_owned(),
        src: src.to_owned(),
        dst: dst.to_owned(),
        proto: proto.to_owned(),
        len: len.parse().ok()?,
        info: rest.trim().to_owned(),
    })
}

pub fn capture_dir() -> Result<PathBuf, String> {
    let base = std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".local/share")))
        .ok_or("dossier de données introuvable")?;
    let dir = base.join("nsdeck").join("captures");
    std::fs::create_dir_all(&dir).map_err(|error| error.to_string())?;
    Ok(dir)
}

/// Démarre le moniteur sur `channel` puis la capture tshark. Idempotent (refuse si déjà en cours).
pub fn start(app: AppHandle, channel: u32) -> Result<CaptureInfo, String> {
    {
        let slot = SESSION.lock().map_err(|_| "verrou empoisonné")?;
        if slot.is_some() {
            return Err("une capture est déjà en cours".to_owned());
        }
    }
    if !(1..=233).contains(&channel) {
        return Err("canal invalide".to_owned());
    }
    // Active le moniteur (peut prendre ~15-20 s : swap firmware/pilote nexmon).
    crate::monitor::on(channel)?;

    let stamp = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let file = capture_dir()?.join(format!("wifi_ch{channel}_{stamp}.pcap"));
    let file_text = file.to_string_lossy().into_owned();

    let pipeline = format!(
        "LC_ALL=C sudo -n tcpdump -i {iface} -U -w - -s0 2>/dev/null | perl -e '{patch}' | tee '{file}' | tshark -r - -l -n -P 2>/dev/null",
        iface = syscmd::WIFI_IF,
        patch = DLT_PATCH,
        file = file_text,
    );
    let mut child = Command::new("sh")
        .arg("-c")
        .arg(&pipeline)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("capture : {error}"))?;

    let running = Arc::new(AtomicBool::new(true));
    let total = Arc::new(AtomicU64::new(0));
    let buffer: Arc<Mutex<Vec<Packet>>> = Arc::new(Mutex::new(Vec::new()));
    let stderr_tail: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));

    if let Some(stderr) = child.stderr.take() {
        let tail = stderr_tail.clone();
        thread::spawn(move || {
            for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                if let Ok(mut tail) = tail.lock() {
                    *tail = line;
                }
            }
        });
    }
    if let Some(stdout) = child.stdout.take() {
        let (buffer, total, running, tail, app) =
            (buffer.clone(), total.clone(), running.clone(), stderr_tail.clone(), app.clone());
        thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if let Some(packet) = parse_summary_line(&line) {
                    total.fetch_add(1, Ordering::Relaxed);
                    if let Ok(mut buffer) = buffer.lock() {
                        buffer.push(packet);
                        let excess = buffer.len().saturating_sub(MAX_BATCH * 4);
                        buffer.drain(..excess);
                    }
                }
            }
            let requested = !running.swap(false, Ordering::Relaxed);
            let reason = tail.lock().map(|t| t.clone()).unwrap_or_default();
            clear_session();
            let _ = app.emit(
                "nsdeck-capture-stopped",
                serde_json::json!({ "total": total.load(Ordering::Relaxed), "requested": requested, "reason": reason }),
            );
        });
    }
    {
        let (buffer, total, running, app) = (buffer, total, running.clone(), app);
        thread::spawn(move || {
            while running.load(Ordering::Relaxed) {
                thread::sleep(FLUSH_INTERVAL);
                let batch: Vec<Packet> = match buffer.lock() {
                    Ok(mut buffer) => {
                        let take = buffer.len().min(MAX_BATCH);
                        buffer.drain(..take).collect()
                    }
                    Err(_) => break,
                };
                if !batch.is_empty() {
                    let _ = app.emit(
                        "nsdeck-capture",
                        serde_json::json!({ "packets": batch, "total": total.load(Ordering::Relaxed) }),
                    );
                }
            }
        });
    }

    let info = CaptureInfo { interface: syscmd::WIFI_IF.to_owned(), channel, file: file_text };
    let result = info.clone();
    if let Ok(mut slot) = SESSION.lock() {
        *slot = Some(Session { child, running, info });
    }
    Ok(result)
}

fn clear_session() {
    if let Ok(mut slot) = SESSION.lock() {
        *slot = None;
    }
}

/// Arrête la capture : SIGTERM à tcpdump (tête du pipeline) via sudo pkill — la cascade EOF
/// ferme perl/tee/tshark et finalise le pcap. Ne relâche PAS le moniteur : l'appelant décide.
pub fn stop() {
    let session = SESSION.lock().ok().and_then(|mut slot| slot.take());
    if let Some(mut session) = session {
        session.running.store(false, Ordering::Relaxed);
        let _ = syscmd::sudo("pkill").args(["-TERM", "-x", "tcpdump"]).output();
        let deadline = std::time::Instant::now() + Duration::from_secs(4);
        while std::time::Instant::now() < deadline {
            if matches!(session.child.try_wait(), Ok(Some(_))) {
                break;
            }
            thread::sleep(Duration::from_millis(100));
        }
        let _ = syscmd::sudo("pkill").args(["-KILL", "-x", "tcpdump"]).output();
        let _ = session.child.kill(); // sh (utilisateur) : termine le reste du pipeline
        let _ = session.child.wait();
    }
}

pub fn status() -> Option<serde_json::Value> {
    SESSION.lock().ok().and_then(|slot| {
        slot.as_ref().map(|session| {
            serde_json::json!({
                "interface": session.info.interface,
                "channel": session.info.channel,
                "file": session.info.file,
            })
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_wifi_summary() {
        let line = "   3891 44.102914 00:1a:2b:3c:4d:5e → Broadcast 802.11 248 Beacon frame, SN=12, SSID=\"Lab\"";
        let p = parse_summary_line(line).unwrap();
        assert_eq!(p.no, 3891);
        assert_eq!(p.src, "00:1a:2b:3c:4d:5e");
        assert_eq!(p.dst, "Broadcast");
        assert_eq!(p.proto, "802.11");
        assert_eq!(p.len, 248);
        assert_eq!(p.info, "Beacon frame, SN=12, SSID=\"Lab\"");
    }

    #[test]
    fn rejects_noise() {
        assert!(parse_summary_line("Capturing on 'wlp1s0'").is_none());
        assert!(parse_summary_line("12 packets captured").is_none());
        assert!(parse_summary_line("").is_none());
    }
}
