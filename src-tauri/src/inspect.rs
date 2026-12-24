//! Décodage d'une trame d'une capture pcap via `tshark` (vue détaillée `-V` et hex `-x`).
//! Le fichier doit appartenir au dossier de captures de NSDeck (garde-fou : on refuse tout
//! chemin hors du dossier attendu).
use std::process::Command;

use serde::Serialize;

use crate::capture;

#[derive(Debug, Serialize)]
pub struct Decoded {
    pub decoded: String,
    pub hex: String,
}

pub(crate) fn ensure_capture_file(file: &str) -> Result<(), String> {
    let dir = capture::capture_dir()?;
    let path = std::path::Path::new(file);
    let ok = path.starts_with(&dir)
        && path.extension().is_some_and(|ext| ext == "pcap" || ext == "pcapng")
        && !file.contains("..");
    if ok {
        Ok(())
    } else {
        Err("fichier de capture non autorisé".to_owned())
    }
}

pub(crate) fn tshark(args: &[&str]) -> Result<String, String> {
    // Le pcap appartient à l'utilisateur (écrit par `tee`) : pas besoin de sudo pour le lire.
    let output = Command::new("tshark")
        .args(args)
        .output()
        .map_err(|error| format!("tshark : {error}"))?;
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    } else {
        Err(format!("tshark : {}", String::from_utf8_lossy(&output.stderr).trim()))
    }
}

pub fn frame(file: &str, number: u64) -> Result<Decoded, String> {
    ensure_capture_file(file)?;
    let filter = format!("frame.number=={number}");
    let decoded = tshark(&["-r", file, "-Y", &filter, "-V"])?;
    let hex = tshark(&["-r", file, "-Y", &filter, "-x"])?;
    if decoded.trim().is_empty() && hex.trim().is_empty() {
        return Err(format!("trame #{number} introuvable dans la capture"));
    }
    Ok(Decoded { decoded, hex })
}
