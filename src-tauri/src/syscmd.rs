//! Exécution de commandes privilégiées via `sudo -n` (règles NOPASSWD déployées sur la
//! carte, cf. `deploy/sudoers`). L'app tourne en tant qu'utilisateur normal ; seules les
//! opérations radio (scan, moniteur, injection, capture) sont élevées.
use std::process::Command;

/// Interface Wi-Fi interne (BCM4356 + nexmon) sur la carte Switch.
pub const WIFI_IF: &str = "wlp1s0";

/// Prépare une commande `sudo -n <program>` (échoue vite si NOPASSWD absent).
pub fn sudo(program: &str) -> Command {
    let mut command = Command::new("sudo");
    command.arg("-n").arg(program);
    command
}

/// Lance une commande sudo et renvoie son stdout, ou l'erreur (stderr) en cas d'échec.
pub fn sudo_output(program: &str, args: &[&str]) -> Result<String, String> {
    let output = sudo(program)
        .args(args)
        .output()
        .map_err(|error| format!("{program} : {error}"))?;
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    } else {
        let err = String::from_utf8_lossy(&output.stderr);
        Err(format!("{program} : {}", err.trim()))
    }
}
