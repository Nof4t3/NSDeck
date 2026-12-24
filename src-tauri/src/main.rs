// NSDeck — Tauri 2. Coquille + cockpit capteurs (IMU ICM-40607 via IIO).
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod beaconflood;
mod bt;
mod btdecode;
mod btdecode_uuids;
mod capture;
mod clients;
mod crackexport;
mod deauth;
mod gatt;
mod handshake;
mod iio;
mod inject;
mod inspect;
mod mdk;
mod monitor;
mod pmkid;
mod probes;
mod rogue_ap;
mod rumble;
mod sensors;
mod status;
mod syscmd;
mod wifi;
mod wps;

/// Commande d'exemple, appelée depuis l'interface pour vérifier le pont JS ↔ Rust.
#[tauri::command]
fn ping() -> String {
    format!("NSDeck {} — le back-end répond.", env!("CARGO_PKG_VERSION"))
}

// Les commandes bloquantes (lecture sysfs, calibration ~2 s) ne doivent pas geler
// le thread principal de Tauri : on les déporte sur un thread dédié.
async fn blocking<T, F>(task: F) -> Result<T, String>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, String> + Send + 'static,
{
    tauri::async_runtime::spawn_blocking(task)
        .await
        .map_err(|error| error.to_string())?
}

/// Un échantillon ponctuel de la centrale inertielle (échelles + calibration appliquées).
#[tauri::command]
async fn sensor_reading() -> Result<sensors::SensorReading, String> {
    blocking(|| iio::Sampler::open()?.sample()).await
}

/// Démarre le flux live IIO (événement `nsdeck-iio`). Idempotent.
#[tauri::command]
fn iio_start(app: tauri::AppHandle, hz: Option<u64>) -> Result<(), String> {
    iio::start(app, hz.unwrap_or(20))
}

#[tauri::command]
fn iio_stop() {
    iio::stop();
}

/// Mesure le biais à l'arrêt (~2 s), l'enregistre et l'applique aussitôt.
#[tauri::command]
async fn iio_calibrate() -> Result<iio::Calibration, String> {
    blocking(iio::calibrate).await
}

/// État système : modules noyau, température SoC, Joy-Con détectés.
#[tauri::command]
async fn orientation() -> Result<i32, String> {
    blocking(iio::orientation).await
}

#[tauri::command]
async fn system_info() -> iio::SystemInfo {
    tauri::async_runtime::spawn_blocking(iio::system_info)
        .await
        .unwrap_or_else(|_| iio::SystemInfo::empty())
}

/// Fait vibrer chaque manette Nintendo trouvée (test du retour de force).
#[tauri::command]
async fn rumble_test() -> Result<rumble::RumbleResult, String> {
    blocking(rumble::test).await
}

/// État système léger : batterie, stockage, interface, canal moniteur.
#[tauri::command]
async fn system_status() -> status::SystemStatus {
    tauri::async_runtime::spawn_blocking(status::status)
        .await
        .unwrap_or_else(|_| status::SystemStatus {
            battery_percent: None,
            battery_status: String::new(),
            iface: syscmd::WIFI_IF.to_owned(),
            monitor_channel: None,
            free_bytes: 0,
            used_bytes: 0,
            brightness_percent: None,
        })
}

/// Liste les fichiers de capture enregistrés (les plus récents d'abord).
#[tauri::command]
async fn list_captures() -> Vec<status::CaptureFile> {
    tauri::async_runtime::spawn_blocking(status::list_captures)
        .await
        .unwrap_or_default()
}

/// Supprime une capture enregistrée (nom de fichier nu, jamais un chemin).
#[tauri::command]
async fn delete_capture(name: String) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || status::delete_capture(&name))
        .await
        .map_err(|error| error.to_string())?
}

/// F2 — état du handshake WPA (4-way) pour chaque couple (AP, client) observé
/// dans une capture déjà enregistrée (chemin complet, dans `captures/`).
#[tauri::command]
async fn handshake_check(file: String) -> Result<Vec<handshake::HandshakeStatus>, String> {
    tauri::async_runtime::spawn_blocking(move || handshake::handshake_check(&file))
        .await
        .map_err(|error| error.to_string())?
}

/// Dossier de données NSDeck (`$XDG_DATA_HOME/nsdeck` ou `~/.local/share/nsdeck`).
fn data_dir() -> Option<std::path::PathBuf> {
    std::env::var_os("XDG_DATA_HOME")
        .map(std::path::PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| std::path::PathBuf::from(h).join(".local/share")))
        .map(|base| base.join("nsdeck"))
}

/// Mémorise la dernière vue affichée (réouverture au prochain démarrage).
#[tauri::command]
fn set_last_view(name: String) {
    if let Some(dir) = data_dir() {
        let _ = std::fs::create_dir_all(&dir);
        let _ = std::fs::write(dir.join("lastview"), name.trim());
    }
}

/// Dernière vue mémorisée, si elle existe.
#[tauri::command]
fn get_last_view() -> Option<String> {
    data_dir()
        .and_then(|dir| std::fs::read_to_string(dir.join("lastview")).ok())
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

// ---- Wi-Fi ----

/// Scan Wi-Fi 802.11 (mode station, `iw scan`).
#[tauri::command]
async fn wifi_scan() -> Result<Vec<wifi::Network>, String> {
    blocking(wifi::scan).await
}

/// Démarre le mode moniteur (nexmon) + capture tshark sur `channel` (événement `nsdeck-capture`).
#[tauri::command]
async fn capture_start(app: tauri::AppHandle, channel: u32) -> Result<capture::CaptureInfo, String> {
    blocking(move || capture::start(app, channel)).await
}

#[tauri::command]
async fn capture_stop() {
    let _ = tauri::async_runtime::spawn_blocking(capture::stop).await;
}

#[tauri::command]
fn capture_status() -> Option<serde_json::Value> {
    capture::status()
}

/// Relâche le moniteur et restaure le Wi-Fi station stock.
#[tauri::command]
async fn monitor_off() -> Result<(), String> {
    blocking(monitor::off).await
}

/// Démarre le balayage de canaux (channel hopping) pendant une capture.
#[tauri::command]
async fn hop_start(dwell_ms: Option<u64>) -> Result<(), String> {
    let dwell = dwell_ms.unwrap_or(500);
    blocking(move || monitor::hop_start(dwell)).await
}

/// Arrête le balayage de canaux.
#[tauri::command]
fn hop_stop() {
    monitor::hop_stop();
}

/// Indique si le balayage de canaux est actif.
#[tauri::command]
fn hop_status() -> bool {
    monitor::hopping()
}

/// Décode une trame d'une capture (vue détaillée + hex).
#[tauri::command]
async fn inspect_frame(file: String, number: u64) -> Result<inspect::Decoded, String> {
    blocking(move || inspect::frame(&file, number)).await
}

/// Démarre un flood de déauth vers `bssid` (client optionnel) sur `channel`.
#[tauri::command]
async fn deauth_start(
    app: tauri::AppHandle,
    bssid: String,
    client: Option<String>,
    channel: u32,
) -> Result<(), String> {
    blocking(move || deauth::start(app, &bssid, client, channel)).await
}

#[tauri::command]
fn deauth_stop() {
    deauth::stop();
}

/// Énumère les stations (clients) associées à `bssid` sur `channel`.
/// Passe en mode moniteur et capture `secs` secondes (défaut 6).
#[tauri::command]
async fn clients_scan(bssid: String, channel: u32, secs: Option<u64>) -> Result<Vec<clients::Client>, String> {
    let secs = secs.unwrap_or(6);
    blocking(move || clients::scan(bssid, channel, secs)).await
}

/// Suit la taille de l'écran X11 (rotation / changement de résolution) et réapplique
/// le plein écran à la fenêtre `main` dès que la géométrie du root change.
#[cfg(target_os = "linux")]
fn watch_x11_screen(app: &tauri::AppHandle) {
    use tauri::Manager;
    use x11rb::connection::Connection;
    use x11rb::protocol::xproto::ConnectionExt;
    use x11rb::rust_connection::RustConnection;

    let Ok((connection, screen_num)) = RustConnection::connect(None) else { return; };
    let setup = connection.setup();
    let Some(screen) = setup.roots.get(screen_num) else { return; };
    let root = screen.root;
    let app = app.clone();
    let mut last_size: Option<(u16, u16)> = None;

    std::thread::spawn(move || {
        loop {
            // Géométrie de la fenêtre racine = dimensions courantes de l'écran.
            let Ok(cookie) = connection.get_geometry(root) else { break; };
            let Ok(geometry) = cookie.reply() else { break; };
            let size = (geometry.width, geometry.height);
            if last_size != Some(size) {
                last_size = Some(size);
                if let Some(window) = app.get_webview_window("main") {
                    let _ = window.set_fullscreen(true);
                    let _ = window.set_size(tauri::Size::Physical(tauri::PhysicalSize::new(
                        size.0 as u32,
                        size.1 as u32,
                    )));
                    let _ = window.set_always_on_top(true);
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(250));
        }
    });
}

fn main() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            ping,
            sensor_reading,
            iio_start,
            iio_stop,
            iio_calibrate,
            orientation,
            system_info,
            rumble_test,
            system_status,
            list_captures,
            delete_capture,
            handshake_check,
            crackexport::export_22000,
            probes::probe_harvest,
            pmkid::pmkid_solicit,
            beaconflood::beaconflood_start,
            beaconflood::beaconflood_stop,
            mdk::mdk_auth_flood_start,
            mdk::mdk_auth_flood_stop,
            mdk::mdk_probe_brute,
            mdk::mdk_stop,
            wps::wps_scan,
            set_last_view,
            get_last_view,
            wifi_scan,
            capture_start,
            capture_stop,
            capture_status,
            monitor_off,
            inspect_frame,
            deauth_start,
            deauth_stop,
            clients_scan,
            bt::bt_info,
            bt::bt_scan,
            bt::bt_capture,
            bt::bt_advertise,
            bt::bt_lmp,
            bt::bt_connect,
            bt::bt_spoof,
            bt::bt_decode,
            gatt::gatt_connect,
            gatt::gatt_disconnect,
            gatt::gatt_enumerate,
            gatt::gatt_read,
            gatt::gatt_write,
            gatt::gatt_subscribe,
            hop_start,
            hop_stop,
            hop_status,
            rogue_ap::ap_start,
            rogue_ap::ap_stop,
            rogue_ap::ap_status
        ])
        .setup(|app| {
            #[cfg(target_os = "linux")]
            watch_x11_screen(app.handle());
            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("erreur au lancement de NSDeck");
}
