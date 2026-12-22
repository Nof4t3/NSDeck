// NSDeck — squelette Tauri 2. Point de départ propre.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

/// Commande d'exemple, appelée depuis l'interface pour vérifier le pont JS ↔ Rust.
#[tauri::command]
fn ping() -> String {
    format!("NSDeck {} — le back-end répond.", env!("CARGO_PKG_VERSION"))
}

fn main() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![ping])
        .run(tauri::generate_context!())
        .expect("erreur au lancement de NSDeck");
}
