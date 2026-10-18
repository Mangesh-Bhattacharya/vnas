//! vNAS desktop shell. The UI is the web client (apps/web) running in the
//! system webview; Rust adds what a browser cannot do safely:
//!   * keep the account unlock key in the OS credential store (opt-in "remember on this device")
//!   * signed auto-updates (tauri-plugin-updater verifies a minisign signature before installing)
//! All encryption still happens in the shared TypeScript core, so every platform
//! runs the exact same, tested crypto code.

use base64::{engine::general_purpose::STANDARD, Engine};
use keyring::Entry;
use zeroize::Zeroize;

const SERVICE: &str = "org.vnas.desktop";

fn entry(user_id: &str) -> Result<Entry, String> {
    // user ids are 32 hex chars from the server; reject anything else
    if user_id.len() != 32 || !user_id.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("invalid user id".into());
    }
    Entry::new(SERVICE, &format!("unlock-key:{user_id}")).map_err(|e| e.to_string())
}

/// Store the account master key in the OS keystore so the app can unlock
/// without the password (protected by the OS login / Windows Hello / Touch ID policy).
#[tauri::command]
fn keystore_save(user_id: String, key_b64: String) -> Result<(), String> {
    let mut key = STANDARD.decode(&key_b64).map_err(|e| e.to_string())?;
    if key.len() != 32 {
        key.zeroize();
        return Err("unexpected key length".into());
    }
    let r = entry(&user_id)?.set_secret(&key).map_err(|e| e.to_string());
    key.zeroize();
    r
}

#[tauri::command]
fn keystore_load(user_id: String) -> Result<Option<String>, String> {
    match entry(&user_id)?.get_secret() {
        Ok(mut k) => {
            let out = STANDARD.encode(&k);
            k.zeroize();
            Ok(Some(out))
        }
        Err(keyring::Error::NoEntry) => Ok(None),
        Err(e) => Err(e.to_string()),
    }
}

/// Called on lock-with-forget, sign-out, and device revocation.
#[tauri::command]
fn keystore_forget(user_id: String) -> Result<(), String> {
    match entry(&user_id)?.delete_credential() {
        Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
        Err(e) => Err(e.to_string()),
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_updater::Builder::new().build())
        .plugin(tauri_plugin_process::init())
        .plugin(tauri_plugin_dialog::init())
        .invoke_handler(tauri::generate_handler![keystore_save, keystore_load, keystore_forget])
        .run(tauri::generate_context!())
        .expect("error while running vNAS");
}
