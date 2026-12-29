use std::sync::Mutex;
use tauri::Manager;

use crate::models::{BackendConfig, BackendHandshake};
use crate::sidecar::BackendProcess;

pub struct ManagedBackend {
    pub process: Mutex<Option<BackendProcess>>,
    pub startup_error: Option<String>,
}

#[tauri::command]
pub fn get_backend_handshake(
    state: tauri::State<'_, ManagedBackend>,
) -> Result<BackendHandshake, String> {
    if let Some(ref err) = state.startup_error {
        return Err(err.clone());
    }
    let guard = state
        .process
        .lock()
        .map_err(|_| "backend state lock poisoned".to_string())?;
    guard
        .as_ref()
        .map(|proc_handle| proc_handle.handshake().clone())
        .ok_or_else(|| "backend process is not running".to_string())
}

pub fn run_tauri_app(cfg: BackendConfig) {
    let (process, startup_error) = match BackendProcess::spawn(&cfg) {
        Ok(proc_handle) => (Some(proc_handle), None),
        Err(err) => (None, Some(err)),
    };

    let app = tauri::Builder::default()
        .manage(ManagedBackend {
            process: Mutex::new(process),
            startup_error,
        })
        .invoke_handler(tauri::generate_handler![get_backend_handshake])
        .build(tauri::generate_context!())
        .expect("error while building TraceLens Desktop tauri application");

    app.run(|app_handle, event| {
        if matches!(
            event,
            tauri::RunEvent::Exit | tauri::RunEvent::ExitRequested { .. }
        ) {
            if let Some(state) = app_handle.try_state::<ManagedBackend>() {
                if let Ok(mut guard) = state.process.lock() {
                    if let Some(mut proc_handle) = guard.take() {
                        let _ = proc_handle.shutdown();
                    }
                }
            }
        }
    });
}
