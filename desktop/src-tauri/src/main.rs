#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    #[cfg(feature = "tauri-native")]
    {
        tracelens_desktop_lib::native::run_tauri_app(
            tracelens_desktop_lib::BackendConfig::for_runtime(),
        );
    }

    #[cfg(not(feature = "tauri-native"))]
    {
        eprintln!(
            "TraceLens Desktop built without 'tauri-native' feature (WebKit/GTK -dev headers required for native GUI shell)."
        );
    }
}
