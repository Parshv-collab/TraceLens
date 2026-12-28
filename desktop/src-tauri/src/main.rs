#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    #[cfg(target_os = "linux")]
    {
        // Work around WebKitGTK 4.1 DMA-BUF renderer crashes/blanking on Wayland & hybrid GPUs.
        if std::env::var_os("WEBKIT_DISABLE_DMABUF_RENDERER").is_none() {
            unsafe {
                std::env::set_var("WEBKIT_DISABLE_DMABUF_RENDERER", "1");
            }
        }
    }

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
