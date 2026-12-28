#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    #[cfg(target_os = "linux")]
    {
        // Work around WebKitGTK 4.1 DMA-BUF / EGL compositing crashes & blanking on Wayland/NVIDIA.
        if std::env::var_os("WEBKIT_DISABLE_DMABUF_RENDERER").is_none() {
            unsafe {
                std::env::set_var("WEBKIT_DISABLE_DMABUF_RENDERER", "1");
            }
        }
        if std::env::var_os("WEBKIT_DISABLE_COMPOSITING_MODE").is_none() {
            unsafe {
                std::env::set_var("WEBKIT_DISABLE_COMPOSITING_MODE", "1");
            }
        }
        if std::env::var_os("GDK_BACKEND").is_none() && std::env::var_os("DISPLAY").is_some() {
            unsafe {
                std::env::set_var("GDK_BACKEND", "x11");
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
