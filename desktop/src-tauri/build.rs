fn main() {
    #[cfg(feature = "tauri-native")]
    {
        tauri_build::build();
    }
}
