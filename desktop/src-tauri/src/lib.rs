mod models;
mod sidecar;

#[cfg(feature = "tauri-native")]
#[path = "commands.rs"]
pub mod native;

#[cfg(test)]
mod tests;

pub use models::{
    is_loopback_host, parse_handshake_line, resolve_bundled_sidecar, BackendConfig, BackendHandshake,
};
pub use sidecar::{spawn_backend_command, BackendProcess};
