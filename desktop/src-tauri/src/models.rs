use serde::{Deserialize, Serialize};

/// Configuration used to launch the authenticated TraceLens Python loopback backend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackendConfig {
    pub python_bin: String,
    pub sidecar_bin: Option<String>,
    pub host: String,
    pub port: u16,
    pub db_path: Option<String>,
    pub api_token_env_override: Option<String>,
}

impl Default for BackendConfig {
    fn default() -> Self {
        Self {
            python_bin: "python3".to_string(),
            sidecar_bin: None,
            host: "127.0.0.1".to_string(),
            port: 0,
            db_path: None,
            api_token_env_override: None,
        }
    }
}

/// Locate the bundled `tracelens-engine` sidecar binary next to the current executable, if present.
pub fn resolve_bundled_sidecar() -> Option<String> {
    let exe = std::env::current_exe().ok()?;
    let dir = exe.parent()?;
    let candidates = if cfg!(windows) {
        vec![
            "tracelens-engine.exe",
            "tracelens-engine-x86_64-pc-windows-msvc.exe",
            "tracelens-engine-aarch64-pc-windows-msvc.exe",
        ]
    } else if cfg!(target_os = "macos") {
        vec![
            "tracelens-engine",
            "tracelens-engine-aarch64-apple-darwin",
            "tracelens-engine-x86_64-apple-darwin",
        ]
    } else {
        vec![
            "tracelens-engine",
            "tracelens-engine-x86_64-unknown-linux-gnu",
            "tracelens-engine-aarch64-unknown-linux-gnu",
        ]
    };
    candidates
        .into_iter()
        .map(|name| dir.join(name))
        .find(|p| p.is_file())
        .map(|p| p.to_string_lossy().into_owned())
}

impl BackendConfig {
    /// Build configuration preferring a bundled sidecar binary, falling back to `python3 -m tracelens`.
    pub fn for_runtime() -> Self {
        Self {
            sidecar_bin: resolve_bundled_sidecar(),
            ..Self::default()
        }
    }
}

/// Flushed JSON handshake emitted on stdout by `tracelens serve --print-handshake`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackendHandshake {
    pub port: u16,
    pub host: String,
    pub token: String,
    pub pid: u32,
    pub version: String,
}

/// Returns true only for loopback hostnames/addresses permitted by TraceLens Desktop.
pub fn is_loopback_host(host: &str) -> bool {
    matches!(host.trim(), "127.0.0.1" | "localhost")
}

/// Parses and validates the single-line JSON handshake emitted by `tracelens serve --print-handshake`.
pub fn parse_handshake_line(line: &str) -> Result<BackendHandshake, String> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Err("handshake line is empty".to_string());
    }
    let handshake: BackendHandshake =
        serde_json::from_str(trimmed).map_err(|err| format!("invalid handshake JSON: {err}"))?;
    if !is_loopback_host(&handshake.host) {
        return Err(format!(
            "refusing non-loopback handshake host '{}'; only 127.0.0.1 or localhost allowed",
            handshake.host
        ));
    }
    if handshake.port == 0 {
        return Err("handshake port must be > 0".to_string());
    }
    if handshake.token.trim().is_empty() {
        return Err("handshake token must not be empty".to_string());
    }
    if handshake.pid == 0 {
        return Err("handshake pid must be > 0".to_string());
    }
    if handshake.version.trim().is_empty() {
        return Err("handshake version must not be empty".to_string());
    }
    Ok(handshake)
}
