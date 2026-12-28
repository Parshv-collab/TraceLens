use serde::{Deserialize, Serialize};
use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};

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
    for name in candidates {
        let p = dir.join(name);
        if p.is_file() {
            return Some(p.to_string_lossy().into_owned());
        }
    }
    None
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

/// Builds the `std::process::Command` to run the TraceLens Python loopback server.
///
/// Security invariant: any configured bearer token (`api_token_env_override`) is passed
/// strictly through the child environment variable `TRACELENS_API_TOKEN` and is NEVER
/// placed in CLI `argv`.
pub fn spawn_backend_command(cfg: &BackendConfig) -> Command {
    let mut cmd = if let Some(ref sidecar) = cfg.sidecar_bin {
        Command::new(sidecar)
    } else {
        let mut c = Command::new(&cfg.python_bin);
        c.arg("-m").arg("tracelens");
        c
    };
    cmd.arg("serve")
        .arg("--host")
        .arg(&cfg.host)
        .arg("--port")
        .arg(cfg.port.to_string())
        .arg("--print-handshake");

    if let Some(ref db_path) = cfg.db_path {
        cmd.arg("--db").arg(db_path);
        cmd.env("TRACELENS_DB_PATH", db_path);
    }

    if let Some(ref token) = cfg.api_token_env_override {
        cmd.env("TRACELENS_API_TOKEN", token);
    }

    cmd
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

/// Lifecycle manager holding the spawned TraceLens backend child process and parsed handshake.
#[derive(Debug)]
pub struct BackendProcess {
    child: Child,
    handshake: BackendHandshake,
}

impl BackendProcess {
    /// Spawns the backend process, waits for the flushed JSON handshake line on stdout,
    /// and returns a managed `BackendProcess`. Kills the child cleanly if startup fails.
    pub fn spawn(cfg: &BackendConfig) -> Result<Self, String> {
        if cfg.sidecar_bin.as_deref().map(str::trim).unwrap_or("").is_empty()
            && cfg.python_bin.trim().is_empty()
        {
            return Err("python_bin or sidecar_bin must not be empty".to_string());
        }
        if !is_loopback_host(&cfg.host) {
            return Err(format!(
                "refusing non-loopback backend bind host '{}'; only 127.0.0.1 or localhost allowed",
                cfg.host
            ));
        }

        let mut cmd = spawn_backend_command(cfg);
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = cmd
            .spawn()
            .map_err(|err| format!("failed to spawn tracelens backend '{}': {err}", cfg.python_bin))?;

        let stdout = match child.stdout.take() {
            Some(s) => s,
            None => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("backend stdout pipe unavailable".to_string());
            }
        };

        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) => {
                    let _ = child.kill();
                    let status = child.wait().ok();
                    let mut stderr_msg = String::new();
                    if let Some(mut err_pipe) = child.stderr.take() {
                        let _ = std::io::Read::read_to_string(&mut err_pipe, &mut stderr_msg);
                    }
                    let detail = stderr_msg.trim();
                    return Err(format!(
                        "backend exited before printing handshake (status={:?}){}",
                        status.and_then(|s| s.code()),
                        if detail.is_empty() {
                            String::new()
                        } else {
                            format!(": {detail}")
                        }
                    ));
                }
                Ok(_) => {
                    if line.trim().is_empty() {
                        continue;
                    }
                    match parse_handshake_line(&line) {
                        Ok(handshake) => {
                            return Ok(Self { child, handshake });
                        }
                        Err(err) => {
                            let _ = child.kill();
                            let _ = child.wait();
                            return Err(err);
                        }
                    }
                }
                Err(err) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("failed reading backend handshake: {err}"));
                }
            }
        }
    }

    pub fn handshake(&self) -> &BackendHandshake {
        &self.handshake
    }

    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    pub fn is_running(&mut self) -> Result<bool, String> {
        match self.child.try_wait() {
            Ok(None) => Ok(true),
            Ok(Some(_)) => Ok(false),
            Err(err) => Err(format!("failed checking backend status: {err}")),
        }
    }

    pub fn shutdown(&mut self) -> Result<(), String> {
        match self.child.try_wait() {
            Ok(Some(_)) => Ok(()),
            Ok(None) => {
                if let Err(err) = self.child.kill() {
                    // Process may have exited between try_wait and kill.
                    if self.child.try_wait().ok().flatten().is_some() {
                        return Ok(());
                    }
                    return Err(format!("failed killing backend process: {err}"));
                }
                self.child
                    .wait()
                    .map(|_| ())
                    .map_err(|err| format!("failed waiting on backend exit: {err}"))
            }
            Err(err) => Err(format!("failed checking backend before shutdown: {err}")),
        }
    }
}

impl Drop for BackendProcess {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}

#[cfg(feature = "tauri-native")]
pub mod native {
    use super::{BackendConfig, BackendHandshake, BackendProcess};
    use std::sync::Mutex;
    use tauri::Manager;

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
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;

    #[test]
    fn backend_config_defaults_are_loopback_and_safe() {
        let cfg = BackendConfig::default();
        assert_eq!(cfg.python_bin, "python3");
        assert_eq!(cfg.host, "127.0.0.1");
        assert_eq!(cfg.port, 0);
        assert_eq!(cfg.db_path, None);
        assert_eq!(cfg.api_token_env_override, None);
    }

    #[test]
    fn spawn_backend_command_sets_expected_argv_and_env_without_leaking_token() {
        let secret_token = "super-secret-bearer-token-value-12345";
        let cfg = BackendConfig {
            python_bin: "/opt/tracelens/.venv/bin/python".to_string(),
            sidecar_bin: None,
            host: "127.0.0.1".to_string(),
            port: 8765,
            db_path: Some("/tmp/tracelens-test.db".to_string()),
            api_token_env_override: Some(secret_token.to_string()),
        };

        let cmd = spawn_backend_command(&cfg);
        assert_eq!(
            cmd.get_program(),
            OsStr::new("/opt/tracelens/.venv/bin/python")
        );

        let args: Vec<String> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            args,
            vec![
                "-m",
                "tracelens",
                "serve",
                "--host",
                "127.0.0.1",
                "--port",
                "8765",
                "--print-handshake",
                "--db",
                "/tmp/tracelens-test.db",
            ]
        );

        // Security invariant: token MUST NEVER appear in CLI argv or program path.
        assert!(!cmd.get_program().to_string_lossy().contains(secret_token));
        for arg in &args {
            assert!(
                !arg.contains(secret_token),
                "bearer token leaked into CLI argv: {arg}"
            );
        }

        let envs: Vec<(String, Option<String>)> = cmd
            .get_envs()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.map(|val| val.to_string_lossy().into_owned()),
                )
            })
            .collect();

        assert!(envs.contains(&(
            "TRACELENS_DB_PATH".to_string(),
            Some("/tmp/tracelens-test.db".to_string())
        )));
        assert!(envs.contains(&(
            "TRACELENS_API_TOKEN".to_string(),
            Some(secret_token.to_string())
        )));
    }

    #[test]
    fn spawn_backend_command_omits_optional_db_and_token_when_unset() {
        let cfg = BackendConfig::default();
        let cmd = spawn_backend_command(&cfg);

        let args: Vec<String> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            args,
            vec![
                "-m",
                "tracelens",
                "serve",
                "--host",
                "127.0.0.1",
                "--port",
                "0",
                "--print-handshake",
            ]
        );
        assert!(cmd.get_envs().next().is_none());
    }

    #[test]
    fn parse_handshake_line_accepts_valid_loopback_hosts() {
        let line = r#"  {"port": 41235, "host": "127.0.0.1", "token": "abcDEF123", "pid": 9991, "version": "0.1.0"}  "#;
        let hs = parse_handshake_line(line).expect("valid loopback handshake");
        assert_eq!(hs.port, 41235);
        assert_eq!(hs.host, "127.0.0.1");
        assert_eq!(hs.token, "abcDEF123");
        assert_eq!(hs.pid, 9991);
        assert_eq!(hs.version, "0.1.0");

        let localhost_line =
            r#"{"port": 5000, "host": "localhost", "token": "tok_xyz", "pid": 42, "version": "0.1.0"}"#;
        let hs2 = parse_handshake_line(localhost_line).expect("localhost handshake should pass");
        assert_eq!(hs2.host, "localhost");
    }

    #[test]
    fn parse_handshake_line_rejects_malformed_and_non_loopback_inputs() {
        assert!(parse_handshake_line("").is_err());
        assert!(parse_handshake_line("not json").is_err());
        assert!(parse_handshake_line(r#"{"port": 8000}"#).is_err());

        // Non-loopback hosts must be rejected
        for bad_host in ["0.0.0.0", "192.168.1.5", "example.com", "::1", "::"] {
            let line = format!(
                r#"{{"port": 8000, "host": "{bad_host}", "token": "tok", "pid": 100, "version": "0.1.0"}}"#
            );
            assert!(
                parse_handshake_line(&line).is_err(),
                "expected rejection for non-loopback host {bad_host}"
            );
        }

        // Empty token, zero port, zero pid, empty version must be rejected
        assert!(parse_handshake_line(
            r#"{"port": 8000, "host": "127.0.0.1", "token": "   ", "pid": 100, "version": "0.1.0"}"#
        )
        .is_err());
        assert!(parse_handshake_line(
            r#"{"port": 0, "host": "127.0.0.1", "token": "tok", "pid": 100, "version": "0.1.0"}"#
        )
        .is_err());
        assert!(parse_handshake_line(
            r#"{"port": 8000, "host": "127.0.0.1", "token": "tok", "pid": 0, "version": "0.1.0"}"#
        )
        .is_err());
        assert!(parse_handshake_line(
            r#"{"port": 8000, "host": "127.0.0.1", "token": "tok", "pid": 100, "version": ""}"#
        )
        .is_err());
    }

    #[test]
    fn backend_process_rejects_non_loopback_config_and_empty_python_bin() {
        let bad_host = BackendConfig {
            host: "0.0.0.0".to_string(),
            ..BackendConfig::default()
        };
        assert!(BackendProcess::spawn(&bad_host).is_err());

        let empty_bin = BackendConfig {
            python_bin: "   ".to_string(),
            ..BackendConfig::default()
        };
        assert!(BackendProcess::spawn(&empty_bin).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn backend_process_spawns_parses_handshake_and_kills_cleanly_on_shutdown() {
        use std::fs;
        use std::os::unix::fs::PermissionsExt;

        let uniq = format!(
            "tracelens_mock_backend_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let script_path = std::env::temp_dir().join(uniq);
        let script = r#"#!/bin/sh
printf '{"port": 45123, "host": "127.0.0.1", "token": "mock_tok_987", "pid": 4242, "version": "0.1.0"}\n'
sleep 30
"#;
        fs::write(&script_path, script).expect("write mock backend script");
        let mut perms = fs::metadata(&script_path).unwrap().permissions();
        perms.set_mode(0o700);
        fs::set_permissions(&script_path, perms).unwrap();

        let cfg = BackendConfig {
            python_bin: script_path.to_string_lossy().into_owned(),
            sidecar_bin: None,
            host: "127.0.0.1".to_string(),
            port: 0,
            db_path: None,
            api_token_env_override: Some("mock_tok_987".to_string()),
        };

        let mut proc_handle = BackendProcess::spawn(&cfg).expect("spawn mock backend");
        assert_eq!(proc_handle.handshake().port, 45123);
        assert_eq!(proc_handle.handshake().host, "127.0.0.1");
        assert_eq!(proc_handle.handshake().token, "mock_tok_987");
        assert!(proc_handle.pid() > 0);
        assert!(proc_handle.is_running().unwrap());

        proc_handle.shutdown().expect("clean shutdown");
        assert!(!proc_handle.is_running().unwrap());

        let _ = fs::remove_file(&script_path);
    }

    #[test]
    fn spawn_backend_command_uses_sidecar_when_configured() {
        let cfg = BackendConfig {
            sidecar_bin: Some("/usr/bin/tracelens-engine".to_string()),
            host: "127.0.0.1".to_string(),
            port: 9000,
            ..BackendConfig::default()
        };
        let cmd = spawn_backend_command(&cfg);
        assert_eq!(cmd.get_program(), OsStr::new("/usr/bin/tracelens-engine"));
        let args: Vec<String> = cmd.get_args().map(|a| a.to_string_lossy().into_owned()).collect();
        assert_eq!(args, vec!["serve", "--host", "127.0.0.1", "--port", "9000", "--print-handshake"]);
    }
}
