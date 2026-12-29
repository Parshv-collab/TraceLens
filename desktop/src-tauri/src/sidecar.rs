use std::io::{BufRead, BufReader};
use std::process::{Child, ChildStdout, Command, Stdio};

use crate::models::{is_loopback_host, parse_handshake_line, BackendConfig, BackendHandshake};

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

fn format_early_exit_error(child: &mut Child) -> String {
    let _ = child.kill();
    let status = child.wait().ok();
    let mut stderr_msg = String::new();
    if let Some(mut err_pipe) = child.stderr.take() {
        let _ = std::io::Read::read_to_string(&mut err_pipe, &mut stderr_msg);
    }
    let detail = stderr_msg.trim();
    format!(
        "backend exited before printing handshake (status={:?}){}",
        status.and_then(|s| s.code()),
        if detail.is_empty() { String::new() } else { format!(": {detail}") }
    )
}

fn read_handshake_from_stdout(child: &mut Child, stdout: ChildStdout) -> Result<BackendHandshake, String> {
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) => return Err(format_early_exit_error(child)),
            Ok(_) if line.trim().is_empty() => continue,
            Ok(_) => match parse_handshake_line(&line) {
                Ok(hs) => return Ok(hs),
                Err(err) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(err);
                }
            },
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("failed reading backend handshake: {err}"));
            }
        }
    }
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
        let no_sidecar = cfg.sidecar_bin.as_deref().map(str::trim).unwrap_or("").is_empty();
        if no_sidecar && cfg.python_bin.trim().is_empty() {
            return Err("python_bin or sidecar_bin must not be empty".to_string());
        }
        if !is_loopback_host(&cfg.host) {
            return Err(format!(
                "refusing non-loopback backend bind host '{}'; only 127.0.0.1 or localhost allowed",
                cfg.host
            ));
        }
        let mut cmd = spawn_backend_command(cfg);
        cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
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
        let handshake = read_handshake_from_stdout(&mut child, stdout)?;
        Ok(Self { child, handshake })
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
