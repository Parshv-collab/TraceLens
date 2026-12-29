use std::ffi::OsStr;

use crate::*;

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
    assert_eq!(cmd.get_program(), OsStr::new("/opt/tracelens/.venv/bin/python"));

    let args: Vec<String> = cmd.get_args().map(|a| a.to_string_lossy().into_owned()).collect();
    assert_eq!(
        args,
        vec![
            "-m", "tracelens", "serve", "--host", "127.0.0.1", "--port", "8765",
            "--print-handshake", "--db", "/tmp/tracelens-test.db",
        ]
    );
    assert!(!cmd.get_program().to_string_lossy().contains(secret_token));
    for arg in &args {
        assert!(!arg.contains(secret_token), "bearer token leaked into CLI argv: {arg}");
    }
    let envs: Vec<(String, Option<String>)> = cmd
        .get_envs()
        .map(|(k, v)| (k.to_string_lossy().into_owned(), v.map(|val| val.to_string_lossy().into_owned())))
        .collect();
    assert!(envs.contains(&("TRACELENS_DB_PATH".to_string(), Some("/tmp/tracelens-test.db".to_string()))));
    assert!(envs.contains(&("TRACELENS_API_TOKEN".to_string(), Some(secret_token.to_string()))));
}

#[test]
fn spawn_backend_command_omits_optional_db_and_token_when_unset() {
    let cfg = BackendConfig::default();
    let cmd = spawn_backend_command(&cfg);
    let args: Vec<String> = cmd.get_args().map(|a| a.to_string_lossy().into_owned()).collect();
    assert_eq!(args, vec!["-m", "tracelens", "serve", "--host", "127.0.0.1", "--port", "0", "--print-handshake"]);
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

    let localhost_line = r#"{"port": 5000, "host": "localhost", "token": "tok_xyz", "pid": 42, "version": "0.1.0"}"#;
    let hs2 = parse_handshake_line(localhost_line).expect("localhost handshake should pass");
    assert_eq!(hs2.host, "localhost");
}

#[test]
fn parse_handshake_line_rejects_malformed_and_non_loopback_inputs() {
    assert!(parse_handshake_line("").is_err());
    assert!(parse_handshake_line("not json").is_err());
    assert!(parse_handshake_line(r#"{"port": 8000}"#).is_err());
    for bad_host in ["0.0.0.0", "192.168.1.5", "example.com", "::1", "::"] {
        let line = format!(r#"{{"port": 8000, "host": "{bad_host}", "token": "tok", "pid": 100, "version": "0.1.0"}}"#);
        assert!(parse_handshake_line(&line).is_err(), "expected rejection for non-loopback host {bad_host}");
    }
    assert!(parse_handshake_line(r#"{"port": 8000, "host": "127.0.0.1", "token": "   ", "pid": 100, "version": "0.1.0"}"#).is_err());
    assert!(parse_handshake_line(r#"{"port": 0, "host": "127.0.0.1", "token": "tok", "pid": 100, "version": "0.1.0"}"#).is_err());
    assert!(parse_handshake_line(r#"{"port": 8000, "host": "127.0.0.1", "token": "tok", "pid": 0, "version": "0.1.0"}"#).is_err());
    assert!(parse_handshake_line(r#"{"port": 8000, "host": "127.0.0.1", "token": "tok", "pid": 100, "version": ""}"#).is_err());
}

#[test]
fn backend_process_rejects_non_loopback_config_and_empty_python_bin() {
    let bad_host = BackendConfig { host: "0.0.0.0".to_string(), ..BackendConfig::default() };
    assert!(BackendProcess::spawn(&bad_host).is_err());

    let empty_bin = BackendConfig { python_bin: "   ".to_string(), ..BackendConfig::default() };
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
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
    );
    let script_path = std::env::temp_dir().join(uniq);
    let script = "#!/bin/sh\nprintf '{\"port\": 45123, \"host\": \"127.0.0.1\", \"token\": \"mock_tok_987\", \"pid\": 4242, \"version\": \"0.1.0\"}\\n'\nsleep 30\n";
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

#[cfg(unix)]
#[test]
fn backend_process_reports_stderr_on_early_exit_without_handshake() {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    let uniq = format!("tracelens_fail_backend_{}", std::process::id());
    let script_path = std::env::temp_dir().join(uniq);
    fs::write(&script_path, "#!/bin/sh\necho 'boom on stderr' >&2\nexit 2\n").unwrap();
    let mut perms = fs::metadata(&script_path).unwrap().permissions();
    perms.set_mode(0o700);
    fs::set_permissions(&script_path, perms).unwrap();

    let cfg = BackendConfig {
        python_bin: script_path.to_string_lossy().into_owned(),
        ..BackendConfig::default()
    };
    let err = BackendProcess::spawn(&cfg).expect_err("expected early exit error");
    assert!(err.contains("boom on stderr"), "unexpected err: {err}");
    let _ = fs::remove_file(&script_path);
}
