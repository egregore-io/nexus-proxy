use sha2::{Digest, Sha256};
use std::io::{BufRead, BufReader};
use std::net::TcpListener;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn free_port() -> u16 {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind ephemeral port");
    listener.local_addr().unwrap().port()
}

#[test]
fn closing_piped_stdin_with_parent_watch_stops_rust_proxy_and_frees_ports() {
    #[cfg(unix)]
    let base_tmp = std::path::PathBuf::from("/tmp");
    #[cfg(not(unix))]
    let base_tmp = std::env::temp_dir();
    let tmp = base_tmp.join(format!(
        "nexus-rust-proxy-stdin-eof-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let state_dir = tmp.join("state");
    std::fs::create_dir_all(&state_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let tmp = std::fs::canonicalize(&tmp).unwrap();
    let state_dir = tmp.join("state");

    let control_port = free_port();
    let model_port = free_port();
    let key_path = tmp.join("control.key");
    std::fs::write(&key_path, [0xa7u8; 32]).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    let manifest_path = tmp.join("manifest.json");
    let manifest_bytes = serde_json::to_vec(&serde_json::json!({
        "pluginInterface": 1,
        "id": "nexus-proxy",
        "package": "@egregore/nexus-proxy",
        "version": "0.0.0-dev.1",
        "controlEndpoint": { "transport": "http", "host": "127.0.0.1", "port": control_port },
        "modelListener": { "scheme": "http", "host": "127.0.0.1", "port": model_port },
        "capabilities": ["model.proxy", "health"],
        "protocols": ["anthropic.messages", "openai.responses"]
    }))
    .unwrap();
    std::fs::write(&manifest_path, &manifest_bytes).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&manifest_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let manifest_digest: String = Sha256::digest(&manifest_bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();

    let cfg_path = tmp.join("config.json");
    let cfg = serde_json::json!({
        "pluginInterface": 1,
        "grantId": "19".repeat(16),
        "manifestDigest": manifest_digest,
        "manifestPath": manifest_path,
        "controlKeyPath": key_path,
        "stateDirectory": state_dir,
        "upstreams": {
            "anthropic.messages": { "origin": "https://api.anthropic.com", "basePath": "" },
            "openai.responses": { "origin": "https://api.openai.com", "basePath": "/v1" }
        }
    });
    std::fs::write(&cfg_path, serde_json::to_vec_pretty(&cfg).unwrap()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&cfg_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    let mut child = Command::new(env!("CARGO_BIN_EXE_nexus-proxy"))
        .arg("--config")
        .arg(&cfg_path)
        .env_remove("NEXUS_CLIENT_KEY")
        .env_remove("NEXUS_AGENT_ID")
        .env_remove("NEXUS_SESSION_ID")
        .env_remove("NEXUS_RUNTIME_ID")
        .env("NEXUS_PROXY_PARENT_WATCH_STDIN", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn nexus-proxy");

    let stdin = child.stdin.take().expect("piped stdin");
    let stdout = child.stdout.take().expect("piped stdout");
    let mut stderr = child.stderr.take().expect("piped stderr");
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    reader.read_line(&mut line).expect("read ready line");
    if !line.contains("\"status\":\"ready\"") {
        let mut err_out = String::new();
        let _ = std::io::Read::read_to_string(&mut stderr, &mut err_out);
        panic!("expected ready line, got stdout={line:?} stderr={err_out:?}");
    }

    // Dropping the parent's stdin handle simulates daemon SIGKILL / Windows TerminateProcess.
    drop(stdin);

    let deadline = Instant::now() + Duration::from_secs(4);
    let status = loop {
        if let Some(status) = child.try_wait().expect("try_wait") {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            panic!("rust nexus-proxy did not exit within 4s after stdin EOF");
        }
        std::thread::sleep(Duration::from_millis(25));
    };
    assert!(status.success(), "expected clean exit on stdin EOF, got {status}");

    // Both loopback ports must be released immediately after exit.
    TcpListener::bind(("127.0.0.1", control_port)).expect("control port must be free");
    TcpListener::bind(("127.0.0.1", model_port)).expect("model port must be free");
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn deferred_model_listener_refuses_model_port_until_opened_over_stdin() {
    use std::io::Write;
    use std::net::TcpStream;

    #[cfg(unix)]
    let base_tmp = std::path::PathBuf::from("/tmp");
    #[cfg(not(unix))]
    let base_tmp = std::env::temp_dir();
    let tmp = base_tmp.join(format!(
        "nexus-rust-proxy-defer-model-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let state_dir = tmp.join("state");
    std::fs::create_dir_all(&state_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let tmp = std::fs::canonicalize(&tmp).unwrap();
    let state_dir = tmp.join("state");

    let control_port = free_port();
    let model_port = free_port();
    let key_path = tmp.join("control.key");
    std::fs::write(&key_path, [0xa7u8; 32]).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    let manifest_path = tmp.join("manifest.json");
    let manifest_bytes = serde_json::to_vec(&serde_json::json!({
        "pluginInterface": 1,
        "id": "nexus-proxy",
        "package": "@egregore/nexus-proxy",
        "version": "0.0.0-dev.1",
        "controlEndpoint": { "transport": "http", "host": "127.0.0.1", "port": control_port },
        "modelListener": { "scheme": "http", "host": "127.0.0.1", "port": model_port },
        "capabilities": ["model.proxy", "health"],
        "protocols": ["anthropic.messages", "openai.responses"]
    }))
    .unwrap();
    std::fs::write(&manifest_path, &manifest_bytes).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&manifest_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let manifest_digest: String = Sha256::digest(&manifest_bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();

    let cfg_path = tmp.join("config.json");
    let cfg = serde_json::json!({
        "pluginInterface": 1,
        "grantId": "19".repeat(16),
        "manifestDigest": manifest_digest,
        "manifestPath": manifest_path,
        "controlKeyPath": key_path,
        "stateDirectory": state_dir,
        "upstreams": {
            "anthropic.messages": { "origin": "https://api.anthropic.com", "basePath": "" },
            "openai.responses": { "origin": "https://api.openai.com", "basePath": "/v1" }
        }
    });
    std::fs::write(&cfg_path, serde_json::to_vec_pretty(&cfg).unwrap()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&cfg_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    let mut child = Command::new(env!("CARGO_BIN_EXE_nexus-proxy"))
        .arg("--config")
        .arg(&cfg_path)
        .env_remove("NEXUS_CLIENT_KEY")
        .env_remove("NEXUS_AGENT_ID")
        .env_remove("NEXUS_SESSION_ID")
        .env_remove("NEXUS_RUNTIME_ID")
        .env("NEXUS_PROXY_PARENT_WATCH_STDIN", "1")
        .env("NEXUS_PROXY_DEFER_MODEL_LISTENER", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn nexus-proxy");

    let mut stdin = child.stdin.take().expect("piped stdin");
    let stdout = child.stdout.take().expect("piped stdout");
    let mut reader = BufReader::new(stdout);
    let mut ready_line = String::new();
    reader.read_line(&mut ready_line).expect("read ready line");
    let ready: serde_json::Value = serde_json::from_str(ready_line.trim()).expect("parse ready json");
    assert_eq!(ready["status"], "ready");
    assert_eq!(ready["modelDeferred"], true);

    // Control port is open; model port must refuse connections immediately.
    TcpStream::connect(("127.0.0.1", control_port)).expect("control port should be listening");
    let model_err = TcpStream::connect(("127.0.0.1", model_port))
        .expect_err("model port must be closed until open_model_listener");
    assert_eq!(model_err.kind(), std::io::ErrorKind::ConnectionRefused);

    // Signal proxy to open model listener.
    stdin
        .write_all(b"open_model_listener\n")
        .expect("write open command");
    stdin.flush().expect("flush open command");

    let mut model_line = String::new();
    reader.read_line(&mut model_line).expect("read model_ready line");
    let model_ready: serde_json::Value =
        serde_json::from_str(model_line.trim()).expect("parse model_ready json");
    assert_eq!(model_ready["status"], "model_ready");

    TcpStream::connect(("127.0.0.1", model_port)).expect("model port must accept after model_ready");

    // Closing stdin still shuts down cleanly and frees both ports.
    drop(stdin);
    let deadline = Instant::now() + Duration::from_secs(4);
    let status = loop {
        if let Some(status) = child.try_wait().expect("try_wait") {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            panic!("rust nexus-proxy did not exit within 4s after stdin EOF");
        }
        std::thread::sleep(Duration::from_millis(25));
    };
    assert!(status.success(), "expected clean exit on stdin EOF, got {status}");
    TcpListener::bind(("127.0.0.1", control_port)).expect("control port must be free");
    TcpListener::bind(("127.0.0.1", model_port)).expect("model port must be free");
    let _ = std::fs::remove_dir_all(&tmp);
}
