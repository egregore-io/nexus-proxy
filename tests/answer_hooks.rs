//! End-to-end tests for generic response inspection, hold, replace, and stop hooks.
//! Uses made-up tokens only.

#[cfg(unix)]
mod answer_hooks_e2e {
    use base64::Engine;
    use base64::engine::general_purpose::{STANDARD as BASE64, URL_SAFE_NO_PAD};
    use hmac::{Hmac, Mac};
    use serde_json::{Value, json};
    use sha2::{Digest, Sha256};
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::{TcpListener, TcpStream, UnixListener};
    use tokio::sync::{Mutex, Notify};
    use tokio_rustls::TlsAcceptor;
    use tokio_rustls::rustls::ServerConfig;
    use tokio_rustls::rustls::pki_types::pem::PemObject;
    use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
            let path = fs::canonicalize("/tmp")
                .unwrap()
                .join(format!("nexus-proxy-{tag}-{}-{nanos}", std::process::id()));
            fs::create_dir(&path).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn write_private(path: &Path, bytes: &[u8]) {
        fs::write(path, bytes).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    fn sha256_hex(bytes: &[u8]) -> String {
        hex::encode(Sha256::digest(bytes))
    }

    fn now_ms() -> i64 {
        SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as i64
    }

    fn free_port() -> u16 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    }

    fn generate_tls(dir: &Path) -> (PathBuf, Arc<ServerConfig>) {
        let ca = dir.join("ca.pem");
        let ca_key = dir.join("ca.key");
        let leaf = dir.join("leaf.pem");
        let leaf_key = dir.join("leaf.key");
        let csr = dir.join("leaf.csr");
        let ext = dir.join("leaf.ext");
        let run = |args: &[&str]| {
            let status = Command::new("/usr/bin/openssl")
                .args(args)
                .current_dir(dir)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .expect("openssl runs");
            assert!(status.success(), "openssl failed for {args:?}");
        };
        run(&[
            "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
            "-keyout", ca_key.to_str().unwrap(), "-out", ca.to_str().unwrap(),
            "-days", "1", "-sha256", "-subj", "/CN=Disposable Answer Hook Test CA",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        ]);
        run(&[
            "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
            "-keyout", leaf_key.to_str().unwrap(), "-out", csr.to_str().unwrap(),
            "-subj", "/CN=127.0.0.1", "-sha256",
        ]);
        write_private(
            &ext,
            b"subjectAltName=IP:127.0.0.1\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n",
        );
        run(&[
            "x509", "-req", "-in", csr.to_str().unwrap(),
            "-CA", ca.to_str().unwrap(), "-CAkey", ca_key.to_str().unwrap(), "-CAcreateserial",
            "-out", leaf.to_str().unwrap(), "-days", "1", "-sha256",
            "-extfile", ext.to_str().unwrap(),
        ]);
        let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(&leaf)
            .unwrap()
            .map(Result::unwrap)
            .collect();
        let key = PrivateKeyDer::from_pem_file(&leaf_key).unwrap();
        let provider = Arc::new(tokio_rustls::rustls::crypto::aws_lc_rs::default_provider());
        let config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap();
        (ca, Arc::new(config))
    }

    fn sign_control(
        key: &[u8; 32],
        grant_id: &str,
        manifest_digest: &str,
        instance_id: Option<&str>,
        operation: &str,
        body: &[u8],
        nonce_num: u64,
    ) -> String {
        let now = now_ms();
        let expires = now + 30_000;
        let request_id = format!("{nonce_num:032x}");
        let nonce = format!("{:032x}", nonce_num + 1_000_000);
        let path = format!("/nexus/v1/{operation}");
        let body_digest = sha256_hex(body);
        let fields = [
            "nexus-proxy/control/v1/core-to-plugin".to_owned(),
            "1".to_owned(),
            grant_id.to_owned(),
            manifest_digest.to_owned(),
            request_id.clone(),
            now.to_string(),
            expires.to_string(),
            nonce.clone(),
            instance_id.unwrap_or("").to_owned(),
            "1".to_owned(),
            operation.to_owned(),
            "POST".to_owned(),
            path,
            String::new(),
            String::new(),
            body_digest,
        ];
        let mut material = Vec::new();
        for field in &fields {
            material.extend_from_slice(&(field.len() as u32).to_be_bytes());
            material.extend_from_slice(field.as_bytes());
        }
        let mut mac = Hmac::<Sha256>::new_from_slice(key).unwrap();
        mac.update(&material);
        let mac_hex = hex::encode(mac.finalize().into_bytes());
        let proof = json!({
            "pluginInterface": 1,
            "direction": "core-to-plugin",
            "grantId": grant_id,
            "manifestDigest": manifest_digest,
            "requestId": request_id,
            "issuedAtMs": now,
            "expiresAtMs": expires,
            "nonce": nonce,
            "instanceId": instance_id,
            "coreEpoch": 1,
            "operation": operation,
            "status": null,
            "requestDigest": null,
            "mac": mac_hex,
        })
        .to_string();
        URL_SAFE_NO_PAD.encode(proof)
    }

    #[allow(clippy::too_many_arguments)]
    async fn control_call(
        port: u16,
        key: &[u8; 32],
        grant_id: &str,
        manifest_digest: &str,
        instance_id: Option<&str>,
        operation: &str,
        payload: &Value,
        nonce_num: u64,
    ) -> Value {
        let body = payload.to_string();
        let proof = sign_control(key, grant_id, manifest_digest, instance_id, operation, body.as_bytes(), nonce_num);
        let raw = format!(
            "POST /nexus/v1/{operation} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nX-Nexus-Control-Proof: {proof}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        stream.write_all(raw.as_bytes()).await.unwrap();
        let mut reply = Vec::new();
        stream.read_to_end(&mut reply).await.unwrap();
        let text = String::from_utf8(reply).unwrap();
        let (head, body_str) = text.split_once("\r\n\r\n").expect("http reply");
        assert!(head.starts_with("HTTP/1.1 200 "), "control {operation} failed: {head}\n{body_str}");
        serde_json::from_str(body_str).unwrap()
    }

    async fn read_http_head<R: tokio::io::AsyncRead + Unpin>(reader: &mut BufReader<R>) -> (String, Vec<(String, String)>) {
        let mut request_line = String::new();
        reader.read_line(&mut request_line).await.unwrap();
        let mut headers = Vec::new();
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            let trimmed = line.trim_end_matches(['\r', '\n']);
            if trimmed.is_empty() {
                break;
            }
            let (name, value) = trimmed.split_once(':').unwrap();
            headers.push((name.to_owned(), value.trim().to_owned()));
        }
        (request_line.trim_end_matches(['\r', '\n']).to_owned(), headers)
    }

    async fn read_chunked_all<R: tokio::io::AsyncRead + Unpin>(reader: &mut BufReader<R>) -> Result<Vec<u8>, String> {
        let mut out = Vec::new();
        loop {
            let mut size_line = String::new();
            let n = reader.read_line(&mut size_line).await.map_err(|e| e.to_string())?;
            if n == 0 {
                return Err("unexpected EOF before terminating chunk".into());
            }
            let size = usize::from_str_radix(size_line.trim(), 16)
                .map_err(|e| format!("bad chunk size {size_line:?}: {e}"))?;
            if size == 0 {
                let mut trailer = String::new();
                reader.read_line(&mut trailer).await.map_err(|e| e.to_string())?;
                return Ok(out);
            }
            let mut buf = vec![0u8; size];
            reader.read_exact(&mut buf).await.map_err(|e| e.to_string())?;
            let mut crlf = [0u8; 2];
            reader.read_exact(&mut crlf).await.map_err(|e| e.to_string())?;
            if crlf != *b"\r\n" {
                return Err("missing chunk CRLF".into());
            }
            out.extend_from_slice(&buf);
        }
    }

    async fn send_model_post_stream(model_port: u16, route_token: &str, path: &str, body: &[u8]) -> BufReader<TcpStream> {
        let mut stream = TcpStream::connect(("127.0.0.1", model_port)).await.unwrap();
        let head = format!(
            "POST /a/{route_token}/nebula{path} HTTP/1.1\r\nHost: 127.0.0.1:{model_port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        stream.write_all(head.as_bytes()).await.unwrap();
        stream.write_all(body).await.unwrap();
        BufReader::new(stream)
    }

    #[derive(Clone)]
    enum Scenario {
        FastPath,
        HoldThenStopWithFrame,
        HoldThenPass,
        HoldThenReplace,
        HeadStop,
        HoldThenError,
    }

    fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
        headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }

    async fn write_chunk(tls: &mut tokio_rustls::server::TlsStream<TcpStream>, data: &[u8]) {
        let prefix = format!("{:x}\r\n", data.len());
        let _ = tls.write_all(prefix.as_bytes()).await;
        let _ = tls.write_all(data).await;
        let _ = tls.write_all(b"\r\n").await;
        let _ = tls.flush().await;
    }

    #[tokio::test]
    async fn response_hooks_hold_stop_replace_head_stop_fail_closed_and_fast_path() {
        let temp = TempDir::new("answer-hooks");
        let (ca_path, tls_config) = generate_tls(&temp.0);
        let acceptor = TlsAcceptor::from(tls_config);

        let scenario = Arc::new(Mutex::new(Scenario::FastPath));
        let response_hook_calls = Arc::new(AtomicUsize::new(0));
        let held_seen = Arc::new(Notify::new());
        let piece_two_gate = Arc::new(Notify::new());
        let piece_three_gate = Arc::new(Notify::new());
        let piece_counter = Arc::new(AtomicUsize::new(0));

        // Mock Nexus daemon IPC socket.
        let daemon_sock = temp.0.join("daemon.sock");
        let daemon_endpoint = temp.0.join("daemon-ipc-endpoint.json");
        write_private(
            &daemon_endpoint,
            json!({"version": 1, "path": daemon_sock, "token": "fake-daemon-token"})
                .to_string()
                .as_bytes(),
        );
        let daemon_listener = UnixListener::bind(&daemon_sock).unwrap();

        let scenario_d = Arc::clone(&scenario);
        let resp_calls_d = Arc::clone(&response_hook_calls);
        let held_seen_d = Arc::clone(&held_seen);
        let piece_counter_d = Arc::clone(&piece_counter);

        let daemon_task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = daemon_listener.accept().await {
                let scenario = Arc::clone(&scenario_d);
                let resp_calls = Arc::clone(&resp_calls_d);
                let held_seen = Arc::clone(&held_seen_d);
                let piece_counter = Arc::clone(&piece_counter_d);
                tokio::spawn(async move {
                    let Ok(len) = stream.read_u32().await else { return };
                    let mut buf = vec![0u8; len as usize];
                    if stream.read_exact(&mut buf).await.is_err() {
                        return;
                    }
                    let req: Value = serde_json::from_slice(&buf).unwrap();
                    let req_id = req["requestId"].as_str().unwrap().to_owned();
                    let method = req["call"]["method"].as_str().unwrap_or("");
                    let params = req["call"]["params"].clone();
                    let current = scenario.lock().await.clone();

                    let reply = match method {
                        "plugin.db.whoami" => json!({
                            "version": 1,
                            "requestId": req_id,
                            "result": { "pluginId": "proxy", "prefix": "proxy_" }
                        }),
                        "plugin.proxy.evaluate_request" => {
                            let inspect = !matches!(current, Scenario::FastPath);
                            json!({
                                "version": 1,
                                "requestId": req_id,
                                "result": {
                                    "allow": true,
                                    "inspectResponse": inspect,
                                }
                            })
                        }
                        "plugin.proxy.evaluate_response" => {
                            resp_calls.fetch_add(1, Ordering::SeqCst);
                            let stage = params["stage"].as_str().unwrap_or("");
                            let eof = params["eof"].as_bool().unwrap_or(false);
                            let held_bytes = params["heldBytes"].as_u64().unwrap_or(0);
                            match (current, stage) {
                                (Scenario::HeadStop, "head") => json!({
                                    "version": 1,
                                    "requestId": req_id,
                                    "result": {
                                        "action": "stop",
                                        "actor": "test-head-guard",
                                        "status": 403,
                                        "reason": "head refused",
                                        "body": {"error": {"code": "head_blocked"}},
                                    }
                                }),
                                (_, "head") => json!({
                                    "version": 1,
                                    "requestId": req_id,
                                    "result": {"action": "pass"}
                                }),
                                (Scenario::HoldThenStopWithFrame, "piece") => {
                                    let idx = piece_counter.fetch_add(1, Ordering::SeqCst) + 1;
                                    match idx {
                                        1 => {
                                            assert_eq!(held_bytes, 0);
                                            held_seen.notify_one();
                                            json!({"version": 1, "requestId": req_id, "result": {"action": "hold", "actor": "test-guard"}})
                                        }
                                        2 => {
                                            assert_eq!(held_bytes, b"chunk-start".len() as u64);
                                            held_seen.notify_one();
                                            json!({"version": 1, "requestId": req_id, "result": {"action": "hold", "actor": "test-guard"}})
                                        }
                                        _ => {
                                            assert_eq!(held_bytes, (b"chunk-start".len() + b"chunk-args".len()) as u64);
                                            json!({
                                                "version": 1,
                                                "requestId": req_id,
                                                "result": {
                                                    "action": "stop",
                                                    "actor": "test-guard",
                                                    "reason": "forbidden_block",
                                                    "data": BASE64.encode(b"STOPPED-CUSTOM-FRAME\n"),
                                                }
                                            })
                                        }
                                    }
                                }
                                (Scenario::HoldThenPass, "piece") => {
                                    if eof {
                                        json!({"version": 1, "requestId": req_id, "result": {"action": "pass"}})
                                    } else {
                                        let idx = piece_counter.fetch_add(1, Ordering::SeqCst) + 1;
                                        if idx == 1 {
                                            held_seen.notify_one();
                                            json!({"version": 1, "requestId": req_id, "result": {"action": "hold"}})
                                        } else {
                                            assert_eq!(held_bytes, b"first-part".len() as u64);
                                            json!({"version": 1, "requestId": req_id, "result": {"action": "pass"}})
                                        }
                                    }
                                }
                                (Scenario::HoldThenReplace, "piece") => {
                                    if eof {
                                        json!({"version": 1, "requestId": req_id, "result": {"action": "pass"}})
                                    } else {
                                        let idx = piece_counter.fetch_add(1, Ordering::SeqCst) + 1;
                                        if idx == 1 {
                                            held_seen.notify_one();
                                            json!({"version": 1, "requestId": req_id, "result": {"action": "hold"}})
                                        } else {
                                            json!({
                                                "version": 1,
                                                "requestId": req_id,
                                                "result": {
                                                    "action": "replace",
                                                    "actor": "test-rewriter",
                                                    "data": BASE64.encode(b"modified-payload-with-different-length-123456"),
                                                }
                                            })
                                        }
                                    }
                                }
                                (Scenario::HoldThenError, "piece") => {
                                    let idx = piece_counter.fetch_add(1, Ordering::SeqCst) + 1;
                                    if idx == 1 {
                                        held_seen.notify_one();
                                        json!({"version": 1, "requestId": req_id, "result": {"action": "hold"}})
                                    } else {
                                        json!({
                                            "version": 1,
                                            "requestId": req_id,
                                            "error": {"code": -32000, "message": "inspector failed"}
                                        })
                                    }
                                }
                                _ => json!({"version": 1, "requestId": req_id, "result": {"action": "pass"}}),
                            }
                        }
                        _ => json!({"version": 1, "requestId": req_id, "result": {"ok": true}}),
                    };

                    let bytes = reply.to_string().into_bytes();
                    let _ = stream.write_u32(bytes.len() as u32).await;
                    let _ = stream.write_all(&bytes).await;
                });
            }
        });

        // Mock TLS upstream.
        let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_port = upstream_listener.local_addr().unwrap().port();
        let gate2_u = Arc::clone(&piece_two_gate);
        let gate3_u = Arc::clone(&piece_three_gate);

        let upstream_task = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = upstream_listener.accept().await else { break };
                let acceptor = acceptor.clone();
                let gate2 = Arc::clone(&gate2_u);
                let gate3 = Arc::clone(&gate3_u);
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(tcp).await else { return };
                    let mut reader = BufReader::new(tls);
                    let (line, headers) = read_http_head(&mut reader).await;
                    let len: usize = header_value(&headers, "content-length")
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(0);
                    if len > 0 {
                        let mut body = vec![0u8; len];
                        reader.read_exact(&mut body).await.unwrap();
                    }
                    let mut tls = reader.into_inner();

                    if line.contains("/hold-stop") {
                        let _ = tls
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n")
                            .await;
                        write_chunk(&mut tls, b"chunk-start").await;
                        gate2.notified().await;
                        write_chunk(&mut tls, b"chunk-args").await;
                        gate3.notified().await;
                        write_chunk(&mut tls, b"chunk-end").await;
                        let _ = tls.write_all(b"0\r\n\r\n").await;
                    } else if line.contains("/hold-pass") {
                        let _ = tls
                            .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n")
                            .await;
                        write_chunk(&mut tls, b"first-part").await;
                        gate2.notified().await;
                        write_chunk(&mut tls, b"-second-part").await;
                        let _ = tls.write_all(b"0\r\n\r\n").await;
                    } else if line.contains("/hold-replace") {
                        let raw = b"part-1!part-2!";
                        let head = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            raw.len()
                        );
                        let _ = tls.write_all(head.as_bytes()).await;
                        let _ = tls.write_all(b"part-1!").await;
                        let _ = tls.flush().await;
                        gate2.notified().await;
                        let _ = tls.write_all(b"part-2!").await;
                    } else if line.contains("/head-stop") {
                        let _ = tls
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 16\r\nConnection: close\r\n\r\nsecret-body-data")
                            .await;
                    } else if line.contains("/hold-error") {
                        let _ = tls
                            .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n")
                            .await;
                        write_chunk(&mut tls, b"held-secret-chunk").await;
                        gate2.notified().await;
                        write_chunk(&mut tls, b"trigger-error").await;
                        let _ = tls.write_all(b"0\r\n\r\n").await;
                    } else {
                        let _ = tls
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}")
                            .await;
                    }
                    let _ = tls.flush().await;
                    let _ = tls.shutdown().await;
                });
            }
        });

        let control_port = free_port();
        let model_port = free_port();
        let state_dir = temp.0.join("state");
        fs::create_dir(&state_dir).unwrap();
        fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700)).unwrap();

        let key = [0x42u8; 32];
        let key_path = temp.0.join("control.key");
        write_private(&key_path, &key);

        let manifest = json!({
            "pluginInterface": 1,
            "id": "nexus-proxy",
            "package": "@egregore/nexus-proxy",
            "version": "0.3.0",
            "controlEndpoint": {"transport": "http", "host": "127.0.0.1", "port": control_port},
            "modelListener": {"scheme": "http", "host": "127.0.0.1", "port": model_port},
            "capabilities": ["model.proxy", "health"],
            "protocols": [],
        })
        .to_string();
        let manifest_path = temp.0.join("manifest.json");
        write_private(&manifest_path, manifest.as_bytes());
        let manifest_digest = sha256_hex(manifest.as_bytes());
        let grant_id = "17".repeat(16);

        let config = json!({
            "pluginInterface": 1,
            "grantId": grant_id,
            "manifestDigest": manifest_digest,
            "manifestPath": manifest_path,
            "controlKeyPath": key_path,
            "stateDirectory": state_dir,
            "daemonEndpointPath": daemon_endpoint,
            "upstreams": {},
        })
        .to_string();
        let config_path = temp.0.join("config.json");
        write_private(&config_path, config.as_bytes());

        let mut child = Command::new(env!("CARGO_BIN_EXE_nexus-proxy"))
            .args(["--config", config_path.to_str().unwrap()])
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("NODE_EXTRA_CA_CERTS", &ca_path)
            .env("NEXUS_HOME", &temp.0)
            .env("NEXUS_PLUGIN_DB_TOKEN", "fake-proxy-plugin-token")
            .env("NEXUS_PROXY_HOOK_TIMEOUT_MS", "200")
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("proxy starts");

        let child_stdout = child.stdout.take().unwrap();
        let ready_line = tokio::time::timeout(
            Duration::from_secs(5),
            tokio::task::spawn_blocking(move || {
                use std::io::BufRead;
                let mut reader = std::io::BufReader::new(child_stdout);
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                line
            }),
        )
        .await
        .unwrap()
        .unwrap();
        let ready: Value = serde_json::from_str(&ready_line).unwrap();
        let instance_id = ready["instanceId"].as_str().unwrap().to_owned();

        let binding_id = "55".repeat(16);
        let route_token = "a1".repeat(32);
        let native_digest = "c3".repeat(32);
        let mut nonce = 1u64;

        control_call(
            control_port, &key, &grant_id, &manifest_digest, Some(&instance_id), "launch",
            &json!({
                "binding": {
                    "bindingId": binding_id,
                    "agentId": "agent_answer_test",
                    "sessionId": "session_answer_test",
                    "runtimeId": "runtime_answer_test",
                    "incarnation": 1,
                    "launchGeneration": 1,
                    "harness": "nebula",
                },
                "routeToken": route_token,
                "routeSuffix": "nebula",
                "upstream": {"origin": format!("https://127.0.0.1:{upstream_port}"), "basePath": "/wire"},
                "ownershipRevision": 1,
                "leaseExpiresAtMs": now_ms() + 60_000,
                "nativeInstanceDigest": null,
            }),
            nonce,
        )
        .await;
        nonce += 1;

        control_call(
            control_port, &key, &grant_id, &manifest_digest, Some(&instance_id), "renew",
            &json!({
                "bindingId": binding_id,
                "ownershipRevision": 1,
                "nativeInstanceDigest": native_digest,
                "leaseExpiresAtMs": now_ms() + 60_000,
            }),
            nonce,
        )
        .await;
        nonce += 1;

        // 6) Zero-hook fast path (`inspectResponse: false`) primes witness with zero response hooks.
        *scenario.lock().await = Scenario::FastPath;
        response_hook_calls.store(0, Ordering::SeqCst);
        let first_req = tokio::spawn({
            let tok = route_token.clone();
            async move {
                let mut reader = send_model_post_stream(model_port, &tok, "/fast", b"{}").await;
                let (st, _) = read_http_head(&mut reader).await;
                let mut body = Vec::new();
                reader.read_to_end(&mut body).await.unwrap();
                (st, body)
            }
        });
        let next = control_call(
            control_port, &key, &grant_id, &manifest_digest, Some(&instance_id), "witness.next",
            &json!({"bindingId": binding_id, "afterWitnessId": null, "waitMs": 2_000}),
            nonce,
        )
        .await;
        nonce += 1;
        let witness_id = next["witness"]["witnessId"].as_str().unwrap();
        control_call(
            control_port, &key, &grant_id, &manifest_digest, Some(&instance_id), "witness.ack",
            &json!({"bindingId": binding_id, "witnessId": witness_id, "ownershipRevision": 1}),
            nonce,
        )
        .await;
        let (st, body) = first_req.await.unwrap();
        assert_eq!(st, "HTTP/1.1 200 OK");
        assert_eq!(body, b"{\"ok\":true}");
        assert_eq!(response_hook_calls.load(Ordering::SeqCst), 0, "fast path must make zero evaluate_response calls");

        // 1) Hold + stop before caller sees forbidden block.
        *scenario.lock().await = Scenario::HoldThenStopWithFrame;
        piece_counter.store(0, Ordering::SeqCst);
        let mut reader = send_model_post_stream(model_port, &route_token, "/hold-stop", b"{}").await;
        let (st, headers) = read_http_head(&mut reader).await;
        assert_eq!(st, "HTTP/1.1 200 OK");
        assert_eq!(header_value(&headers, "transfer-encoding"), Some("chunked"));
        tokio::time::timeout(Duration::from_secs(3), held_seen.notified()).await.expect("chunk 1 held");
        let mut probe = [0u8; 16];
        assert!(
            tokio::time::timeout(Duration::from_millis(80), reader.read(&mut probe)).await.is_err(),
            "chunk 1 must not reach client while held"
        );
        piece_two_gate.notify_one();
        tokio::time::timeout(Duration::from_secs(3), held_seen.notified()).await.expect("chunk 2 held");
        assert!(
            tokio::time::timeout(Duration::from_millis(80), reader.read(&mut probe)).await.is_err(),
            "chunk 2 must not reach client while held"
        );
        piece_three_gate.notify_one();
        let body = read_chunked_all(&mut reader).await.expect("stop frame closes chunked stream cleanly");
        assert_eq!(body, b"STOPPED-CUSTOM-FRAME\n");

        // 2) Hold + release unchanged (`pass`).
        *scenario.lock().await = Scenario::HoldThenPass;
        piece_counter.store(0, Ordering::SeqCst);
        let mut reader = send_model_post_stream(model_port, &route_token, "/hold-pass", b"{}").await;
        let (st, _) = read_http_head(&mut reader).await;
        assert_eq!(st, "HTTP/1.1 200 OK");
        tokio::time::timeout(Duration::from_secs(3), held_seen.notified()).await.expect("chunk 1 held");
        assert!(
            tokio::time::timeout(Duration::from_millis(80), reader.read(&mut probe)).await.is_err(),
            "held chunk must wait for pass"
        );
        piece_two_gate.notify_one();
        let body = read_chunked_all(&mut reader).await.expect("pass completes cleanly");
        assert_eq!(body, b"first-part-second-part");

        // 3) Hold + modify (`replace`) with different byte length than upstream Content-Length.
        *scenario.lock().await = Scenario::HoldThenReplace;
        piece_counter.store(0, Ordering::SeqCst);
        let mut reader = send_model_post_stream(model_port, &route_token, "/hold-replace", b"{}").await;
        let (st, headers) = read_http_head(&mut reader).await;
        assert_eq!(st, "HTTP/1.1 200 OK");
        assert!(header_value(&headers, "content-length").is_none(), "Content-Length must be removed");
        assert_eq!(header_value(&headers, "transfer-encoding"), Some("chunked"));
        tokio::time::timeout(Duration::from_secs(3), held_seen.notified()).await.expect("part 1 held");
        piece_two_gate.notify_one();
        let body = read_chunked_all(&mut reader).await.expect("replace completes cleanly");
        assert_eq!(body, b"modified-payload-with-different-length-123456");

        // 4) Response head stop.
        *scenario.lock().await = Scenario::HeadStop;
        let mut reader = send_model_post_stream(model_port, &route_token, "/head-stop", b"{}").await;
        let (st, _) = read_http_head(&mut reader).await;
        assert_eq!(st, "HTTP/1.1 403 Forbidden");
        let mut body = Vec::new();
        reader.read_to_end(&mut body).await.unwrap();
        let parsed: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["error"]["code"], "head_blocked");
        assert!(!String::from_utf8_lossy(&body).contains("secret-body-data"));

        // 5) Hook error while holding (`fail-closed`): held bytes never reach client and stream errors.
        *scenario.lock().await = Scenario::HoldThenError;
        piece_counter.store(0, Ordering::SeqCst);
        let mut reader = send_model_post_stream(model_port, &route_token, "/hold-error", b"{}").await;
        let (st, _) = read_http_head(&mut reader).await;
        assert_eq!(st, "HTTP/1.1 200 OK");
        tokio::time::timeout(Duration::from_secs(3), held_seen.notified()).await.expect("chunk 1 held");
        assert!(
            tokio::time::timeout(Duration::from_millis(80), reader.read(&mut probe)).await.is_err(),
            "held chunk must not leak before error"
        );
        piece_two_gate.notify_one();
        let err_result = read_chunked_all(&mut reader).await;
        assert!(err_result.is_err(), "hook error must abort chunked stream instead of closing cleanly: {err_result:?}");

        daemon_task.abort();
        upstream_task.abort();

        let pid = child.id() as i32;
        // SAFETY: sending SIGTERM to the child process we spawned.
        unsafe {
            libc::kill(pid, libc::SIGTERM);
        }
        let exit = tokio::time::timeout(
            Duration::from_secs(5),
            tokio::task::spawn_blocking(move || child.wait().unwrap()),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(exit.success(), "proxy exit status: {exit}");
    }
}
