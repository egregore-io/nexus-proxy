//! End-to-end tests for generic proxy stop/modify hooks, single retry on
//! hook-declared statuses, mid-answer exchange.stop, and fail-closed behavior
//! on every failure mode (slow/timeout, malformed answer, plugin error, daemon
//! gone, and 401 twice). Uses made-up tokens only.

#[cfg(unix)]
mod hooks_e2e {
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
            "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", ca_key.to_str().unwrap(), "-out", ca.to_str().unwrap(),
            "-days", "1", "-sha256", "-subj", "/CN=Disposable Hook Test CA",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        ]);
        run(&[
            "req", "-new", "-newkey", "rsa:2048", "-nodes",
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

    fn sign_stream_proof(key: &[u8; 32], path_and_query: &str) -> String {
        let ts = now_ms();
        let material = format!("nexus-proxy-stream\n{path_and_query}\n{ts}\n");
        let mut mac = Hmac::<Sha256>::new_from_slice(key).unwrap();
        mac.update(material.as_bytes());
        let mac_hex = hex::encode(mac.finalize().into_bytes());
        format!("{ts}.{mac_hex}")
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

    async fn read_chunked_piece<R: tokio::io::AsyncRead + Unpin>(reader: &mut BufReader<R>) -> Option<Vec<u8>> {
        let mut size_line = String::new();
        let n = reader.read_line(&mut size_line).await.ok()?;
        if n == 0 {
            return None;
        }
        let size = usize::from_str_radix(size_line.trim(), 16).ok()?;
        if size == 0 {
            let mut trailer = String::new();
            let _ = reader.read_line(&mut trailer).await;
            return None;
        }
        let mut buf = vec![0u8; size];
        reader.read_exact(&mut buf).await.ok()?;
        let mut crlf = [0u8; 2];
        reader.read_exact(&mut crlf).await.ok()?;
        Some(buf)
    }

    #[derive(Clone)]
    enum MockDaemonMode {
        AllowUnchanged,
        SwapHeaders,
        StopBeforeSend,
        RetryOn401Once,
        SlowTimeout,
        MalformedAnswer,
        UnsafeUpstream,
        PluginError,
    }

    async fn send_model_post(
        model_port: u16,
        route_token: &str,
        path: &str,
        body: &[u8],
    ) -> (String, Vec<(String, String)>, Vec<u8>) {
        let mut stream = TcpStream::connect(("127.0.0.1", model_port)).await.unwrap();
        let head = format!(
            "POST /a/{route_token}/nebula{path} HTTP/1.1\r\nHost: 127.0.0.1:{model_port}\r\nContent-Type: application/json\r\nAuthorization: Bearer fake-host-login\r\nX-Api-Key: fake-host-key\r\nX-Features: feat-a\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        stream.write_all(head.as_bytes()).await.unwrap();
        stream.write_all(body).await.unwrap();
        let mut reader = BufReader::new(stream);
        let (status, headers) = read_http_head(&mut reader).await;
        let mut out = Vec::new();
        if let Some(len) = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
            .and_then(|(_, v)| v.parse::<usize>().ok())
        {
            out.resize(len, 0);
            reader.read_exact(&mut out).await.unwrap();
        } else {
            reader.read_to_end(&mut out).await.unwrap();
        }
        (status, headers, out)
    }

    #[tokio::test]
    async fn hooks_modify_stop_retry_once_mid_answer_stop_and_fail_closed() {
        let temp = TempDir::new("hooks");
        let (ca_path, tls_config) = generate_tls(&temp.0);
        let acceptor = TlsAcceptor::from(tls_config);

        // Mock Nexus daemon IPC socket.
        let daemon_sock = temp.0.join("daemon.sock");
        let daemon_endpoint = temp.0.join("daemon-ipc-endpoint.json");
        let daemon_token = "fake-daemon-ipc-token";
        write_private(
            &daemon_endpoint,
            json!({"version": 1, "path": daemon_sock, "token": daemon_token})
                .to_string()
                .as_bytes(),
        );
        let daemon_listener = UnixListener::bind(&daemon_sock).unwrap();
        let daemon_mode = Arc::new(Mutex::new(MockDaemonMode::AllowUnchanged));
        let hook_calls = Arc::new(Mutex::new(Vec::<Value>::new()));
        let daemon_mode_srv = Arc::clone(&daemon_mode);
        let hook_calls_srv = Arc::clone(&hook_calls);

        let daemon_task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = daemon_listener.accept().await {
                let mode = Arc::clone(&daemon_mode_srv);
                let calls = Arc::clone(&hook_calls_srv);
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

                    let reply = if method == "plugin.db.whoami" {
                        json!({"version": 1, "requestId": req_id, "result": {"pluginId": "proxy", "prefix": "proxy_"}})
                    } else if method == "plugin.proxy.evaluate_request" {
                        calls.lock().await.push(params.clone());
                        let current = mode.lock().await.clone();
                        match current {
                            MockDaemonMode::AllowUnchanged => {
                                json!({"version": 1, "requestId": req_id, "result": {"allow": true}})
                            }
                            MockDaemonMode::SwapHeaders => json!({
                                "version": 1,
                                "requestId": req_id,
                                "result": {
                                    "allow": true,
                                    "actor": "test-login-hook",
                                    "headersUnset": ["x-api-key"],
                                    "headersSet": {"authorization": "Bearer fake-attached-token-1"},
                                    "headersAppend": {"x-features": "feat-b"},
                                }
                            }),
                            MockDaemonMode::StopBeforeSend => json!({
                                "version": 1,
                                "requestId": req_id,
                                "result": {
                                    "allow": false,
                                    "actor": "test-policy-hook",
                                    "status": 403,
                                    "reason": "blocked by policy",
                                    "body": {"type": "error", "error": {"type": "permission_error", "message": "blocked by policy"}},
                                }
                            }),
                            MockDaemonMode::RetryOn401Once => {
                                let attempt = params["retryAttempt"].as_u64().unwrap_or(0);
                                if attempt == 0 {
                                    json!({
                                        "version": 1,
                                        "requestId": req_id,
                                        "result": {
                                            "allow": true,
                                            "actor": "test-login-hook",
                                            "headersUnset": ["x-api-key"],
                                            "headersSet": {"authorization": "Bearer fake-stale-token"},
                                            "retryOnStatuses": [401],
                                            "retryToken": "fp-stale-001",
                                        }
                                    })
                                } else {
                                    assert_eq!(params["upstreamStatus"], 401);
                                    assert_eq!(params["retryToken"], "fp-stale-001");
                                    json!({
                                        "version": 1,
                                        "requestId": req_id,
                                        "result": {
                                            "allow": true,
                                            "actor": "test-login-hook",
                                            "headersUnset": ["x-api-key"],
                                            "headersSet": {"authorization": "Bearer fake-fresh-token"},
                                            "retryOnStatuses": [],
                                        }
                                    })
                                }
                            }
                            MockDaemonMode::SlowTimeout => {
                                tokio::time::sleep(Duration::from_millis(600)).await;
                                json!({"version": 1, "requestId": req_id, "result": {"allow": true}})
                            }
                            MockDaemonMode::MalformedAnswer => {
                                json!({"version": 1, "requestId": req_id, "result": "not-an-object"})
                            }
                            MockDaemonMode::UnsafeUpstream => json!({
                                "version": 1,
                                "requestId": req_id,
                                "result": {"allow": true, "upstreamOverride": "http://insecure.example"}
                            }),
                            MockDaemonMode::PluginError => json!({
                                "version": 1,
                                "requestId": req_id,
                                "error": {"code": -32000, "message": "fail-closed hook unavailable"}
                            }),
                        }
                    } else {
                        // Event ingest or other daemon calls.
                        json!({"version": 1, "requestId": req_id, "result": {"ok": true}})
                    };
                    let bytes = reply.to_string().into_bytes();
                    let _ = stream.write_u32(bytes.len() as u32).await;
                    let _ = stream.write_all(&bytes).await;
                });
            }
        });

        // Mock TLS upstream tracking every request it receives.
        let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_port = upstream_listener.local_addr().unwrap().port();
        let upstream_hits = Arc::new(AtomicUsize::new(0));
        let upstream_hits_srv = Arc::clone(&upstream_hits);
        let upstream_records = Arc::new(Mutex::new(Vec::<(String, Vec<(String, String)>, Vec<u8>)>::new()));
        let upstream_records_srv = Arc::clone(&upstream_records);
        let upstream_stream_hold = Arc::new(Notify::new());
        let upstream_stream_hold_srv = Arc::clone(&upstream_stream_hold);

        let upstream_task = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = upstream_listener.accept().await else { break };
                let acceptor = acceptor.clone();
                let hits = Arc::clone(&upstream_hits_srv);
                let records = Arc::clone(&upstream_records_srv);
                let hold = Arc::clone(&upstream_stream_hold_srv);
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(tcp).await else { return };
                    let mut reader = BufReader::new(tls);
                    let (line, headers) = read_http_head(&mut reader).await;
                    let len: usize = headers
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                        .and_then(|(_, v)| v.parse().ok())
                        .unwrap_or(0);
                    let mut body = vec![0u8; len];
                    if len > 0 {
                        reader.read_exact(&mut body).await.unwrap();
                    }
                    hits.fetch_add(1, Ordering::SeqCst);
                    records.lock().await.push((line.clone(), headers.clone(), body));
                    let mut tls = reader.into_inner();

                    let auth = headers
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
                        .map(|(_, v)| v.as_str())
                        .unwrap_or("");

                    if line.contains("/retry-ok") && auth == "Bearer fake-stale-token" {
                        let resp = b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 12\r\nConnection: close\r\n\r\n{\"err\":401!}";
                        let _ = tls.write_all(resp).await;
                    } else if line.contains("/retry-twice") {
                        let resp = b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 14\r\nConnection: close\r\n\r\n{\"err\":\"401x\"}";
                        let _ = tls.write_all(resp).await;
                    } else if line.contains("/mid-stop") {
                        let _ = tls
                            .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n8\r\npiece-1\n\r\n")
                            .await;
                        let _ = tls.flush().await;
                        hold.notified().await;
                        let _ = tls.write_all(b"8\r\npiece-2\n\r\n0\r\n\r\n").await;
                    } else {
                        let resp = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}";
                        let _ = tls.write_all(resp).await;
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

        let key = [0x6bu8; 32];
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
        let grant_id = "28".repeat(16);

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

        let binding_id = "66".repeat(16);
        let route_token = "b2".repeat(32);
        let native_digest = "d4".repeat(32);
        let mut nonce = 1u64;

        control_call(
            control_port, &key, &grant_id, &manifest_digest, Some(&instance_id), "launch",
            &json!({
                "binding": {
                    "bindingId": binding_id,
                    "agentId": "agent_hook_test",
                    "sessionId": "session_hook_test",
                    "runtimeId": "runtime_hook_test",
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

        // Prime first witness with AllowUnchanged.
        let first_req = tokio::spawn({
            let tok = route_token.clone();
            async move { send_model_post(model_port, &tok, "/prime", b"{\"hello\":1}").await }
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
        nonce += 1;
        let (st, _, _) = first_req.await.unwrap();
        assert_eq!(st, "HTTP/1.1 200 OK");

        // 1) Modify before send: swaps authorization, strips x-api-key, appends x-features.
        *daemon_mode.lock().await = MockDaemonMode::SwapHeaders;
        let (st, _, _) = send_model_post(model_port, &route_token, "/swap", b"{\"swap\":true}").await;
        assert_eq!(st, "HTTP/1.1 200 OK");
        {
            let recs = upstream_records.lock().await;
            let (_, hdrs, _) = recs.last().unwrap();
            assert!(hdrs.iter().any(|(k, v)| k.eq_ignore_ascii_case("authorization") && v == "Bearer fake-attached-token-1"), "{hdrs:?}");
            assert!(!hdrs.iter().any(|(k, _)| k.eq_ignore_ascii_case("x-api-key")), "host x-api-key leaked: {hdrs:?}");
            assert!(!hdrs.iter().any(|(_, v)| v.contains("fake-host-login")), "host login leaked: {hdrs:?}");
            assert!(hdrs.iter().any(|(k, v)| k.eq_ignore_ascii_case("x-features") && v == "feat-a,feat-b"), "{hdrs:?}");
            // Hook question itself never leaked caller's raw secret headers.
            let last_q = hook_calls.lock().await.last().unwrap().to_string();
            assert!(!last_q.contains("fake-host-login"));
            assert!(!last_q.contains("fake-host-key"));
        }

        // 2) Stop before send: returns custom 403 body and sends ZERO requests upstream.
        *daemon_mode.lock().await = MockDaemonMode::StopBeforeSend;
        let before = upstream_hits.load(Ordering::SeqCst);
        let (st, _, body) = send_model_post(model_port, &route_token, "/blocked", b"{}").await;
        assert_eq!(st, "HTTP/1.1 403 Forbidden");
        let body_json: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body_json["error"]["message"], "blocked by policy");
        assert_eq!(upstream_hits.load(Ordering::SeqCst), before);

        // 3) 401 once -> single retry with fresh token -> 200 OK, exact body replayed.
        *daemon_mode.lock().await = MockDaemonMode::RetryOn401Once;
        let before = upstream_hits.load(Ordering::SeqCst);
        let (st, _, _) = send_model_post(model_port, &route_token, "/retry-ok", b"{\"exact\":\"body-42\"}").await;
        assert_eq!(st, "HTTP/1.1 200 OK");
        assert_eq!(upstream_hits.load(Ordering::SeqCst), before + 2);
        {
            let recs = upstream_records.lock().await;
            let n = recs.len();
            assert_eq!(recs[n - 2].2, b"{\"exact\":\"body-42\"}");
            assert_eq!(recs[n - 1].2, b"{\"exact\":\"body-42\"}");
            assert!(recs[n - 1].1.iter().any(|(k, v)| k.eq_ignore_ascii_case("authorization") && v == "Bearer fake-fresh-token"));
        }

        // 4) 401 twice -> retries at most once and returns 401 directly to caller.
        let before = upstream_hits.load(Ordering::SeqCst);
        let (st, _, _) = send_model_post(model_port, &route_token, "/retry-twice", b"{}").await;
        assert_eq!(st, "HTTP/1.1 401 Unauthorized");
        assert_eq!(upstream_hits.load(Ordering::SeqCst), before + 2);

        // 5) Slow/hanging hook -> fails closed (503), ZERO requests sent upstream.
        *daemon_mode.lock().await = MockDaemonMode::SlowTimeout;
        let before = upstream_hits.load(Ordering::SeqCst);
        let (st, _, _) = send_model_post(model_port, &route_token, "/slow", b"{}").await;
        assert_eq!(st, "HTTP/1.1 503 Service Unavailable");
        assert_eq!(upstream_hits.load(Ordering::SeqCst), before);

        // 6) Malformed hook answer -> fails closed (503), ZERO requests sent upstream.
        *daemon_mode.lock().await = MockDaemonMode::MalformedAnswer;
        let before = upstream_hits.load(Ordering::SeqCst);
        let (st, _, _) = send_model_post(model_port, &route_token, "/malformed", b"{}").await;
        assert_eq!(st, "HTTP/1.1 503 Service Unavailable");
        assert_eq!(upstream_hits.load(Ordering::SeqCst), before);

        // 7) Unsafe upstream override (http://) -> fails closed (503), ZERO requests sent upstream.
        *daemon_mode.lock().await = MockDaemonMode::UnsafeUpstream;
        let before = upstream_hits.load(Ordering::SeqCst);
        let (st, _, _) = send_model_post(model_port, &route_token, "/unsafe", b"{}").await;
        assert_eq!(st, "HTTP/1.1 503 Service Unavailable");
        assert_eq!(upstream_hits.load(Ordering::SeqCst), before);

        // 8) Fail-closed plugin error -> fails closed (503), ZERO requests sent upstream.
        *daemon_mode.lock().await = MockDaemonMode::PluginError;
        let before = upstream_hits.load(Ordering::SeqCst);
        let (st, _, _) = send_model_post(model_port, &route_token, "/plugin-err", b"{}").await;
        assert_eq!(st, "HTTP/1.1 503 Service Unavailable");
        assert_eq!(upstream_hits.load(Ordering::SeqCst), before);

        // 9) Mid-answer stop via POST /nexus/v1/exchange.stop.
        *daemon_mode.lock().await = MockDaemonMode::AllowUnchanged;
        let mut reader_tcp = TcpStream::connect(("127.0.0.1", control_port)).await.unwrap();
        let stream_pq = "/nexus/v1/stream?after=0";
        let proof = sign_stream_proof(&key, stream_pq);
        reader_tcp
            .write_all(
                format!(
                    "GET {stream_pq} HTTP/1.1\r\nHost: 127.0.0.1:{control_port}\r\nX-Nexus-Stream-Proof: {proof}\r\nConnection: close\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut live_reader = BufReader::new(reader_tcp);
        let (rs, _) = read_http_head(&mut live_reader).await;
        assert_eq!(rs, "HTTP/1.1 200 OK");

        let mut mid_tcp = TcpStream::connect(("127.0.0.1", model_port)).await.unwrap();
        mid_tcp
            .write_all(
                format!(
                    "POST /a/{route_token}/nebula/mid-stop HTTP/1.1\r\nHost: 127.0.0.1:{model_port}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut mid_reader = BufReader::new(mid_tcp);
        let (ms, _) = read_http_head(&mut mid_reader).await;
        assert_eq!(ms, "HTTP/1.1 200 OK");
        let chunk1 = read_chunked_piece(&mut mid_reader).await.expect("chunk 1 arrived");
        assert_eq!(chunk1, b"piece-1\n");

        // Find the exchangeId for `/mid-stop` from the live raw stream.
        let mut pending = String::new();
        let mid_exchange_id = loop {
            let chunk = tokio::time::timeout(Duration::from_secs(3), read_chunked_piece(&mut live_reader))
                .await
                .unwrap()
                .unwrap();
            pending.push_str(&String::from_utf8(chunk).unwrap());
            let mut found = None;
            while let Some(pos) = pending.find('\n') {
                let line: String = pending.drain(..=pos).collect();
                if let Ok(rec) = serde_json::from_str::<Value>(line.trim())
                    && rec["kind"] == "start"
                    && rec["path"] == "/mid-stop"
                {
                    found = Some(rec["exchangeId"].as_str().unwrap().to_owned());
                    break;
                }
            }
            if let Some(id) = found {
                break id;
            }
        };

        let stop_res = control_call(
            control_port, &key, &grant_id, &manifest_digest, Some(&instance_id), "exchange.stop",
            &json!({"exchangeId": mid_exchange_id, "reason": "policy_mid_stop"}),
            nonce,
        )
        .await;
        assert_eq!(stop_res["stopped"], true);

        // Client stream terminates without receiving chunk 2.
        let next_chunk = tokio::time::timeout(Duration::from_secs(3), read_chunked_piece(&mut mid_reader))
            .await
            .expect("mid-answer stop terminated stream promptly");
        assert!(next_chunk.is_none(), "expected stream abort, got: {next_chunk:?}");

        // 10) Daemon gone (socket deleted) -> fails closed (503), ZERO requests sent upstream.
        daemon_task.abort();
        let _ = fs::remove_file(&daemon_sock);
        let before = upstream_hits.load(Ordering::SeqCst);
        let (st, _, _) = send_model_post(model_port, &route_token, "/daemon-gone", b"{}").await;
        assert_eq!(st, "HTTP/1.1 503 Service Unavailable");
        assert_eq!(upstream_hits.load(Ordering::SeqCst), before);

        upstream_stream_hold.notify_waiters();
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

    #[tokio::test]
    async fn after_success_side_read_refreshes_once_per_key_without_leaking_token() {
        let temp = TempDir::new("side-read");
        let (ca_path, tls_config) = generate_tls(&temp.0);
        let acceptor = TlsAcceptor::from(tls_config);

        let daemon_sock = temp.0.join("daemon.sock");
        let daemon_endpoint = temp.0.join("daemon-ipc-endpoint.json");
        write_private(
            &daemon_endpoint,
            json!({"version": 1, "path": daemon_sock, "token": "ipc-tok"})
                .to_string()
                .as_bytes(),
        );
        let daemon_listener = UnixListener::bind(&daemon_sock).unwrap();
        let retry_eval_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let retry_eval_count_srv = Arc::clone(&retry_eval_count);
        let daemon_task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = daemon_listener.accept().await {
                let retry_evals = Arc::clone(&retry_eval_count_srv);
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
                    let reply = if method == "plugin.db.whoami" {
                        json!({"version": 1, "requestId": req_id, "result": {"pluginId": "proxy", "prefix": "proxy_"}})
                    } else if method == "plugin.proxy.evaluate_request" {
                        let path = params["path"].as_str().unwrap_or("");
                        if path == "/v1internal:retrieveSummary" {
                            json!({
                                "version": 1,
                                "requestId": req_id,
                                "result": {
                                    "allow": true,
                                    "supersedesSideRead": {"key": "grp_beta", "intervalMs": 60_000}
                                }
                            })
                        } else if path == "/v1internal:supersedeDelayed" {
                            json!({
                                "version": 1,
                                "requestId": req_id,
                                "result": {
                                    "allow": true,
                                    "supersedesSideRead": {"key": "grp_delayed", "intervalMs": 60_000}
                                }
                            })
                        } else if path == "/v1internal:genDelayed" {
                            json!({
                                "version": 1,
                                "requestId": req_id,
                                "result": {
                                    "allow": true,
                                    "afterSuccessRead": {
                                        "key": "grp_delayed",
                                        "method": "POST",
                                        "path": "/v1internal:retrieveDelayedSummary",
                                        "body": "{}",
                                        "contentType": "application/json",
                                        "intervalMs": 60_000,
                                        "retryMs": 5_000,
                                        "timeoutMs": 5_000,
                                        "maxBytes": 65_536
                                    }
                                }
                            })
                        } else if path == "/v1internal:genRetry" {
                            let n = retry_evals.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            if n == 0 {
                                json!({
                                    "version": 1,
                                    "requestId": req_id,
                                    "result": {
                                        "allow": true,
                                        "retryOnStatuses": [429],
                                        "afterSuccessRead": {
                                            "key": "grp_retry",
                                            "method": "POST",
                                            "path": "/v1internal:retrieveRetrySummary",
                                            "body": "{}",
                                            "contentType": "application/json",
                                            "intervalMs": 60_000,
                                            "retryMs": 5_000,
                                            "timeoutMs": 5_000,
                                            "maxBytes": 65_536
                                        }
                                    }
                                })
                            } else {
                                // Final retry decision omits afterSuccessRead; proxy must not retain prior directive.
                                json!({
                                    "version": 1,
                                    "requestId": req_id,
                                    "result": {
                                        "allow": true
                                    }
                                })
                            }
                        } else if path == "/v1internal:genBeta" {
                            json!({
                                "version": 1,
                                "requestId": req_id,
                                "result": {
                                    "allow": true,
                                    "afterSuccessRead": {
                                        "key": "grp_beta",
                                        "method": "POST",
                                        "path": "/v1internal:retrieveSummary",
                                        "body": "{}",
                                        "contentType": "application/json",
                                        "intervalMs": 60_000,
                                        "retryMs": 5_000,
                                        "timeoutMs": 5_000,
                                        "maxBytes": 65_536
                                    }
                                }
                            })
                        } else {
                            json!({
                                "version": 1,
                                "requestId": req_id,
                                "result": {
                                    "allow": true,
                                    "afterSuccessRead": {
                                        "key": "grp_alpha",
                                        "method": "POST",
                                        "path": "/v1internal:retrieveSummary",
                                        "body": "{}",
                                        "contentType": "application/json",
                                        "intervalMs": 60_000,
                                        "retryMs": 5_000,
                                        "timeoutMs": 5_000,
                                        "maxBytes": 65_536
                                    }
                                }
                            })
                        }
                    } else {
                        json!({"version": 1, "requestId": req_id, "result": {"accepted": true}})
                    };
                    let bytes = reply.to_string().into_bytes();
                    let _ = stream.write_u32(bytes.len() as u32).await;
                    let _ = stream.write_all(&bytes).await;
                });
            }
        });

        let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_port = upstream_listener.local_addr().unwrap().port();
        let side_read_auths = Arc::new(Mutex::new(Vec::<String>::new()));
        let side_read_auths_srv = Arc::clone(&side_read_auths);
        let retry_req_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let retry_req_count_srv = Arc::clone(&retry_req_count);
        let retry_side_read_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let retry_side_read_hits_srv = Arc::clone(&retry_side_read_hits);
        let delayed_started = Arc::new(tokio::sync::Notify::new());
        let delayed_started_srv = Arc::clone(&delayed_started);
        let delayed_release = Arc::new(tokio::sync::Notify::new());
        let delayed_release_srv = Arc::clone(&delayed_release);
        let upstream_task = tokio::spawn(async move {
            while let Ok((tcp, _)) = upstream_listener.accept().await {
                let acc = acceptor.clone();
                let auths = Arc::clone(&side_read_auths_srv);
                let retry_reqs = Arc::clone(&retry_req_count_srv);
                let retry_hits = Arc::clone(&retry_side_read_hits_srv);
                let d_started = Arc::clone(&delayed_started_srv);
                let d_release = Arc::clone(&delayed_release_srv);
                tokio::spawn(async move {
                    let Ok(tls) = acc.accept(tcp).await else { return };
                    let mut reader = BufReader::new(tls);
                    let (req_line, req_headers) = read_http_head(&mut reader).await;
                    let content_len = req_headers
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                        .and_then(|(_, v)| v.parse::<usize>().ok())
                        .unwrap_or(0);
                    let mut req_body = vec![0u8; content_len];
                    if content_len > 0 && reader.read_exact(&mut req_body).await.is_err() {
                        return;
                    }
                    let req_path = req_line.split_whitespace().nth(1).unwrap_or("");
                    if req_path == "/v1internal:genRetry"
                        && retry_reqs.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0
                    {
                        let body = r#"{"error":"rate_limited"}"#;
                        let resp = format!(
                            "HTTP/1.1 429 Too Many Requests\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = reader.into_inner().write_all(resp.as_bytes()).await;
                        return;
                    }
                    let body = if req_path == "/v1internal:retrieveSummary" {
                        if let Some((_, v)) = req_headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("authorization")) {
                            auths.lock().await.push(v.clone());
                        }
                        r#"{"groups":[{"name":"Pool A","buckets":[{"window":"5h","remainingFraction":0.75}]}]}"#
                    } else if req_path == "/v1internal:retrieveRetrySummary" {
                        retry_hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        r#"{"groups":[{"name":"Retry Pool","buckets":[{"window":"5h","remainingFraction":0.5}]}]}"#
                    } else if req_path == "/v1internal:retrieveDelayedSummary" {
                        d_started.notify_one();
                        d_release.notified().await;
                        r#"{"groups":[{"name":"Delayed Pool","buckets":[{"window":"5h","remainingFraction":0.1}]}]}"#
                    } else {
                        r#"{"ok":true}"#
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-RateLimit-Remaining-Tokens: 4200\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = reader.into_inner().write_all(resp.as_bytes()).await;
                });
            }
        });

        let control_port = free_port();
        let model_port = free_port();
        let key = [0x42u8; 32];
        let key_path = temp.0.join("control.key");
        write_private(&key_path, &key);
        let state_dir = temp.0.join("state");
        fs::create_dir(&state_dir).unwrap();
        fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700)).unwrap();

        let manifest = json!({
            "pluginInterface": 1,
            "id": "nexus-proxy",
            "package": "@egregore/nexus-proxy",
            "version": "0.0.0-test.1",
            "controlEndpoint": {"transport": "http", "host": "127.0.0.1", "port": control_port},
            "modelListener": {"scheme": "http", "host": "127.0.0.1", "port": model_port},
            "capabilities": ["model.proxy", "health"],
            "protocols": ["nebula.wire"],
        });
        let manifest_text = manifest.to_string();
        let manifest_path = temp.0.join("manifest.json");
        write_private(&manifest_path, manifest_text.as_bytes());
        let manifest_digest = sha256_hex(manifest_text.as_bytes());
        let grant_id = "22".repeat(16);
        let config_path = temp.0.join("config.json");
        write_private(
            &config_path,
            json!({
                "pluginInterface": 1,
                "grantId": grant_id,
                "manifestDigest": manifest_digest,
                "manifestPath": manifest_path,
                "controlKeyPath": key_path,
                "stateDirectory": state_dir,
                "daemonEndpointPath": daemon_endpoint,
                "upstreams": {
                    "nebula.wire": {"origin": format!("https://127.0.0.1:{upstream_port}"), "basePath": ""},
                },
            })
            .to_string()
            .as_bytes(),
        );

        let mut child = Command::new(env!("CARGO_BIN_EXE_nexus-proxy"))
            .args(["--config", config_path.to_str().unwrap()])
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("NODE_EXTRA_CA_CERTS", &ca_path)
            .env("NEXUS_HOME", &temp.0)
            .env("NEXUS_PLUGIN_DB_TOKEN", "test-plugin-token")
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("spawn proxy");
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

        let route_token = "33".repeat(32);
        let binding_id = "44".repeat(16);
        let native_digest = "55".repeat(32);
        let lease = now_ms() + 50_000;
        let _ = control_call(
            control_port, &key, &grant_id, &manifest_digest, Some(&instance_id), "launch",
            &json!({
                "binding": {
                    "bindingId": binding_id,
                    "agentId": "a_side",
                    "sessionId": "s_side",
                    "runtimeId": "rt_side",
                    "incarnation": 1,
                    "launchGeneration": 1,
                    "harness": "nebula",
                },
                "routeToken": route_token,
                "routeSuffix": "nebula",
                "upstream": {"origin": format!("https://127.0.0.1:{upstream_port}"), "basePath": ""},
                "ownershipRevision": 1,
                "leaseExpiresAtMs": lease,
                "nativeInstanceDigest": null,
            }),
            1,
        )
        .await;
        let _ = control_call(
            control_port, &key, &grant_id, &manifest_digest, Some(&instance_id), "renew",
            &json!({
                "bindingId": binding_id,
                "ownershipRevision": 1,
                "nativeInstanceDigest": native_digest,
                "leaseExpiresAtMs": lease,
            }),
            2,
        )
        .await;

        // Open raw stream reader before traffic starts.
        let mut reader_tcp = TcpStream::connect(("127.0.0.1", control_port)).await.unwrap();
        let stream_pq = "/nexus/v1/stream?after=0";
        let proof = sign_stream_proof(&key, stream_pq);
        reader_tcp
            .write_all(
                format!(
                    "GET {stream_pq} HTTP/1.1\r\nHost: 127.0.0.1:{control_port}\r\nX-Nexus-Stream-Proof: {proof}\r\nConnection: close\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut live_reader = BufReader::new(reader_tcp);
        let (rs, _) = read_http_head(&mut live_reader).await;
        assert_eq!(rs, "HTTP/1.1 200 OK");

        // Confirm first request via witness.
        let first_req = tokio::spawn({
            let token = route_token.clone();
            async move { send_model_post(model_port, &token, "/v1internal:genAlpha", b"{}").await }
        });
        let witness = control_call(
            control_port, &key, &grant_id, &manifest_digest, Some(&instance_id), "witness.next",
            &json!({"bindingId": binding_id, "afterWitnessId": null, "waitMs": 5000}),
            3,
        )
        .await;
        let witness_id = witness["witness"]["witnessId"].as_str().unwrap().to_owned();
        let _ = control_call(
            control_port, &key, &grant_id, &manifest_digest, Some(&instance_id), "witness.ack",
            &json!({"bindingId": binding_id, "witnessId": witness_id, "ownershipRevision": 1}),
            4,
        )
        .await;
        let (st, _, _) = first_req.await.unwrap();
        assert_eq!(st, "HTTP/1.1 200 OK");

        // Wait until the single side-read for grp_alpha completes on RawStream.
        let mut pending = String::new();
        let mut saw_side_read_piece = false;
        let mut saw_ratelimit_header = false;
        let mut all_stream_text = String::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while !saw_side_read_piece && tokio::time::Instant::now() < deadline {
            let chunk = tokio::time::timeout(Duration::from_secs(2), read_chunked_piece(&mut live_reader))
                .await
                .unwrap()
                .unwrap();
            let text = String::from_utf8(chunk).unwrap();
            all_stream_text.push_str(&text);
            pending.push_str(&text);
            while let Some(pos) = pending.find('\n') {
                let line: String = pending.drain(..=pos).collect();
                if let Ok(rec) = serde_json::from_str::<Value>(line.trim()) {
                    if rec["kind"] == "response_head"
                        && rec["headers"].as_array().is_some_and(|arr| {
                            arr.iter().any(|pair| {
                                pair[0].as_str().is_some_and(|k| k.eq_ignore_ascii_case("x-ratelimit-remaining-tokens"))
                            })
                        })
                    {
                        saw_ratelimit_header = true;
                    }
                    if rec["kind"] == "response_piece"
                        && let Some(b64) = rec["data"].as_str()
                        && let Ok(raw) = BASE64.decode(b64)
                        && String::from_utf8_lossy(&raw).contains("Pool A")
                    {
                        saw_side_read_piece = true;
                    }
                }
            }
        }
        assert!(saw_side_read_piece, "expected side-read 200 body on RawStream");
        assert!(saw_ratelimit_header, "expected x-ratelimit-remaining-tokens preserved on RawStream");
        assert!(
            !all_stream_text.contains("fake-host-login"),
            "authorization token must never appear in RawStream"
        );

        // Second request on grp_alpha within intervalMs must NOT trigger another side-read.
        let (st2, _, _) = send_model_post(model_port, &route_token, "/v1internal:genAlpha", b"{}").await;
        assert_eq!(st2, "HTTP/1.1 200 OK");
        // Client request carrying supersedesSideRead for grp_beta defers grp_beta's side-read.
        let (st3, _, _) = send_model_post(model_port, &route_token, "/v1internal:retrieveSummary", b"{}").await;
        assert_eq!(st3, "HTTP/1.1 200 OK");
        let (st4, _, _) = send_model_post(model_port, &route_token, "/v1internal:genBeta", b"{}").await;
        assert_eq!(st4, "HTTP/1.1 200 OK");

        // Retry whose final decision omits afterSuccessRead must not retain the prior directive.
        let (st_retry, _, _) = send_model_post(model_port, &route_token, "/v1internal:genRetry", b"{}").await;
        assert_eq!(st_retry, "HTTP/1.1 200 OK");

        // Delayed in-flight side-read superseded before completion must not publish to RawStream.
        let (st_delayed, _, _) = send_model_post(model_port, &route_token, "/v1internal:genDelayed", b"{}").await;
        assert_eq!(st_delayed, "HTTP/1.1 200 OK");
        tokio::time::timeout(Duration::from_secs(2), delayed_started.notified())
            .await
            .expect("delayed side-read reached upstream");
        let (st_sup, _, _) = send_model_post(model_port, &route_token, "/v1internal:supersedeDelayed", b"{}").await;
        assert_eq!(st_sup, "HTTP/1.1 200 OK");
        delayed_release.notify_one();
        tokio::time::sleep(Duration::from_millis(150)).await;

        // Drain any remaining stream chunks briefly and confirm Delayed Pool was never published.
        let mut tail_stream = String::new();
        while let Ok(Some(chunk)) =
            tokio::time::timeout(Duration::from_millis(100), read_chunked_piece(&mut live_reader)).await
        {
            let text = String::from_utf8(chunk).unwrap();
            tail_stream.push_str(&text);
            for line in text.lines() {
                if let Ok(rec) = serde_json::from_str::<Value>(line.trim())
                    && rec["kind"] == "response_piece"
                    && let Some(b64) = rec["data"].as_str()
                    && let Ok(raw) = BASE64.decode(b64)
                {
                    assert!(
                        !String::from_utf8_lossy(&raw).contains("Delayed Pool"),
                        "superseded delayed side-read must never publish to RawStream"
                    );
                }
            }
        }
        assert!(
            !tail_stream.contains("fake-host-login"),
            "authorization token must never appear in RawStream"
        );
        assert_eq!(
            retry_side_read_hits.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "retry omitting afterSuccessRead must not retain prior directive"
        );

        let observed_auths = side_read_auths.lock().await.clone();
        // Exactly 2 calls total: 1 side-read for grp_alpha + 1 direct client call for grp_beta.
        assert_eq!(observed_auths, vec!["Bearer fake-host-login", "Bearer fake-host-login"]);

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
