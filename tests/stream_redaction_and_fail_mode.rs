//! End-to-end tests for raw-stream credential redaction, post-hook reader copies,
//! and hook fail-mode handling when core is slow or unreachable.
//! Uses made-up tokens only.

#[cfg(unix)]
mod redaction_and_fail_mode_e2e {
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
    use tokio::sync::Mutex;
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
            "-days", "1", "-sha256", "-subj", "/CN=Disposable Redaction Test CA",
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

    fn sign_stream_proof(key: &[u8; 32], path_and_query: &str) -> String {
        let ts = now_ms();
        let material = format!("nexus-proxy-stream\n{path_and_query}\n{ts}\n");
        let mut mac = Hmac::<Sha256>::new_from_slice(key).unwrap();
        mac.update(material.as_bytes());
        let mac_hex = hex::encode(mac.finalize().into_bytes());
        format!("{ts}.{mac_hex}")
    }

    async fn read_http_head<R: AsyncBufReadExt + Unpin>(reader: &mut R) -> (String, Vec<(String, String)>) {
        let mut status = String::new();
        reader.read_line(&mut status).await.unwrap();
        let status = status.trim_end().to_owned();
        let mut headers = Vec::new();
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            let trimmed = line.trim_end();
            if trimmed.is_empty() {
                break;
            }
            if let Some((k, v)) = trimmed.split_once(':') {
                headers.push((k.trim().to_owned(), v.trim().to_owned()));
            }
        }
        (status, headers)
    }

    async fn read_chunked_piece<R: AsyncBufReadExt + AsyncReadExt + Unpin>(reader: &mut R) -> Option<Vec<u8>> {
        let mut size_line = String::new();
        if reader.read_line(&mut size_line).await.ok()? == 0 {
            return None;
        }
        let hex_size = size_line.trim().split(';').next().unwrap_or("");
        let size = usize::from_str_radix(hex_size, 16).ok()?;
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

    async fn read_chunked_all<R: AsyncBufReadExt + AsyncReadExt + Unpin>(reader: &mut R) -> Result<Vec<u8>, String> {
        let mut out = Vec::new();
        loop {
            let mut size_line = String::new();
            let n = reader.read_line(&mut size_line).await.map_err(|e| format!("read_line: {e}"))?;
            if n == 0 {
                return Err("eof before terminating zero chunk".into());
            }
            let hex_size = size_line.trim().split(';').next().unwrap_or("");
            let size = usize::from_str_radix(hex_size, 16).map_err(|e| format!("bad chunk size: {e}"))?;
            if size == 0 {
                let mut trailer = String::new();
                let _ = reader.read_line(&mut trailer).await;
                return Ok(out);
            }
            let mut buf = vec![0u8; size];
            reader.read_exact(&mut buf).await.map_err(|e| format!("read_exact: {e}"))?;
            let mut crlf = [0u8; 2];
            reader.read_exact(&mut crlf).await.map_err(|e| format!("crlf: {e}"))?;
            out.extend_from_slice(&buf);
        }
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
        let body = serde_json::to_vec(payload).unwrap();
        let proof = sign_control(key, grant_id, manifest_digest, instance_id, operation, &body, nonce_num);
        let mut tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let req = format!(
            "POST /nexus/v1/{operation} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nX-Nexus-Control-Proof: {proof}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        tcp.write_all(req.as_bytes()).await.unwrap();
        tcp.write_all(&body).await.unwrap();
        let mut reader = BufReader::new(tcp);
        let (status, _) = read_http_head(&mut reader).await;
        let mut resp = Vec::new();
        reader.read_to_end(&mut resp).await.unwrap();
        assert_eq!(
            status,
            "HTTP/1.1 200 OK",
            "control {operation} failed: {status}\n{}",
            String::from_utf8_lossy(&resp)
        );
        serde_json::from_slice(&resp).unwrap()
    }

    async fn read_exchange_records(
        reader: &mut BufReader<TcpStream>,
        pending: &mut String,
    ) -> Vec<Value> {
        let mut out = Vec::new();
        loop {
            while let Some(pos) = pending.find('\n') {
                let line: String = pending.drain(..=pos).collect();
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let rec: Value = serde_json::from_str(trimmed).expect("valid NDJSON record");
                let is_end = rec["kind"] == "end";
                out.push(rec);
                if is_end {
                    return out;
                }
            }
            let chunk = tokio::time::timeout(Duration::from_secs(5), read_chunked_piece(reader))
                .await
                .expect("stream chunk in time")
                .expect("stream stayed open");
            pending.push_str(&String::from_utf8(chunk).expect("utf-8 NDJSON"));
        }
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum HookBehavior {
        ModifyAndReplace,
        StopPieceWithoutData,
        SlowTimeout,
        PolicyFailClosed,
        PolicyFailOpenInspectSlowResp,
    }

    #[tokio::test]
    async fn raw_stream_redacts_all_logins_captures_post_hook_data_and_honors_fail_mode() {
        let dir = TempDir::new("redact-failmode");
        let (ca_path, tls_config) = generate_tls(&dir.0);
        let acceptor = TlsAcceptor::from(tls_config);

        let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_port = upstream_listener.local_addr().unwrap().port();
        let upstream_hits = Arc::new(AtomicUsize::new(0));
        let upstream_hits_srv = Arc::clone(&upstream_hits);

        let upstream_task = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = upstream_listener.accept().await else { break };
                let acceptor = acceptor.clone();
                let hits = Arc::clone(&upstream_hits_srv);
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(tcp).await else { return };
                    let mut reader = BufReader::new(tls);
                    let (req_line, headers) = read_http_head(&mut reader).await;
                    let content_len: usize = headers
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                        .and_then(|(_, v)| v.parse().ok())
                        .unwrap_or(0);
                    let mut body = vec![0u8; content_len];
                    if content_len > 0 {
                        let _ = reader.read_exact(&mut body).await;
                    }
                    hits.fetch_add(1, Ordering::SeqCst);
                    let mut tls = reader.into_inner();
                    if req_line.contains("/modify-and-replace") {
                        let chunk1 = b"raw-pre-hook-secret-part-one|";
                        let chunk2 = b"raw-pre-hook-secret-part-two";
                        let head = concat!(
                            "HTTP/1.1 200 OK\r\n",
                            "Content-Type: text/plain\r\n",
                            "Set-Cookie: resp_session=top-secret-resp-cookie\r\n",
                            "X-Resp-Removed: drop-me\r\n",
                            "X-Resp-Kept: keep-me\r\n",
                            "Transfer-Encoding: chunked\r\n",
                            "Connection: close\r\n\r\n"
                        );
                        let _ = tls.write_all(head.as_bytes()).await;
                        let _ = tls.write_all(format!("{:x}\r\n", chunk1.len()).as_bytes()).await;
                        let _ = tls.write_all(chunk1).await;
                        let _ = tls.write_all(b"\r\n").await;
                        let _ = tls.flush().await;
                        let _ = tls.write_all(format!("{:x}\r\n", chunk2.len()).as_bytes()).await;
                        let _ = tls.write_all(chunk2).await;
                        let _ = tls.write_all(b"\r\n0\r\n\r\n").await;
                        let _ = tls.flush().await;
                    } else if req_line.contains("/stop-piece") {
                        let chunk = b"forbidden-pre-hook-bytes";
                        let head = concat!(
                            "HTTP/1.1 200 OK\r\n",
                            "Content-Type: text/plain\r\n",
                            "Transfer-Encoding: chunked\r\n",
                            "Connection: close\r\n\r\n"
                        );
                        let _ = tls.write_all(head.as_bytes()).await;
                        let _ = tls.write_all(format!("{:x}\r\n", chunk.len()).as_bytes()).await;
                        let _ = tls.write_all(chunk).await;
                        let _ = tls.write_all(b"\r\n0\r\n\r\n").await;
                        let _ = tls.flush().await;
                    } else {
                        let reply = b"{\"upstream\":\"ok\"}";
                        let head = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            reply.len()
                        );
                        let _ = tls.write_all(head.as_bytes()).await;
                        let _ = tls.write_all(reply).await;
                        let _ = tls.flush().await;
                    }
                });
            }
        });

        let daemon_sock = dir.0.join("daemon.sock");
        let daemon_endpoint = dir.0.join("daemon-endpoint.json");
        write_private(
            &daemon_endpoint,
            json!({ "version": 1, "path": daemon_sock, "token": "fake-daemon-token" })
                .to_string()
                .as_bytes(),
        );
        write_private(
            &dir.0.join("daemon-ipc-endpoint.json"),
            json!({ "version": 1, "path": daemon_sock, "token": "fake-daemon-token" })
                .to_string()
                .as_bytes(),
        );
        let daemon_listener = UnixListener::bind(&daemon_sock).unwrap();
        let behavior = Arc::new(Mutex::new(HookBehavior::ModifyAndReplace));
        let behavior_srv = Arc::clone(&behavior);
        let daemon_task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = daemon_listener.accept().await else { break };
                let behavior = Arc::clone(&behavior_srv);
                tokio::spawn(async move {
                    let Ok(len) = stream.read_u32().await else { return };
                    let mut buf = vec![0u8; len as usize];
                    if stream.read_exact(&mut buf).await.is_err() {
                        return;
                    }
                    let req: Value = serde_json::from_slice(&buf).unwrap();
                    let req_id = req["requestId"].as_str().unwrap_or("").to_owned();
                    let method = req["call"]["method"].as_str().unwrap_or("");
                    let params = &req["call"]["params"];
                    let cur = *behavior.lock().await;

                    let reply = match (method, cur) {
                        ("plugin.db.whoami", _) => json!({
                            "version": 1,
                            "requestId": req_id,
                            "result": { "pluginId": "proxy", "prefix": "proxy_" }
                        }),
                        (_, HookBehavior::SlowTimeout) => {
                            tokio::time::sleep(Duration::from_secs(2)).await;
                            return;
                        }
                        ("plugin.proxy.evaluate_request", HookBehavior::ModifyAndReplace) => {
                            json!({
                                "version": 1,
                                "requestId": req_id,
                                "result": {
                                    "allow": true,
                                    "headersSet": {
                                        "x-hook-added": "post-hook-req-header",
                                        "authorization": "Bearer injected-secret-login-token",
                                        "x-opaque-session-ticket": "injected-opaque-secret"
                                    },
                                    "headersUnset": ["x-client-removed"],
                                    "redactHeaders": ["x-opaque-session-ticket"],
                                    "redactQueryParams": ["opaque_ticket"],
                                    "inspectResponse": true,
                                    "requestFailClosed": false,
                                    "responseFailClosed": false
                                }
                            })
                        }
                        ("plugin.proxy.evaluate_response", HookBehavior::ModifyAndReplace) => {
                            let stage = params["stage"].as_str().unwrap_or("");
                            if stage == "head" {
                                json!({
                                    "version": 1,
                                    "requestId": req_id,
                                    "result": {
                                        "action": "pass",
                                        "headersSet": { "x-resp-hook-added": "after-head-hook" },
                                        "headersUnset": ["x-resp-removed"],
                                        "responseFailClosed": false
                                    }
                                })
                            } else {
                                let path = params["path"].as_str().unwrap_or("");
                                let eof = params["eof"].as_bool().unwrap_or(false);
                                if path != "/modify-and-replace" || eof {
                                    json!({
                                        "version": 1,
                                        "requestId": req_id,
                                        "result": { "action": "pass", "responseFailClosed": false }
                                    })
                                } else {
                                    let bytes = BASE64
                                        .decode(params["data"].as_str().unwrap_or(""))
                                        .unwrap_or_default();
                                    let text = String::from_utf8_lossy(&bytes);
                                    if text.contains("part-two") {
                                        json!({
                                            "version": 1,
                                            "requestId": req_id,
                                            "result": {
                                                "action": "replace",
                                                "data": BASE64.encode(b"post-hook-cleaned-body"),
                                                "responseFailClosed": false
                                            }
                                        })
                                    } else {
                                        json!({
                                            "version": 1,
                                            "requestId": req_id,
                                            "result": { "action": "hold", "responseFailClosed": false }
                                        })
                                    }
                                }
                            }
                        }
                        ("plugin.proxy.evaluate_request", HookBehavior::StopPieceWithoutData) => {
                            json!({
                                "version": 1,
                                "requestId": req_id,
                                "result": {
                                    "allow": true,
                                    "inspectResponse": true,
                                    "requestFailClosed": false,
                                    "responseFailClosed": false
                                }
                            })
                        }
                        ("plugin.proxy.evaluate_response", HookBehavior::StopPieceWithoutData) => {
                            let stage = params["stage"].as_str().unwrap_or("");
                            if stage == "head" {
                                json!({ "version": 1, "requestId": req_id, "result": { "action": "pass" } })
                            } else {
                                json!({ "version": 1, "requestId": req_id, "result": { "action": "stop", "reason": "blocked_piece" } })
                            }
                        }
                        ("plugin.proxy.evaluate_request", HookBehavior::PolicyFailClosed) => {
                            json!({
                                "version": 1,
                                "requestId": req_id,
                                "result": {
                                    "allow": true,
                                    "requestFailClosed": true,
                                    "responseFailClosed": true
                                }
                            })
                        }
                        ("plugin.proxy.evaluate_request", HookBehavior::PolicyFailOpenInspectSlowResp) => {
                            json!({
                                "version": 1,
                                "requestId": req_id,
                                "result": {
                                    "allow": true,
                                    "inspectResponse": true,
                                    "requestFailClosed": false,
                                    "responseFailClosed": false
                                }
                            })
                        }
                        ("plugin.proxy.evaluate_response", HookBehavior::PolicyFailOpenInspectSlowResp) => {
                            tokio::time::sleep(Duration::from_secs(2)).await;
                            return;
                        }
                        _ => json!({ "version": 1, "requestId": req_id, "result": { "ok": true } }),
                    };

                    let bytes = reply.to_string().into_bytes();
                    let _ = stream.write_u32(bytes.len() as u32).await;
                    let _ = stream.write_all(&bytes).await;
                });
            }
        });

        let model_port = free_port();
        let control_port = free_port();
        let state_dir = dir.0.join("state");
        fs::create_dir(&state_dir).unwrap();
        fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700)).unwrap();

        let key = [0x6b; 32];
        let key_path = dir.0.join("control.key");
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
        let manifest_path = dir.0.join("manifest.json");
        write_private(&manifest_path, manifest.as_bytes());
        let manifest_digest = sha256_hex(manifest.as_bytes());
        let grant_id_owned = "29".repeat(16);
        let grant_id = grant_id_owned.as_str();

        let config_path = dir.0.join("config.json");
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
                "upstreams": {},
            })
            .to_string()
            .as_bytes(),
        );

        let mut child = Command::new(env!("CARGO_BIN_EXE_nexus-proxy"))
            .arg("--config")
            .arg(&config_path)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("NODE_EXTRA_CA_CERTS", &ca_path)
            .env("NEXUS_HOME", &dir.0)
            .env("NEXUS_PLUGIN_DB_TOKEN", "fake-proxy-plugin-token")
            .env("NEXUS_PROXY_HOOK_TIMEOUT_MS", "200")
            .env("NEXUS_PROXY_REQUEST_HOOKS_FAIL_CLOSED", "0")
            .env("NEXUS_PROXY_RESPONSE_HOOKS_FAIL_CLOSED", "0")
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("spawn nexus-proxy");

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

        let open_binding_id = "11".repeat(16);
        let open_token = "a1".repeat(32);
        let closed_binding_id = "22".repeat(16);
        let closed_token = "b2".repeat(32);
        let native_digest = "c3".repeat(32);
        let mut nonce = 1u64;

        // Launch route 1 (failMode: "open") and route 2 (failMode: "closed").
        for (idx, (bid, tok, fm)) in [
            (&open_binding_id, &open_token, "open"),
            (&closed_binding_id, &closed_token, "closed"),
        ]
        .into_iter()
        .enumerate()
        {
            control_call(
                control_port, &key, grant_id, &manifest_digest, Some(&instance_id), "launch",
                &json!({
                    "binding": {
                        "bindingId": bid,
                        "agentId": format!("agent_redaction_{idx}"),
                        "sessionId": format!("session_redaction_{idx}"),
                        "runtimeId": format!("runtime_redaction_{idx}"),
                        "incarnation": 1,
                        "launchGeneration": 1,
                        "harness": "nebula",
                        "failMode": fm,
                    },
                    "routeToken": tok,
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
                control_port, &key, grant_id, &manifest_digest, Some(&instance_id), "renew",
                &json!({
                    "bindingId": bid,
                    "ownershipRevision": 1,
                    "nativeInstanceDigest": native_digest,
                    "leaseExpiresAtMs": now_ms() + 60_000,
                }),
                nonce,
            )
            .await;
            nonce += 1;
        }

        // Open live raw stream from after=0.
        let mut live_tcp = TcpStream::connect(("127.0.0.1", control_port)).await.unwrap();
        let live_pq = "/nexus/v1/stream?after=0";
        let live_proof = sign_stream_proof(&key, live_pq);
        live_tcp
            .write_all(
                format!(
                    "GET {live_pq} HTTP/1.1\r\nHost: 127.0.0.1:{control_port}\r\nX-Nexus-Stream-Proof: {live_proof}\r\nConnection: close\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut live_reader = BufReader::new(live_tcp);
        let (stream_status, _) = read_http_head(&mut live_reader).await;
        assert_eq!(stream_status, "HTTP/1.1 200 OK");
        let mut live_pending = String::new();

        // Prime both routes' first witness AND test redaction + post-hook reader copies on route 1.
        let req_task = {
            let tok = open_token.clone();
            tokio::spawn(async move {
                let mut tcp = TcpStream::connect(("127.0.0.1", model_port)).await.unwrap();
                let payload = b"{\"hello\":\"world\"}";
                let raw = format!(
                    concat!(
                        "POST /a/{tok}/nebula/modify-and-replace?key=secret-query-key&api_key=secret-apikey&vendor_token=secret-vt&opaque_ticket=secret-ot&alt=sse&keep=yes HTTP/1.1\r\n",
                        "Host: 127.0.0.1:{port}\r\n",
                        "Content-Type: application/json\r\n",
                        "Authorization: Bearer secret-bearer\r\n",
                        "X-Api-Key: secret-x-api-key\r\n",
                        "X-Goog-Api-Key: secret-goog-key\r\n",
                        "Cookie: sid=secret-cookie\r\n",
                        "X-Vendor-Key: secret-vendor-key\r\n",
                        "X-Device-Token: secret-device-token\r\n",
                        "X-Opaque-Session-Ticket: secret-client-opaque\r\n",
                        "Idempotency-Key: keep-idem-42\r\n",
                        "X-Client-Removed: drop-before-stream\r\n",
                        "Content-Length: {len}\r\n",
                        "Connection: close\r\n\r\n"
                    ),
                    tok = tok,
                    port = model_port,
                    len = payload.len()
                );
                tcp.write_all(raw.as_bytes()).await.unwrap();
                tcp.write_all(payload).await.unwrap();
                let mut reader = BufReader::new(tcp);
                let (st, hdrs) = read_http_head(&mut reader).await;
                let body = read_chunked_all(&mut reader).await.unwrap();
                (st, hdrs, body)
            })
        };

        let next = control_call(
            control_port, &key, grant_id, &manifest_digest, Some(&instance_id), "witness.next",
            &json!({"bindingId": open_binding_id, "afterWitnessId": null, "waitMs": 2_000}),
            nonce,
        )
        .await;
        nonce += 1;
        control_call(
            control_port, &key, grant_id, &manifest_digest, Some(&instance_id), "witness.ack",
            &json!({"bindingId": open_binding_id, "witnessId": next["witness"]["witnessId"], "ownershipRevision": 1}),
            nonce,
        )
        .await;
        nonce += 1;

        let (st, resp_hdrs, resp_body) = req_task.await.unwrap();
        assert_eq!(st, "HTTP/1.1 200 OK");
        assert!(resp_hdrs.iter().any(|(k, v)| k.eq_ignore_ascii_case("x-resp-hook-added") && v == "after-head-hook"));
        assert!(!resp_hdrs.iter().any(|(k, _)| k.eq_ignore_ascii_case("x-resp-removed")));
        assert_eq!(resp_body, b"post-hook-cleaned-body");

        // Inspect exchange 1 on the raw stream:
        // - ALL login headers & query params stripped (including x-goog-api-key, ?key=, unknown key/token, dynamic plugin list, AND hook-injected auth!)
        // - Non-secret headers/params preserved (`idempotency-key`, `alt=sse&keep=yes`)
        // - Post-hook request headers, response headers, and replaced response piece visible; pre-hook removed headers & held pre-hook body NEVER visible!
        let ex1 = read_exchange_records(&mut live_reader, &mut live_pending).await;
        let start = ex1.iter().find(|r| r["kind"] == "start").expect("start record");
        assert_eq!(start["query"], "?alt=sse&keep=yes");
        let start_str = start.to_string();
        for forbidden in [
            "secret-query-key",
            "secret-apikey",
            "secret-vt",
            "secret-ot",
            "secret-bearer",
            "secret-x-api-key",
            "secret-goog-key",
            "secret-cookie",
            "secret-vendor-key",
            "secret-device-token",
            "secret-client-opaque",
            "injected-secret-login-token",
            "injected-opaque-secret",
            "drop-before-stream",
            "x-client-removed",
        ] {
            assert!(!start_str.contains(forbidden), "start leaked '{forbidden}': {start_str}");
        }
        assert!(start_str.contains("post-hook-req-header"), "post-hook header missing from start: {start_str}");
        assert!(start_str.contains("keep-idem-42"), "idempotency-key missing from start: {start_str}");

        let resp_head = ex1.iter().find(|r| r["kind"] == "response_head").expect("response_head record");
        let resp_head_str = resp_head.to_string();
        assert!(resp_head_str.contains("after-head-hook"), "post-hook resp header missing: {resp_head_str}");
        assert!(resp_head_str.contains("keep-me"), "non-secret resp header missing: {resp_head_str}");
        assert!(!resp_head_str.contains("top-secret-resp-cookie"), "set-cookie leaked: {resp_head_str}");
        assert!(!resp_head_str.contains("drop-me"), "removed resp header leaked: {resp_head_str}");

        let mut streamed_resp = Vec::new();
        for rec in ex1.iter().filter(|r| r["kind"] == "response_piece") {
            streamed_resp.extend(BASE64.decode(rec["data"].as_str().unwrap()).unwrap());
        }
        assert_eq!(streamed_resp, b"post-hook-cleaned-body");
        let streamed_text = String::from_utf8_lossy(&streamed_resp);
        assert!(!streamed_text.contains("raw-pre-hook-secret"), "pre-hook body leaked to stream: {streamed_text}");

        // Exchange 2: response piece stopped without data -> stopped bytes never emitted to raw stream.
        *behavior.lock().await = HookBehavior::StopPieceWithoutData;
        {
            let mut tcp = TcpStream::connect(("127.0.0.1", model_port)).await.unwrap();
            tcp.write_all(
                format!(
                    "POST /a/{open_token}/nebula/stop-piece HTTP/1.1\r\nHost: 127.0.0.1:{model_port}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
            let mut reader = BufReader::new(tcp);
            let (st, _) = read_http_head(&mut reader).await;
            assert_eq!(st, "HTTP/1.1 200 OK");
            let _ = read_chunked_all(&mut reader).await;
        }
        let ex2 = read_exchange_records(&mut live_reader, &mut live_pending).await;
        let ex2_pieces: Vec<_> = ex2.iter().filter(|r| r["kind"] == "response_piece").collect();
        assert!(ex2_pieces.is_empty(), "stopped bytes must never be emitted to stream: {ex2_pieces:?}");

        // Prime route 2 witness cleanly first while core responds.
        *behavior.lock().await = HookBehavior::ModifyAndReplace;
        let prime2 = {
            let tok = closed_token.clone();
            tokio::spawn(async move {
                let mut tcp = TcpStream::connect(("127.0.0.1", model_port)).await.unwrap();
                tcp.write_all(
                    format!(
                        "POST /a/{tok}/nebula/prime-closed HTTP/1.1\r\nHost: 127.0.0.1:{model_port}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
                let mut reader = BufReader::new(tcp);
                let (st, _) = read_http_head(&mut reader).await;
                let _ = read_chunked_all(&mut reader).await;
                st
            })
        };
        let next2 = control_call(
            control_port, &key, grant_id, &manifest_digest, Some(&instance_id), "witness.next",
            &json!({"bindingId": closed_binding_id, "afterWitnessId": null, "waitMs": 2_000}),
            nonce,
        )
        .await;
        nonce += 1;
        control_call(
            control_port, &key, grant_id, &manifest_digest, Some(&instance_id), "witness.ack",
            &json!({"bindingId": closed_binding_id, "witnessId": next2["witness"]["witnessId"], "ownershipRevision": 1}),
            nonce,
        )
        .await;
        assert_eq!(prime2.await.unwrap(), "HTTP/1.1 200 OK");
        let _ = read_exchange_records(&mut live_reader, &mut live_pending).await;

        // Point 4a: Core times out while requestFailClosed == false:
        // - Route 1 (failClosed: false) FAILS OPEN -> 200 OK from upstream.
        // - Route 2 (failClosed: true) FAILS CLOSED -> 503 Service Unavailable, ZERO upstream hits.
        *behavior.lock().await = HookBehavior::SlowTimeout;
        {
            let before = upstream_hits.load(Ordering::SeqCst);
            let mut tcp = TcpStream::connect(("127.0.0.1", model_port)).await.unwrap();
            tcp.write_all(
                format!(
                    "POST /a/{open_token}/nebula/open-timeout HTTP/1.1\r\nHost: 127.0.0.1:{model_port}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
            let mut reader = BufReader::new(tcp);
            let (st, _) = read_http_head(&mut reader).await;
            assert_eq!(st, "HTTP/1.1 200 OK", "fail-open route should succeed on core timeout");
            assert_eq!(upstream_hits.load(Ordering::SeqCst), before + 1);
            let _ = read_exchange_records(&mut live_reader, &mut live_pending).await;
        }
        {
            let before = upstream_hits.load(Ordering::SeqCst);
            let mut tcp = TcpStream::connect(("127.0.0.1", model_port)).await.unwrap();
            tcp.write_all(
                format!(
                    "POST /a/{closed_token}/nebula/closed-timeout HTTP/1.1\r\nHost: 127.0.0.1:{model_port}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
            let mut reader = BufReader::new(tcp);
            let (st, _) = read_http_head(&mut reader).await;
            assert_eq!(st, "HTTP/1.1 503 Service Unavailable", "failClosed route must refuse on core timeout");
            assert_eq!(upstream_hits.load(Ordering::SeqCst), before);
            let _ = read_exchange_records(&mut live_reader, &mut live_pending).await;
        }

        // Point 4b: Core signals `requestFailClosed: true`, then times out -> even route 1 now refuses (503).
        *behavior.lock().await = HookBehavior::PolicyFailClosed;
        {
            let mut tcp = TcpStream::connect(("127.0.0.1", model_port)).await.unwrap();
            tcp.write_all(
                format!(
                    "POST /a/{open_token}/nebula/flip-closed HTTP/1.1\r\nHost: 127.0.0.1:{model_port}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
            let mut reader = BufReader::new(tcp);
            let (st, _) = read_http_head(&mut reader).await;
            assert_eq!(st, "HTTP/1.1 200 OK");
            let _ = read_exchange_records(&mut live_reader, &mut live_pending).await;
        }
        *behavior.lock().await = HookBehavior::SlowTimeout;
        {
            let before = upstream_hits.load(Ordering::SeqCst);
            let mut tcp = TcpStream::connect(("127.0.0.1", model_port)).await.unwrap();
            tcp.write_all(
                format!(
                    "POST /a/{open_token}/nebula/now-closed-timeout HTTP/1.1\r\nHost: 127.0.0.1:{model_port}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
            let mut reader = BufReader::new(tcp);
            let (st, _) = read_http_head(&mut reader).await;
            assert_eq!(st, "HTTP/1.1 503 Service Unavailable", "requestFailClosed policy must refuse on core timeout");
            assert_eq!(upstream_hits.load(Ordering::SeqCst), before);
            let _ = read_exchange_records(&mut live_reader, &mut live_pending).await;
        }

        // Point 4c: Core signals `responseFailClosed: false` with `inspectResponse: true`, then hangs on response hooks -> fails open and delivers upstream body.
        *behavior.lock().await = HookBehavior::PolicyFailOpenInspectSlowResp;
        {
            let mut tcp = TcpStream::connect(("127.0.0.1", model_port)).await.unwrap();
            tcp.write_all(
                format!(
                    "POST /a/{open_token}/nebula/resp-open-timeout HTTP/1.1\r\nHost: 127.0.0.1:{model_port}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
            let mut reader = BufReader::new(tcp);
            let (st, _) = read_http_head(&mut reader).await;
            assert_eq!(st, "HTTP/1.1 200 OK");
            let body = read_chunked_all(&mut reader).await.expect("response fail-open must deliver body");
            assert_eq!(body, b"{\"upstream\":\"ok\"}");
        }

        drop(live_reader);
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
