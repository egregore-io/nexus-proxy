//! End-to-end tests for opt-in `proxy.request` body hooks:
//! 1. Zero-buffer streaming fast path when no active hook opts into the request body.
//! 2. Hot-enable upgrade (`needBody`), body replacement (`replaceBodyBase64` + updated
//!    `Content-Length` + stale `Content-Encoding` cleared), byte-for-byte parity between
//!    what arrived at a stand-in model and what `request_piece` emitted (minus login),
//!    pre-hook audit metadata (`hookChanges`, `beforeBodyBase64`, `beforeHeaders`), and
//!    `step` propagation onto the raw stream.
//! 3. Body-hook stop refuses the request before upstream and records audit + pre-hook body.
//! 4. Oversized streaming bodies bypass fail-open hooks untouched byte-for-byte via
//!    prefixed streaming, and fail-closed oversized hooks return 413 cleanly.
//! 5. A slow body hook holds up only its own exchange while concurrent exchanges complete.

#[cfg(unix)]
mod request_body_hooks_e2e {
    use base64::Engine;
    use base64::engine::general_purpose::{STANDARD as BASE64, URL_SAFE_NO_PAD};
    use hmac::{Hmac, Mac};
    use serde_json::{Value, json};
    use sha2::{Digest, Sha256};
    use std::fs;
    use std::io::BufRead;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Stdio};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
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
            "-days", "1", "-sha256", "-subj", "/CN=Disposable Body Hook Test CA",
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
        let mut mac = Hmac::<Sha256>::new_from_slice(key).unwrap();
        mac.update(format!("nexus-proxy-stream\n{path_and_query}\n{ts}\n").as_bytes());
        format!("{ts}.{}", hex::encode(mac.finalize().into_bytes()))
    }

    async fn read_http_head<S: AsyncReadExt + Unpin>(stream: &mut S) -> (String, Vec<u8>) {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        loop {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8(buf[..pos].to_vec()).unwrap();
                let rest = buf[pos + 4..].to_vec();
                return (head, rest);
            }
            let n = stream.read(&mut tmp).await.unwrap();
            assert!(n > 0, "unexpected EOF while reading HTTP head");
            buf.extend_from_slice(&tmp[..n]);
        }
    }

    async fn read_http_body<S: AsyncReadExt + Unpin>(
        stream: &mut S,
        head: &str,
        mut rest: Vec<u8>,
    ) -> Vec<u8> {
        let mut content_length: Option<usize> = None;
        let mut chunked = false;
        for line in head.lines().skip(1) {
            if let Some((k, v)) = line.split_once(':') {
                let lower = k.trim().to_ascii_lowercase();
                if lower == "content-length" {
                    content_length = v.trim().parse().ok();
                } else if lower == "transfer-encoding" && v.to_ascii_lowercase().contains("chunked") {
                    chunked = true;
                }
            }
        }
        if let Some(len) = content_length {
            while rest.len() < len {
                let mut tmp = [0u8; 4096];
                let n = stream.read(&mut tmp).await.unwrap();
                if n == 0 {
                    break;
                }
                rest.extend_from_slice(&tmp[..n]);
            }
            rest.truncate(len);
            return rest;
        }
        if chunked {
            let mut decoded = Vec::new();
            let mut raw = rest;
            loop {
                while !raw.windows(2).any(|w| w == b"\r\n") {
                    let mut tmp = [0u8; 4096];
                    let n = stream.read(&mut tmp).await.unwrap();
                    assert!(n > 0, "unexpected EOF reading chunk size");
                    raw.extend_from_slice(&tmp[..n]);
                }
                let pos = raw.windows(2).position(|w| w == b"\r\n").unwrap();
                let size_str = std::str::from_utf8(&raw[..pos]).unwrap().trim();
                let size_hex = size_str.split(';').next().unwrap();
                let size = usize::from_str_radix(size_hex, 16).unwrap();
                raw.drain(..pos + 2);
                if size == 0 {
                    break;
                }
                while raw.len() < size + 2 {
                    let mut tmp = [0u8; 4096];
                    let n = stream.read(&mut tmp).await.unwrap();
                    assert!(n > 0, "unexpected EOF reading chunk data");
                    raw.extend_from_slice(&tmp[..n]);
                }
                decoded.extend_from_slice(&raw[..size]);
                raw.drain(..size + 2);
            }
            return decoded;
        }
        rest
    }

    #[allow(clippy::too_many_arguments)]
    async fn control_call(
        control_port: u16,
        key: &[u8; 32],
        grant_id: &str,
        manifest_digest: &str,
        instance_id: Option<&str>,
        operation: &str,
        payload: Value,
        nonce_num: u64,
    ) -> Value {
        let body = payload.to_string().into_bytes();
        let proof = sign_control(key, grant_id, manifest_digest, instance_id, operation, &body, nonce_num);
        let mut conn = TcpStream::connect(("127.0.0.1", control_port)).await.unwrap();
        let req = format!(
            "POST /nexus/v1/{operation} HTTP/1.1\r\nHost: 127.0.0.1:{control_port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nX-Nexus-Control-Proof: {proof}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        conn.write_all(req.as_bytes()).await.unwrap();
        conn.write_all(&body).await.unwrap();
        let (head, rest) = read_http_head(&mut conn).await;
        let resp_bytes = read_http_body(&mut conn, &head, rest).await;
        assert!(
            head.starts_with("HTTP/1.1 200"),
            "control {operation} failed: {head}\n{}",
            String::from_utf8_lossy(&resp_bytes)
        );
        serde_json::from_slice(&resp_bytes).unwrap()
    }

    struct ProxyChild(Child);

    impl Drop for ProxyChild {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    #[derive(Clone)]
    struct RecordedModelRequest {
        head: String,
        body: Vec<u8>,
    }

    type HookHandler = Arc<
        dyn Fn(Value) -> std::pin::Pin<Box<dyn std::future::Future<Output = Value> + Send>>
            + Send
            + Sync,
    >;

    #[allow(clippy::type_complexity)]
    async fn spawn_proxy_harness(
        tag: &str,
        extra_env: &[(&str, &str)],
        hook_handler: HookHandler,
    ) -> (
        TempDir,
        ProxyChild,
        u16,
        u16,
        [u8; 32],
        String,
        String,
        String,
        Arc<Mutex<Vec<RecordedModelRequest>>>,
        Arc<Notify>,
    ) {
        let dir = TempDir::new(tag);
        let (ca_path, tls_cfg) = generate_tls(&dir.0);
        let acceptor = TlsAcceptor::from(tls_cfg);

        // Stand-in model server that records every received request head + body byte for byte.
        let model_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let model_port_upstream = model_listener.local_addr().unwrap().port();
        let recorded = Arc::new(Mutex::new(Vec::<RecordedModelRequest>::new()));
        let first_chunk_seen = Arc::new(Notify::new());
        let recorded_srv = Arc::clone(&recorded);
        let first_chunk_srv = Arc::clone(&first_chunk_seen);
        tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = model_listener.accept().await else { break };
                let acceptor = acceptor.clone();
                let recorded = Arc::clone(&recorded_srv);
                let first_chunk = Arc::clone(&first_chunk_srv);
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(tcp).await else { return };
                    let (head, rest) = read_http_head(&mut tls).await;
                    if !rest.is_empty() {
                        first_chunk.notify_waiters();
                    }
                    let body = if head.to_ascii_lowercase().contains("transfer-encoding: chunked") {
                        // Signal as soon as the first non-empty chunk arrives so the fast-path test
                        // proves the proxy streamed it before the caller finished sending.
                        let mut decoded = Vec::new();
                        let mut raw = rest;
                        loop {
                            while !raw.windows(2).any(|w| w == b"\r\n") {
                                let mut tmp = [0u8; 4096];
                                let n = tls.read(&mut tmp).await.unwrap();
                                assert!(n > 0);
                                raw.extend_from_slice(&tmp[..n]);
                            }
                            let pos = raw.windows(2).position(|w| w == b"\r\n").unwrap();
                            let size_str = std::str::from_utf8(&raw[..pos]).unwrap().trim();
                            let size = usize::from_str_radix(size_str.split(';').next().unwrap(), 16).unwrap();
                            raw.drain(..pos + 2);
                            if size == 0 {
                                break;
                            }
                            while raw.len() < size + 2 {
                                let mut tmp = [0u8; 4096];
                                let n = tls.read(&mut tmp).await.unwrap();
                                assert!(n > 0);
                                raw.extend_from_slice(&tmp[..n]);
                            }
                            decoded.extend_from_slice(&raw[..size]);
                            raw.drain(..size + 2);
                            first_chunk.notify_waiters();
                        }
                        decoded
                    } else {
                        read_http_body(&mut tls, &head, rest).await
                    };
                    recorded.lock().await.push(RecordedModelRequest { head, body });
                    let resp_body = b"{\"ok\":true}";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        resp_body.len()
                    );
                    let _ = tls.write_all(resp.as_bytes()).await;
                    let _ = tls.write_all(resp_body).await;
                    let _ = tls.shutdown().await;
                });
            }
        });

        // Mock Nexus daemon IPC socket.
        let sock_path = dir.0.join("daemon.sock");
        let ipc_listener = UnixListener::bind(&sock_path).unwrap();
        let daemon_token = "tok_test_body_hooks";
        let endpoint_file = dir.0.join("daemon-ipc-endpoint.json");
        write_private(
            &endpoint_file,
            json!({
                "version": 1,
                "path": sock_path.to_str().unwrap(),
                "token": daemon_token,
            })
            .to_string()
            .as_bytes(),
        );
        tokio::spawn(async move {
            loop {
                let Ok((mut conn, _)) = ipc_listener.accept().await else { break };
                let handler = Arc::clone(&hook_handler);
                tokio::spawn(async move {
                    let Ok(len) = conn.read_u32().await else { return };
                    let mut buf = vec![0u8; len as usize];
                    if conn.read_exact(&mut buf).await.is_err() {
                        return;
                    }
                    let req: Value = serde_json::from_slice(&buf).unwrap();
                    let request_id = req["requestId"].as_str().unwrap().to_owned();
                    let method = req["call"]["method"].as_str().unwrap().to_owned();
                    let params = req["call"]["params"].clone();
                    let result = if method == "plugin.db.whoami" {
                        json!({ "pluginId": "proxy", "prefix": "proxy_" })
                    } else if method == "plugin.proxy.evaluate_request" {
                        handler(params).await
                    } else {
                        json!({})
                    };
                    let reply = json!({
                        "version": 1,
                        "requestId": request_id,
                        "result": result,
                    })
                    .to_string()
                    .into_bytes();
                    let _ = conn.write_all(&(reply.len() as u32).to_be_bytes()).await;
                    let _ = conn.write_all(&reply).await;
                });
            }
        });

        let control_port = free_port();
        let model_port = free_port();
        let grant_id = "11".repeat(16);
        let key = [0x42u8; 32];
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
        let state_dir = dir.0.join("state");
        fs::create_dir(&state_dir).unwrap();
        fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700)).unwrap();

        let config_path = dir.0.join("proxy-config.json");
        let config = json!({
            "pluginInterface": 1,
            "grantId": grant_id,
            "manifestDigest": manifest_digest,
            "manifestPath": manifest_path.to_str().unwrap(),
            "controlKeyPath": key_path.to_str().unwrap(),
            "stateDirectory": state_dir.to_str().unwrap(),
            "daemonEndpointPath": endpoint_file.to_str().unwrap(),
            "upstreams": {}
        });
        write_private(&config_path, config.to_string().as_bytes());

        let mut cmd = Command::new(env!("CARGO_BIN_EXE_nexus-proxy"));
        cmd.arg("--config")
            .arg(&config_path)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("NODE_EXTRA_CA_CERTS", &ca_path)
            .env("NEXUS_HOME", &dir.0)
            .env("NEXUS_PLUGIN_DB_TOKEN", "fake-proxy-plugin-token")
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());
        for (k, v) in extra_env {
            cmd.env(k, v);
        }
        let mut child = cmd.spawn().expect("spawn nexus-proxy");
        let stdout = child.stdout.take().unwrap();
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<String>();
        std::thread::spawn(move || {
            let mut reader = std::io::BufReader::new(stdout);
            let mut ready_line = String::new();
            if reader.read_line(&mut ready_line).is_ok() {
                let _ = ready_tx.send(ready_line);
            }
            let mut line = String::new();
            while reader.read_line(&mut line).unwrap_or(0) > 0 {
                line.clear();
            }
        });
        let ready_line = tokio::time::timeout(Duration::from_secs(10), ready_rx)
            .await
            .expect("proxy ready line timed out")
            .unwrap();
        let ready: Value = serde_json::from_str(ready_line.trim()).unwrap();
        let instance_id = ready["instanceId"].as_str().unwrap().to_owned();

        let binding_id = "66".repeat(16);
        let route_token = "b2".repeat(32);
        let native_digest = "d4".repeat(32);
        let _ = control_call(
            control_port,
            &key,
            &grant_id,
            &manifest_digest,
            Some(&instance_id),
            "launch",
            json!({
                "binding": {
                    "bindingId": binding_id,
                    "agentId": "a_s_demo",
                    "sessionId": "s_demo",
                    "runtimeId": "rt_demo",
                    "incarnation": 1,
                    "launchGeneration": 1,
                    "harness": "demo"
                },
                "routeToken": route_token,
                "routeSuffix": "v1",
                "upstream": {
                    "origin": format!("https://127.0.0.1:{model_port_upstream}"),
                    "basePath": ""
                },
                "ownershipRevision": 1,
                "leaseExpiresAtMs": now_ms() + 60_000,
                "nativeInstanceDigest": null
            }),
            1,
        )
        .await;
        let _ = control_call(
            control_port,
            &key,
            &grant_id,
            &manifest_digest,
            Some(&instance_id),
            "renew",
            json!({
                "bindingId": binding_id,
                "ownershipRevision": 1,
                "nativeInstanceDigest": native_digest,
                "leaseExpiresAtMs": now_ms() + 60_000
            }),
            2,
        )
        .await;

        let tok_prime = route_token.clone();
        let prime_task = tokio::spawn(async move {
            let mut conn = TcpStream::connect(("127.0.0.1", model_port)).await.unwrap();
            let req = format!(
                "POST /a/{tok_prime}/v1/warmup HTTP/1.1\r\nHost: 127.0.0.1:{model_port}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
            );
            conn.write_all(req.as_bytes()).await.unwrap();
            let (head, rest) = read_http_head(&mut conn).await;
            assert!(head.starts_with("HTTP/1.1 200"), "warmup failed: {head}");
            let _ = read_http_body(&mut conn, &head, rest).await;
        });
        let next = control_call(
            control_port,
            &key,
            &grant_id,
            &manifest_digest,
            Some(&instance_id),
            "witness.next",
            json!({"bindingId": binding_id, "afterWitnessId": null, "waitMs": 2_000}),
            3,
        )
        .await;
        let witness_id = next["witness"]["witnessId"].as_str().unwrap().to_owned();
        let _ = control_call(
            control_port,
            &key,
            &grant_id,
            &manifest_digest,
            Some(&instance_id),
            "witness.ack",
            json!({"bindingId": binding_id, "witnessId": witness_id, "ownershipRevision": 1}),
            4,
        )
        .await;
        prime_task.await.unwrap();
        recorded.lock().await.clear();

        (
            dir,
            ProxyChild(child),
            control_port,
            model_port,
            key,
            grant_id,
            manifest_digest,
            route_token,
            recorded,
            first_chunk_seen,
        )
    }

    async fn read_stream_records(control_port: u16, key: &[u8; 32], after: u64, count: usize) -> Vec<Value> {
        let pq = format!("/nexus/v1/stream?after={after}");
        let proof = sign_stream_proof(key, &pq);
        let mut conn = TcpStream::connect(("127.0.0.1", control_port)).await.unwrap();
        let req = format!(
            "GET {pq} HTTP/1.1\r\nHost: 127.0.0.1:{control_port}\r\nX-Nexus-Stream-Proof: {proof}\r\nConnection: close\r\n\r\n"
        );
        conn.write_all(req.as_bytes()).await.unwrap();
        let (head, rest) = read_http_head(&mut conn).await;
        assert!(head.starts_with("HTTP/1.1 200"), "stream failed: {head}");

        let mut records = Vec::new();
        let mut raw = rest;
        let mut pending_text = String::new();
        let deadline = Instant::now() + Duration::from_secs(5);
        while records.len() < count && Instant::now() < deadline {
            // Decode chunked framing incrementally.
            while let Some(pos) = raw.windows(2).position(|w| w == b"\r\n") {
                let size_str = std::str::from_utf8(&raw[..pos]).unwrap().trim();
                let Ok(size) = usize::from_str_radix(size_str.split(';').next().unwrap(), 16) else {
                    break;
                };
                if raw.len() < pos + 2 + size + 2 {
                    break;
                }
                let chunk = &raw[pos + 2..pos + 2 + size];
                pending_text.push_str(&String::from_utf8_lossy(chunk));
                raw.drain(..pos + 2 + size + 2);
                while let Some(nl) = pending_text.find('\n') {
                    let line = pending_text[..nl].trim().to_owned();
                    pending_text.drain(..nl + 1);
                    if !line.is_empty() {
                        records.push(serde_json::from_str(&line).unwrap());
                    }
                }
                if size == 0 {
                    return records;
                }
            }
            if records.len() >= count {
                break;
            }
            let mut tmp = [0u8; 4096];
            match tokio::time::timeout(Duration::from_millis(200), conn.read(&mut tmp)).await {
                Ok(Ok(0)) | Err(_) => break,
                Ok(Ok(n)) => raw.extend_from_slice(&tmp[..n]),
                Ok(Err(_)) => break,
            }
        }
        records
    }

    #[tokio::test]
    async fn fast_path_streams_request_body_without_buffering() {
        let saw_body_in_hook = Arc::new(AtomicBool::new(false));
        let saw_body_flag = Arc::clone(&saw_body_in_hook);
        let (_dir, _child, _ctrl, model_port, _key, _gid, _md, route_token, recorded, first_chunk_seen) =
            spawn_proxy_harness(
                "fast-path",
                &[("NEXUS_PROXY_REQUEST_HOOKS_INCLUDE_BODY", "0")],
                Arc::new(move |params| {
                    let flag = Arc::clone(&saw_body_flag);
                    Box::pin(async move {
                        if params.get("bodyBase64").is_some() || params["bodyIncluded"] == json!(true) {
                            flag.store(true, Ordering::SeqCst);
                        }
                        json!({
                            "allow": true,
                            "requestIncludeBody": false
                        })
                    })
                }),
            )
            .await;

        // Route is already primed and witnessed inside `spawn_proxy_harness`.

        // Send a two-chunk request: keep the connection open after chunk 1 and verify the
        // stand-in model ALREADY receives chunk 1 before chunk 2 is sent (proving zero buffering).
        let mut conn = TcpStream::connect(("127.0.0.1", model_port)).await.unwrap();
        let head = format!(
            "POST /a/{route_token}/v1/messages HTTP/1.1\r\nHost: 127.0.0.1:{model_port}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
        );
        conn.write_all(head.as_bytes()).await.unwrap();
        conn.write_all(b"b\r\nchunk-one::\r\n").await.unwrap();
        conn.flush().await.unwrap();

        tokio::time::timeout(Duration::from_secs(3), first_chunk_seen.notified())
            .await
            .expect("chunk 1 must stream to stand-in model before chunk 2 is sent");

        conn.write_all(b"9\r\nchunk-two\r\n0\r\n\r\n").await.unwrap();
        let (resp_head, rest) = read_http_head(&mut conn).await;
        assert!(resp_head.starts_with("HTTP/1.1 200"), "{resp_head}");
        let _ = read_http_body(&mut conn, &resp_head, rest).await;

        assert!(!saw_body_in_hook.load(Ordering::SeqCst), "fast path must never buffer or send body");
        let got = recorded.lock().await;
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].body, b"chunk-one::chunk-two");
    }

    #[tokio::test]
    async fn hot_enable_replaces_body_matches_stand_in_model_and_audits_pre_hook_content() {
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_ref = Arc::clone(&calls);
        let original_body = b"{\"prompt\":\"original secret text\"}".to_vec();
        let replaced_body = b"{\"prompt\":\"rewritten by hook\",\"injected\":true}".to_vec();
        let replaced_for_hook = replaced_body.clone();
        let (_dir, _child, ctrl_port, model_port, key, _gid, _md, route_token, recorded, _) =
            spawn_proxy_harness(
                "hot-enable",
                &[("NEXUS_PROXY_REQUEST_HOOKS_INCLUDE_BODY", "0")],
                Arc::new(move |params| {
                    let calls = Arc::clone(&calls_ref);
                    let replaced = replaced_for_hook.clone();
                    Box::pin(async move {
                        let path = params["path"].as_str().unwrap_or("");
                        if path.ends_with("/warmup") {
                            return json!({ "allow": true, "requestIncludeBody": false });
                        }
                        let n = calls.fetch_add(1, Ordering::SeqCst);
                        if params["bodyIncluded"] != json!(true) {
                            return json!({
                                "allow": true,
                                "needBody": true,
                                "requestIncludeBody": true,
                                "requestMaxBodyBytes": 65536
                            });
                        }
                        assert_eq!(
                            params["contentEncoding"],
                            json!("gzip"),
                            "hook must receive original contentEncoding"
                        );
                        json!({
                            "allow": true,
                            "actor": "prompt-guard",
                            "modified": true,
                            "requestIncludeBody": true,
                            "requestMaxBodyBytes": 65536,
                            "replaceBodyBase64": BASE64.encode(&replaced),
                            "clearContentEncoding": true,
                            "headersSet": { "x-auth-injected": "top-secret-login" },
                            "redactHeaders": ["x-auth-injected"],
                            "hookChanges": [{
                                "pluginId": "prompt-guard",
                                "action": "modified",
                                "reason": "sanitized prompt",
                                "bodyChanged": true,
                                "headersChanged": false,
                                "upstreamChanged": false
                            }],
                            "step": {
                                "stepNumber": 1_000_000_001u64 + (n as u64),
                                "stepId": format!("st_{n}"),
                                "turnId": "turn_body_1"
                            }
                        })
                    })
                }),
            )
            .await;

        // Route is already primed and witnessed inside `spawn_proxy_harness`.

        let mut conn = TcpStream::connect(("127.0.0.1", model_port)).await.unwrap();
        let req = format!(
            "POST /a/{route_token}/v1/messages HTTP/1.1\r\nHost: 127.0.0.1:{model_port}\r\nAuthorization: Bearer client-login\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            original_body.len()
        );
        conn.write_all(req.as_bytes()).await.unwrap();
        conn.write_all(&original_body).await.unwrap();
        let (resp_head, rest) = read_http_head(&mut conn).await;
        assert!(resp_head.starts_with("HTTP/1.1 200"), "{resp_head}");
        let _ = read_http_body(&mut conn, &resp_head, rest).await;

        // 1. Verify stand-in model received replaced bytes byte for byte, updated Content-Length,
        //    no stale Content-Encoding, and the injected login header.
        let got = recorded.lock().await;
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].body, replaced_body);
        let head_lower = got[0].head.to_ascii_lowercase();
        assert!(head_lower.contains(&format!("content-length: {}", replaced_body.len())));
        assert!(!head_lower.contains("content-encoding:"), "stale content-encoding must be cleared: {}", got[0].head);
        assert!(head_lower.contains("x-auth-injected: top-secret-login"));
        drop(got);

        // 2. Verify raw stream carries post-hook body bytes (matching stand-in model byte for byte),
        //    zero login headers, step stamp, and audit metadata with plugin ID + pre-hook body.
        let records = read_stream_records(ctrl_port, &key, 0, 20).await;
        let start = records
            .iter()
            .find(|r| r["kind"] == "start" && r["path"].as_str().unwrap_or("").ends_with("/messages"))
            .expect("messages start record");
        let ex_id = start["exchangeId"].as_str().unwrap();
        assert_eq!(start["step"]["stepNumber"], json!(1_000_000_002u64));
        assert_eq!(start["hookChanges"][0]["pluginId"], json!("prompt-guard"));
        assert_eq!(start["hookChanges"][0]["action"], json!("modified"));
        assert_eq!(start["hookChanges"][0]["bodyChanged"], json!(true));
        let before_bytes = BASE64
            .decode(start["beforeBodyBase64"].as_str().unwrap())
            .unwrap();
        assert_eq!(before_bytes, original_body);
        let start_text = start.to_string();
        assert!(!start_text.contains("top-secret-login"), "injected login leaked to stream");
        assert!(!start_text.contains("client-login"), "client login leaked to stream");

        let mut streamed_req_bytes = Vec::new();
        for r in records
            .iter()
            .filter(|r| r["kind"] == "request_piece" && r["exchangeId"] == ex_id)
        {
            streamed_req_bytes.extend(BASE64.decode(r["data"].as_str().unwrap()).unwrap());
        }
        assert_eq!(
            streamed_req_bytes, replaced_body,
            "recorded request_piece must match stand-in model body byte for byte"
        );

        // 3. Second request uses cached `requestIncludeBody == true` (1 IPC call, no needBody bounce).
        let calls_before = calls.load(Ordering::SeqCst);
        let mut conn2 = TcpStream::connect(("127.0.0.1", model_port)).await.unwrap();
        let req2 = format!(
            "POST /a/{route_token}/v1/messages HTTP/1.1\r\nHost: 127.0.0.1:{model_port}\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            original_body.len()
        );
        conn2.write_all(req2.as_bytes()).await.unwrap();
        conn2.write_all(&original_body).await.unwrap();
        let (resp_head2, rest2) = read_http_head(&mut conn2).await;
        assert!(resp_head2.starts_with("HTTP/1.1 200"), "{resp_head2}");
        let _ = read_http_body(&mut conn2, &resp_head2, rest2).await;
        assert_eq!(
            calls.load(Ordering::SeqCst) - calls_before,
            1,
            "steady-state request with cached includeBody must take exactly one hook round-trip"
        );
    }

    #[tokio::test]
    async fn body_hook_stop_refuses_before_upstream_and_records_pre_hook_body() {
        let original_body = b"{\"prompt\":\"blocked content\"}".to_vec();
        let (_dir, _child, ctrl_port, model_port, key, _gid, _md, route_token, recorded, _) =
            spawn_proxy_harness(
                "body-stop",
                &[("NEXUS_PROXY_REQUEST_HOOKS_INCLUDE_BODY", "1")],
                Arc::new(move |params| {
                    Box::pin(async move {
                        if params["path"].as_str().unwrap_or("").ends_with("/warmup") {
                            return json!({ "allow": true, "requestIncludeBody": true });
                        }
                        json!({
                            "allow": false,
                            "status": 403,
                            "actor": "policy-blocker",
                            "reason": "blocked phrase detected",
                            "requestIncludeBody": true,
                            "hookChanges": [{
                                "pluginId": "policy-blocker",
                                "action": "stopped",
                                "reason": "blocked phrase detected",
                                "bodyChanged": false,
                                "headersChanged": false,
                                "upstreamChanged": false
                            }],
                            "step": { "stepNumber": 1_000_000_010u64, "stepId": "st_stop" }
                        })
                    })
                }),
            )
            .await;

        // Route is already primed and witnessed inside `spawn_proxy_harness`.

        let mut conn = TcpStream::connect(("127.0.0.1", model_port)).await.unwrap();
        let req = format!(
            "POST /a/{route_token}/v1/messages HTTP/1.1\r\nHost: 127.0.0.1:{model_port}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            original_body.len()
        );
        conn.write_all(req.as_bytes()).await.unwrap();
        conn.write_all(&original_body).await.unwrap();
        let (resp_head, rest) = read_http_head(&mut conn).await;
        assert!(resp_head.starts_with("HTTP/1.1 403"), "{resp_head}");
        let _ = read_http_body(&mut conn, &resp_head, rest).await;

        assert!(recorded.lock().await.is_empty(), "stopped request must never reach stand-in model");
        let records = read_stream_records(ctrl_port, &key, 0, 20).await;
        let start = records
            .iter()
            .find(|r| r["kind"] == "start" && r["path"].as_str().unwrap_or("").ends_with("/messages"))
            .expect("stopped start record");
        assert_eq!(start["hookChanges"][0]["pluginId"], json!("policy-blocker"));
        assert_eq!(start["hookChanges"][0]["action"], json!("stopped"));
        assert_eq!(start["step"]["stepNumber"], json!(1_000_000_010u64));
        let before = BASE64.decode(start["beforeBodyBase64"].as_str().unwrap()).unwrap();
        assert_eq!(before, original_body);
    }

    #[tokio::test]
    async fn oversized_streaming_body_passes_untouched_on_fail_open_and_refuses_on_fail_closed() {
        let saw_too_large = Arc::new(AtomicBool::new(false));
        let saw_flag = Arc::clone(&saw_too_large);
        let (_dir, _child, _ctrl, model_port, _key, _gid, _md, route_token, recorded, _) =
            spawn_proxy_harness(
                "oversized",
                &[
                    ("NEXUS_PROXY_REQUEST_HOOKS_INCLUDE_BODY", "1"),
                    ("NEXUS_PROXY_REQUEST_HOOKS_MAX_BODY_BYTES", "1024"),
                ],
                Arc::new(move |params| {
                    let flag = Arc::clone(&saw_flag);
                    Box::pin(async move {
                        let path = params["path"].as_str().unwrap_or("");
                        if path.ends_with("/warmup") {
                            return json!({ "allow": true, "requestIncludeBody": true, "requestMaxBodyBytes": 1024 });
                        }
                        if params["bodyOmittedReason"] == json!("too_large") {
                            flag.store(true, Ordering::SeqCst);
                        }
                        if path.ends_with("/closed") {
                            return json!({
                                "allow": false,
                                "status": 413,
                                "actor": "strict-guard",
                                "reason": "body exceeds maxBodyBytes",
                                "requestIncludeBody": true,
                                "requestMaxBodyBytes": 1024
                            });
                        }
                        json!({ "allow": true, "requestIncludeBody": true, "requestMaxBodyBytes": 1024 })
                    })
                }),
            )
            .await;

        // Route is already primed and witnessed inside `spawn_proxy_harness`.

        // 4 KiB body (> 1024 limit) streamed in chunks -> fail-open delivers all 4096 bytes untouched.
        let large_payload: Vec<u8> = (0..4096).map(|i| b'a' + (i % 26) as u8).collect();
        let mut conn = TcpStream::connect(("127.0.0.1", model_port)).await.unwrap();
        let head = format!(
            "POST /a/{route_token}/v1/open HTTP/1.1\r\nHost: 127.0.0.1:{model_port}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
        );
        conn.write_all(head.as_bytes()).await.unwrap();
        for chunk in large_payload.chunks(512) {
            conn.write_all(format!("{:x}\r\n", chunk.len()).as_bytes()).await.unwrap();
            conn.write_all(chunk).await.unwrap();
            conn.write_all(b"\r\n").await.unwrap();
        }
        conn.write_all(b"0\r\n\r\n").await.unwrap();
        let (resp_head, rest) = read_http_head(&mut conn).await;
        assert!(resp_head.starts_with("HTTP/1.1 200"), "{resp_head}");
        let _ = read_http_body(&mut conn, &resp_head, rest).await;

        assert!(saw_too_large.load(Ordering::SeqCst));
        let got = recorded.lock().await;
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].body, large_payload, "oversized body must stream byte for byte untouched");
        drop(got);

        // Fail-closed returns 413 cleanly.
        let mut conn2 = TcpStream::connect(("127.0.0.1", model_port)).await.unwrap();
        let req2 = format!(
            "POST /a/{route_token}/v1/closed HTTP/1.1\r\nHost: 127.0.0.1:{model_port}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            large_payload.len()
        );
        conn2.write_all(req2.as_bytes()).await.unwrap();
        conn2.write_all(&large_payload).await.unwrap();
        let (resp_head2, _) = read_http_head(&mut conn2).await;
        assert!(resp_head2.starts_with("HTTP/1.1 413"), "{resp_head2}");
    }

    #[tokio::test]
    async fn slow_body_hook_holds_up_only_its_own_exchange() {
        let (_dir, _child, _ctrl, model_port, _key, _gid, _md, route_token, _recorded, _) =
            spawn_proxy_harness(
                "slow-isolation",
                &[("NEXUS_PROXY_REQUEST_HOOKS_INCLUDE_BODY", "1")],
                Arc::new(move |params| {
                    Box::pin(async move {
                        if params["path"].as_str().unwrap_or("").ends_with("/slow") {
                            tokio::time::sleep(Duration::from_millis(600)).await;
                        }
                        json!({ "allow": true, "requestIncludeBody": true })
                    })
                }),
            )
            .await;

        // Route is already primed and witnessed inside `spawn_proxy_harness`.

        let token_slow = route_token.clone();
        let slow_task = tokio::spawn(async move {
            let mut conn = TcpStream::connect(("127.0.0.1", model_port)).await.unwrap();
            let req = format!(
                "POST /a/{token_slow}/v1/slow HTTP/1.1\r\nHost: 127.0.0.1:{model_port}\r\nContent-Length: 4\r\nConnection: close\r\n\r\nslow"
            );
            conn.write_all(req.as_bytes()).await.unwrap();
            let (head, rest) = read_http_head(&mut conn).await;
            assert!(head.starts_with("HTTP/1.1 200"));
            let _ = read_http_body(&mut conn, &head, rest).await;
        });

        // Give the slow request a short head start to enter its hook.
        tokio::time::sleep(Duration::from_millis(60)).await;

        let fast_start = Instant::now();
        let mut fast_conn = TcpStream::connect(("127.0.0.1", model_port)).await.unwrap();
        let req = format!(
            "POST /a/{route_token}/v1/fast HTTP/1.1\r\nHost: 127.0.0.1:{model_port}\r\nContent-Length: 4\r\nConnection: close\r\n\r\nfast"
        );
        fast_conn.write_all(req.as_bytes()).await.unwrap();
        let (head, rest) = read_http_head(&mut fast_conn).await;
        assert!(head.starts_with("HTTP/1.1 200"));
        let _ = read_http_body(&mut fast_conn, &head, rest).await;
        let fast_elapsed = fast_start.elapsed();
        assert!(
            fast_elapsed < Duration::from_millis(300),
            "fast exchange waited {fast_elapsed:?} behind slow body hook"
        );

        slow_task.await.unwrap();
    }

    #[tokio::test]
    async fn onboarding_body_hook_inserts_system_block_without_mutating_existing_blocks() {
        const ONBOARDING_TEXT: &str = "Use lens-cmd for tickets, search, and chip references.";

        fn apply_onboarding_system_block(path: &str, raw: &[u8]) -> Option<Vec<u8>> {
            let mut body: Value = serde_json::from_slice(raw).ok()?;

            // 1. OpenAI Responses (Codex): insert separate developer message at input[1]
            // directly after the base developer prompt at input[0].
            if path.ends_with("/responses") {
                let input = body.get_mut("input")?.as_array_mut()?;
                if input.is_empty() {
                    return None;
                }
                let already = input.iter().any(|item| {
                    item.get("role").and_then(Value::as_str) == Some("developer")
                        && item
                            .get("content")
                            .and_then(Value::as_array)
                            .is_some_and(|parts| {
                                parts
                                    .iter()
                                    .any(|p| p.get("text").and_then(Value::as_str) == Some(ONBOARDING_TEXT))
                            })
                });
                if already {
                    return None;
                }
                input.insert(
                    1,
                    json!({
                        "type": "message",
                        "role": "developer",
                        "content": [{ "type": "input_text", "text": ONBOARDING_TEXT }],
                    }),
                );
                return serde_json::to_vec(&body).ok();
            }

            // 2. Anthropic Messages (Claude Code & OpenCode):
            // - Skip 1-block auxiliary calls (e.g. title generator).
            // - OpenCode: insert separate system[1] right after system[0] base identity.
            // - Claude Code: append separate system[3] directly after untouched system[0..2].
            if path.ends_with("/messages") {
                let system = body.get_mut("system")?.as_array_mut()?;
                if system.len() < 2 {
                    return None;
                }
                let already = system
                    .iter()
                    .any(|blk| blk.get("text").and_then(Value::as_str) == Some(ONBOARDING_TEXT));
                if already {
                    return None;
                }
                let first_text = system[0].get("text").and_then(Value::as_str).unwrap_or("");
                let block = json!({ "type": "text", "text": ONBOARDING_TEXT });
                if first_text.contains("x-anthropic-billing-header:") && system.len() >= 3 {
                    system.insert(3, block);
                } else {
                    system.insert(1, block);
                }
                return serde_json::to_vec(&body).ok();
            }

            // 3. Gemini / Cloud Code (Antigravity):
            // - Skip tool-less auxiliary calls (e.g. title generator).
            // - Append separate systemInstruction.parts[1] directly after untouched parts[0].
            if path.contains("GenerateContent") {
                if body.get("tools").and_then(Value::as_array).is_none_or(Vec::is_empty) {
                    return None;
                }
                let parts = body
                    .get_mut("systemInstruction")?
                    .get_mut("parts")?
                    .as_array_mut()?;
                if parts.is_empty() {
                    return None;
                }
                let already = parts
                    .iter()
                    .any(|p| p.get("text").and_then(Value::as_str) == Some(ONBOARDING_TEXT));
                if already {
                    return None;
                }
                parts.insert(1, json!({ "text": ONBOARDING_TEXT }));
                return serde_json::to_vec(&body).ok();
            }

            None
        }

        let (_dir, _child, _ctrl, model_port, _key, _gid, _md, route_token, recorded, _) =
            spawn_proxy_harness(
                "onboarding-hook",
                &[("NEXUS_PROXY_REQUEST_HOOKS_INCLUDE_BODY", "1")],
                Arc::new(move |params| {
                    Box::pin(async move {
                        let path = params["path"].as_str().unwrap_or("");
                        let Some(b64) = params["bodyBase64"].as_str() else {
                            return json!({ "allow": true, "requestIncludeBody": true });
                        };
                        let raw = BASE64.decode(b64).expect("valid bodyBase64");
                        if let Some(updated) = apply_onboarding_system_block(path, &raw) {
                            json!({
                                "allow": true,
                                "modified": true,
                                "replaceBodyBase64": BASE64.encode(&updated),
                                "hookChanges": [{
                                    "pluginId": "onboarding-hook",
                                    "action": "modified",
                                    "reason": "insert onboarding system block",
                                    "bodyChanged": true,
                                    "headersChanged": false,
                                    "upstreamChanged": false
                                }],
                                "requestIncludeBody": true
                            })
                        } else {
                            json!({ "allow": true, "requestIncludeBody": true })
                        }
                    })
                }),
            )
            .await;

        async fn send_json(
            model_port: u16,
            route_token: &str,
            path_suffix: &str,
            payload: &Value,
            chunked: bool,
        ) {
            let bytes = serde_json::to_vec(payload).unwrap();
            let mut conn = TcpStream::connect(("127.0.0.1", model_port)).await.unwrap();
            if chunked {
                let head = format!(
                    "POST /a/{route_token}{path_suffix} HTTP/1.1\r\nHost: 127.0.0.1:{model_port}\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
                );
                conn.write_all(head.as_bytes()).await.unwrap();
                conn.write_all(format!("{:x}\r\n", bytes.len()).as_bytes()).await.unwrap();
                conn.write_all(&bytes).await.unwrap();
                conn.write_all(b"\r\n0\r\n\r\n").await.unwrap();
            } else {
                let head = format!(
                    "POST /a/{route_token}{path_suffix} HTTP/1.1\r\nHost: 127.0.0.1:{model_port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    bytes.len()
                );
                conn.write_all(head.as_bytes()).await.unwrap();
                conn.write_all(&bytes).await.unwrap();
            }
            let (resp_head, rest) = read_http_head(&mut conn).await;
            assert!(resp_head.starts_with("HTTP/1.1 200"), "{resp_head}");
            let _ = read_http_body(&mut conn, &resp_head, rest).await;
        }

        // 1. Claude Code (chunked transfer-encoding -> replaced body re-framed with exact Content-Length)
        let claude_payload = json!({
            "model": "claude-sonnet-5-6",
            "system": [
                { "type": "text", "text": "x-anthropic-billing-header: cc_version=2.1.357;" },
                { "type": "text", "text": "You are Claude Code.", "cache_control": { "type": "ephemeral", "ttl": "1h" } },
                { "type": "text", "text": "Claude instructions", "cache_control": { "type": "ephemeral", "ttl": "1h" } }
            ],
            "messages": [
                { "role": "user", "content": [{ "type": "text", "text": "hello" }] },
                { "role": "system", "content": [{ "type": "text", "text": "# Environment", "cache_control": { "type": "ephemeral", "ttl": "1h" } }] }
            ]
        });
        send_json(model_port, &route_token, "/v1/messages", &claude_payload, true).await;

        // 2. Codex Responses
        let codex_payload = json!({
            "model": "gpt-5.4",
            "input": [
                { "type": "message", "role": "developer", "content": [{ "type": "input_text", "text": "Base Codex instructions" }] },
                { "type": "message", "role": "user", "content": [{ "type": "input_text", "text": "# AGENTS.md instructions" }] },
                { "type": "message", "role": "user", "content": [{ "type": "input_text", "text": "hello" }] }
            ]
        });
        send_json(model_port, &route_token, "/v1/responses", &codex_payload, false).await;

        // 3. OpenCode main + OpenCode 1-block auxiliary title call
        let opencode_payload = json!({
            "model": "claude-fable-5",
            "system": [
                { "type": "text", "text": "You are an AI agent running in OpenCode.", "cache_control": { "type": "ephemeral" } },
                { "type": "text", "text": "# Your Model" },
                { "type": "text", "text": "Tools and AGENTS.md" }
            ],
            "messages": [{ "role": "user", "content": [{ "type": "text", "text": "hello" }] }]
        });
        let opencode_title = json!({
            "model": "claude-haiku-5-5",
            "system": [{ "type": "text", "text": "You name conversations." }],
            "messages": [{ "role": "user", "content": [{ "type": "text", "text": "hello" }] }]
        });
        send_json(model_port, &route_token, "/v1/messages", &opencode_payload, false).await;
        send_json(model_port, &route_token, "/v1/messages", &opencode_title, false).await;

        // 4. Antigravity main + tool-less auxiliary title call
        let agy_payload = json!({
            "systemInstruction": { "parts": [{ "text": "<identity>Antigravity</identity><user_rules>rules</user_rules>" }] },
            "tools": [{ "functionDeclarations": [{ "name": "read_file" }] }],
            "contents": [{ "role": "user", "parts": [{ "text": "<USER_REQUEST>hello</USER_REQUEST>" }] }]
        });
        let agy_title = json!({
            "systemInstruction": { "parts": [{ "text": "You are a conversation title generator." }] },
            "contents": [{ "role": "user", "parts": [{ "text": "<message>hello</message>" }] }]
        });
        send_json(model_port, &route_token, "/v1/v1beta/models/gemini-4-neon:streamGenerateContent", &agy_payload, false).await;
        send_json(model_port, &route_token, "/v1/v1beta/models/gemini-3.1-flash-lite:streamGenerateContent", &agy_title, false).await;

        let got = recorded.lock().await;
        assert_eq!(got.len(), 6);

        // Verify Claude: system[0..2] untouched, system[3] added, messages untouched, TE stripped & CL exact.
        let got_claude: Value = serde_json::from_slice(&got[0].body).unwrap();
        assert_eq!(got_claude["system"].as_array().unwrap().len(), 4);
        assert_eq!(got_claude["system"][0], claude_payload["system"][0]);
        assert_eq!(got_claude["system"][1], claude_payload["system"][1]);
        assert_eq!(got_claude["system"][2], claude_payload["system"][2]);
        assert_eq!(got_claude["system"][3]["text"], json!(ONBOARDING_TEXT));
        assert_eq!(got_claude["messages"], claude_payload["messages"]);
        let claude_head_lower = got[0].head.to_ascii_lowercase();
        assert!(
            claude_head_lower.contains(&format!("content-length: {}", got[0].body.len())),
            "expected updated Content-Length in upstream head: {}",
            got[0].head
        );
        assert!(
            !claude_head_lower.contains("transfer-encoding:"),
            "expected Transfer-Encoding stripped after body replacement: {}",
            got[0].head
        );

        // Verify Codex: input[0] untouched, input[1] added as developer, rest shifted intact.
        let got_codex: Value = serde_json::from_slice(&got[1].body).unwrap();
        assert_eq!(got_codex["input"].as_array().unwrap().len(), 4);
        assert_eq!(got_codex["input"][0], codex_payload["input"][0]);
        assert_eq!(got_codex["input"][1]["role"], json!("developer"));
        assert_eq!(got_codex["input"][1]["content"][0]["text"], json!(ONBOARDING_TEXT));
        assert_eq!(got_codex["input"][2], codex_payload["input"][1]);
        assert_eq!(got_codex["input"][3], codex_payload["input"][2]);

        // Verify OpenCode: system[0] untouched, system[1] added ahead of AGENTS.md; title untouched.
        let got_oc: Value = serde_json::from_slice(&got[2].body).unwrap();
        assert_eq!(got_oc["system"].as_array().unwrap().len(), 4);
        assert_eq!(got_oc["system"][0], opencode_payload["system"][0]);
        assert_eq!(got_oc["system"][1]["text"], json!(ONBOARDING_TEXT));
        assert_eq!(got_oc["system"][2], opencode_payload["system"][1]);
        assert_eq!(got_oc["system"][3], opencode_payload["system"][2]);
        let got_oc_title: Value = serde_json::from_slice(&got[3].body).unwrap();
        assert_eq!(got_oc_title, opencode_title);

        // Verify Antigravity: parts[0] untouched, parts[1] added; tool-less title untouched.
        let got_agy: Value = serde_json::from_slice(&got[4].body).unwrap();
        assert_eq!(got_agy["systemInstruction"]["parts"].as_array().unwrap().len(), 2);
        assert_eq!(got_agy["systemInstruction"]["parts"][0], agy_payload["systemInstruction"]["parts"][0]);
        assert_eq!(got_agy["systemInstruction"]["parts"][1]["text"], json!(ONBOARDING_TEXT));
        assert_eq!(got_agy["contents"], agy_payload["contents"]);
        let got_agy_title: Value = serde_json::from_slice(&got[5].body).unwrap();
        assert_eq!(got_agy_title, agy_title);
    }

    #[tokio::test]
    async fn large_original_pre_hook_audit_is_bounded_and_preserves_start_and_end() {
        const LARGE_BYTES: usize = 13 * 1024 * 1024;
        let tiny_replacement = b"{\"tiny\":true}".to_vec();
        let replacement_for_hook = tiny_replacement.clone();

        let (_dir, _child, ctrl_port, model_port, key, _gid, _md, route_token, recorded, _) =
            spawn_proxy_harness(
                "large-audit-bound",
                &[
                    ("NEXUS_PROXY_REQUEST_HOOKS_INCLUDE_BODY", "1"),
                    ("NEXUS_PROXY_REQUEST_HOOK_MAX_BODY_BYTES", "16777216"),
                ],
                Arc::new(move |params| {
                    let tiny = replacement_for_hook.clone();
                    Box::pin(async move {
                        let path = params["path"].as_str().unwrap_or("");
                        if path.ends_with("/replace") {
                            json!({
                                "allow": true,
                                "modified": true,
                                "replaceBodyBase64": BASE64.encode(&tiny),
                                "hookChanges": [{
                                    "pluginId": "audit-guard",
                                    "action": "modified",
                                    "reason": "shrunk payload",
                                    "bodyChanged": true,
                                    "headersChanged": false,
                                    "upstreamChanged": false
                                }],
                                "requestIncludeBody": true,
                                "requestMaxBodyBytes": 16_777_216
                            })
                        } else if path.ends_with("/stop") {
                            json!({
                                "allow": false,
                                "actor": "audit-guard",
                                "stop": {
                                    "status": 403,
                                    "body": "{\"error\":\"blocked\"}"
                                },
                                "hookChanges": [{
                                    "pluginId": "audit-guard",
                                    "action": "stopped",
                                    "reason": "blocked large request",
                                    "bodyChanged": false,
                                    "headersChanged": false,
                                    "upstreamChanged": false
                                }],
                                "requestIncludeBody": true,
                                "requestMaxBodyBytes": 16_777_216
                            })
                        } else {
                            json!({
                                "allow": true,
                                "requestIncludeBody": true,
                                "requestMaxBodyBytes": 16_777_216
                            })
                        }
                    })
                }),
            )
            .await;

        // 1. Seed a small sentinel exchange first so we prove the 13 MiB exchanges do NOT evict
        //    earlier ring records.
        let mut sentinel_conn = TcpStream::connect(("127.0.0.1", model_port)).await.unwrap();
        let sentinel_req = format!(
            "POST /a/{route_token}/v1/sentinel HTTP/1.1\r\nHost: 127.0.0.1:{model_port}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
        );
        sentinel_conn.write_all(sentinel_req.as_bytes()).await.unwrap();
        let (sentinel_head, sentinel_rest) = read_http_head(&mut sentinel_conn).await;
        assert!(sentinel_head.starts_with("HTTP/1.1 200"), "{sentinel_head}");
        let _ = read_http_body(&mut sentinel_conn, &sentinel_head, sentinel_rest).await;

        // 2. Send a 13 MiB original body (whose base64 would be ~17.3 MiB > 16 MiB ring) that a
        //    hook replaces with a tiny 13-byte body.
        let large_replace_body = vec![b'A'; LARGE_BYTES];
        let large_replace_sha = sha256_hex(&large_replace_body);
        let mut conn = TcpStream::connect(("127.0.0.1", model_port)).await.unwrap();
        let head = format!(
            "POST /a/{route_token}/v1/replace HTTP/1.1\r\nHost: 127.0.0.1:{model_port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            large_replace_body.len()
        );
        conn.write_all(head.as_bytes()).await.unwrap();
        conn.write_all(&large_replace_body).await.unwrap();
        let (resp_head, resp_rest) = read_http_head(&mut conn).await;
        assert!(resp_head.starts_with("HTTP/1.1 200"), "{resp_head}");
        let _ = read_http_body(&mut conn, &resp_head, resp_rest).await;

        // 3. Send a 13 MiB original body that a hook stops with 403 before upstream.
        let large_stop_body = vec![b'B'; LARGE_BYTES];
        let large_stop_sha = sha256_hex(&large_stop_body);
        let mut stop_conn = TcpStream::connect(("127.0.0.1", model_port)).await.unwrap();
        let stop_head = format!(
            "POST /a/{route_token}/v1/stop HTTP/1.1\r\nHost: 127.0.0.1:{model_port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            large_stop_body.len()
        );
        stop_conn.write_all(stop_head.as_bytes()).await.unwrap();
        stop_conn.write_all(&large_stop_body).await.unwrap();
        let (stop_resp_head, stop_resp_rest) = read_http_head(&mut stop_conn).await;
        assert!(stop_resp_head.starts_with("HTTP/1.1 403"), "{stop_resp_head}");
        let _ = read_http_body(&mut stop_conn, &stop_resp_head, stop_resp_rest).await;

        // Upstream received only sentinel + tiny replacement (never the stopped request).
        let got = recorded.lock().await;
        assert_eq!(got.len(), 2);
        assert_eq!(got[1].body, tiny_replacement);
        drop(got);

        // Read the raw stream from 0: no gap marker, sentinel start still intact, and BOTH
        // 13 MiB exchanges preserve `start` (with bounded omission metadata) and `end`.
        let records = read_stream_records(ctrl_port, &key, 0, 40).await;
        assert!(
            !records.iter().any(|r| r["kind"] == "gap"),
            "large pre-hook audit must not evict ring records: {records:?}"
        );
        assert!(
            records.iter().any(|r| r["kind"] == "start" && r["path"].as_str().unwrap_or("").ends_with("/sentinel")),
            "earlier sentinel record must remain in ring"
        );

        let replace_start = records
            .iter()
            .find(|r| r["kind"] == "start" && r["path"].as_str().unwrap_or("").ends_with("/replace"))
            .expect("replace start record preserved");
        assert!(replace_start.get("beforeBodyBase64").is_none());
        assert_eq!(replace_start["beforeBodyOmitted"], json!(true));
        assert_eq!(replace_start["beforeBodyBytes"], json!(LARGE_BYTES));
        assert_eq!(replace_start["beforeBodySha256"], json!(large_replace_sha));
        let replace_id = replace_start["exchangeId"].as_str().unwrap();
        let replace_end = records
            .iter()
            .find(|r| r["kind"] == "end" && r["exchangeId"].as_str() == Some(replace_id))
            .expect("replace end record preserved");
        assert_eq!(replace_end["ok"], json!(true));
        assert_eq!(replace_end["status"], json!(200));

        let stop_start = records
            .iter()
            .find(|r| r["kind"] == "start" && r["path"].as_str().unwrap_or("").ends_with("/stop"))
            .expect("stop start record preserved");
        assert!(stop_start.get("beforeBodyBase64").is_none());
        assert_eq!(stop_start["beforeBodyOmitted"], json!(true));
        assert_eq!(stop_start["beforeBodyBytes"], json!(LARGE_BYTES));
        assert_eq!(stop_start["beforeBodySha256"], json!(large_stop_sha));
        let stop_id = stop_start["exchangeId"].as_str().unwrap();
        let stop_end = records
            .iter()
            .find(|r| r["kind"] == "end" && r["exchangeId"].as_str() == Some(stop_id))
            .expect("stop end record preserved");
        assert_eq!(stop_end["ok"], json!(false));
        assert_eq!(stop_end["status"], json!(403));
        assert_eq!(stop_end["reason"], json!("stopped_by_hook"));
    }
}
