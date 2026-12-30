//! End-to-end tests for the dedicated, disk-spooled recorder feed (`proxy.record`):
//! 1. Stage 3 outbound (post-hook/post-auth minus logins + request hook audit),
//!    Stage 4 raw inbound (pre-response-hook bytes), Stage 5 response-hook outcome,
//!    token auth rejection, disconnect/reconnect catch-up with zero loss, and
//!    ack-driven spool segment truncation.
//! 2. Early 50% spool-ceiling warning and explicit `recorder_gap` on ceiling eviction.
//! 3. Ten concurrent agents sending 1 MiB requests each while a recorder is connected
//!    but stalled: zero in-memory queue overflow, zero model stalls, and full byte-exact
//!    catch-up once a healthy recorder connects and acknowledges.

#[cfg(unix)]
mod recorder_feed_e2e {
    use base64::Engine;
    use base64::engine::general_purpose::{STANDARD as BASE64, URL_SAFE_NO_PAD};
    use hmac::{Hmac, Mac};
    use serde_json::{Value, json};
    use sha2::{Digest, Sha256};
    use std::collections::HashMap;
    use std::fs;
    use std::io::BufRead;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Stdio};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream, UnixListener, UnixStream};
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
                .join(format!("nx-rec-{tag}-{}-{nanos}", std::process::id()));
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
            "-days", "1", "-sha256", "-subj", "/CN=Disposable Recorder Test CA",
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
            assert!(n > 0, "eof before http head finished");
            buf.extend_from_slice(&tmp[..n]);
        }
    }

    async fn read_http_body<S: AsyncReadExt + Unpin>(
        stream: &mut S,
        head: &str,
        initial: Vec<u8>,
    ) -> Vec<u8> {
        let content_len = head
            .lines()
            .skip(1)
            .find_map(|line| {
                let (k, v) = line.split_once(':')?;
                k.eq_ignore_ascii_case("content-length")
                    .then(|| v.trim().parse::<usize>().ok())
                    .flatten()
            });
        if let Some(expected) = content_len {
            let mut body = initial;
            let mut tmp = [0u8; 16384];
            while body.len() < expected {
                let n = stream.read(&mut tmp).await.unwrap();
                if n == 0 {
                    break;
                }
                body.extend_from_slice(&tmp[..n]);
            }
            body.truncate(expected);
            return body;
        }
        let is_chunked = head.lines().skip(1).any(|line| {
            line.split_once(':').is_some_and(|(k, v)| {
                k.eq_ignore_ascii_case("transfer-encoding")
                    && v.to_ascii_lowercase().contains("chunked")
            })
        });
        if is_chunked {
            let mut raw = initial;
            let mut out = Vec::new();
            let mut tmp = [0u8; 16384];
            loop {
                while !raw.windows(2).any(|w| w == b"\r\n") {
                    let n = stream.read(&mut tmp).await.unwrap();
                    assert!(n > 0, "eof in chunk size");
                    raw.extend_from_slice(&tmp[..n]);
                }
                let pos = raw.windows(2).position(|w| w == b"\r\n").unwrap();
                let size_str = String::from_utf8(raw[..pos].to_vec()).unwrap();
                let size = usize::from_str_radix(size_str.trim().split(';').next().unwrap(), 16).unwrap();
                raw.drain(..pos + 2);
                if size == 0 {
                    return out;
                }
                while raw.len() < size + 2 {
                    let n = stream.read(&mut tmp).await.unwrap();
                    assert!(n > 0, "eof in chunk data");
                    raw.extend_from_slice(&tmp[..n]);
                }
                out.extend_from_slice(&raw[..size]);
                raw.drain(..size + 2);
            }
        }
        let mut body = initial;
        let mut tmp = [0u8; 16384];
        loop {
            let n = stream.read(&mut tmp).await.unwrap();
            if n == 0 {
                break;
            }
            body.extend_from_slice(&tmp[..n]);
        }
        body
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
        let proof = sign_control(
            key,
            grant_id,
            manifest_digest,
            instance_id,
            operation,
            body.as_bytes(),
            nonce_num,
        );
        let raw = format!(
            "POST /nexus/v1/{operation} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nX-Nexus-Control-Proof: {proof}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        stream.write_all(raw.as_bytes()).await.unwrap();
        let (head, initial) = read_http_head(&mut stream).await;
        let body_bytes = read_http_body(&mut stream, &head, initial).await;
        assert!(
            head.starts_with("HTTP/1.1 200 "),
            "control {operation} failed: {head}\n{}",
            String::from_utf8_lossy(&body_bytes)
        );
        serde_json::from_slice(&body_bytes).unwrap()
    }

    async fn write_frame<W: AsyncWriteExt + Unpin>(writer: &mut W, payload: &[u8]) {
        writer.write_u32(payload.len() as u32).await.unwrap();
        writer.write_all(payload).await.unwrap();
        writer.flush().await.unwrap();
    }

    async fn read_frame<R: AsyncReadExt + Unpin>(reader: &mut R) -> Value {
        let len = reader.read_u32().await.unwrap() as usize;
        let mut buf = vec![0u8; len];
        reader.read_exact(&mut buf).await.unwrap();
        serde_json::from_slice(&buf).unwrap()
    }

    async fn connect_recorder(sock: &Path, token: &str, after_seq: u64) -> (UnixStream, Value) {
        let mut stream = UnixStream::connect(sock).await.unwrap();
        let hello = json!({
            "version": 1,
            "token": token,
            "afterSeq": after_seq,
        })
        .to_string();
        write_frame(&mut stream, hello.as_bytes()).await;
        let reply = tokio::time::timeout(Duration::from_secs(5), read_frame(&mut stream))
            .await
            .expect("handshake reply in time");
        (stream, reply)
    }

    async fn send_ack(stream: &mut UnixStream, seq: u64) {
        let msg = json!({ "ack": seq }).to_string();
        write_frame(stream, msg.as_bytes()).await;
    }

    struct ProxyHarness {
        child: Child,
        control_port: u16,
        model_port: u16,
        key: [u8; 32],
        grant_id: String,
        manifest_digest: String,
        instance_id: String,
        state_dir: PathBuf,
        feed_sock: PathBuf,
        feed_token: String,
        stderr_lines: Arc<Mutex<Vec<String>>>,
        nonce: AtomicUsize,
    }

    impl ProxyHarness {
        async fn spawn(
            dir: &Path,
            ca_path: &Path,
            daemon_endpoint_path: Option<&Path>,
            max_spool_bytes: u64,
        ) -> Self {
            let control_port = free_port();
            let model_port = free_port();
            let state_dir = dir.join("state");
            fs::create_dir(&state_dir).unwrap();
            fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700)).unwrap();

            let key = [0x42u8; 32];
            let key_path = dir.join("control.key");
            write_private(&key_path, &key);

            let feed_token = "feed-secret-token-aabbccdd00112233445566778899".to_owned();
            let feed_token_path = dir.join("recorder-feed.token");
            write_private(&feed_token_path, feed_token.as_bytes());
            let feed_sock = dir.join("recorder-feed.sock");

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
            let manifest_path = dir.join("manifest.json");
            write_private(&manifest_path, manifest.as_bytes());
            let manifest_digest = sha256_hex(manifest.as_bytes());
            let grant_id = "27".repeat(16);

            let mut config = json!({
                "pluginInterface": 1,
                "grantId": grant_id,
                "manifestDigest": manifest_digest,
                "manifestPath": manifest_path,
                "controlKeyPath": key_path,
                "stateDirectory": state_dir,
                "upstreams": {},
                "recorderFeed": {
                    "transport": "unix",
                    "address": feed_sock,
                    "tokenPath": feed_token_path,
                    "maxSpoolBytes": max_spool_bytes,
                },
            });
            if let Some(ep) = daemon_endpoint_path {
                config["daemonEndpointPath"] = ep.to_str().unwrap().into();
            }
            let config_path = dir.join("config.json");
            write_private(&config_path, config.to_string().as_bytes());

            let auth_home = dir.join("auth-home");
            fs::create_dir_all(&auth_home).unwrap();
            let auth_sock = auth_home.join("daemon.sock");
            write_private(
                &auth_home.join("daemon-ipc-endpoint.json"),
                json!({ "version": 1, "path": auth_sock, "token": "test-daemon-tok" })
                    .to_string()
                    .as_bytes(),
            );
            let auth_listener = UnixListener::bind(&auth_sock).unwrap();
            let _auth_task = tokio::spawn(async move {
                while let Ok((mut stream, _)) = auth_listener.accept().await {
                    tokio::spawn(async move {
                        let Ok(len) = stream.read_u32().await else { return };
                        let mut buf = vec![0u8; len as usize];
                        if stream.read_exact(&mut buf).await.is_err() {
                            return;
                        }
                        let req: Value = serde_json::from_slice(&buf).unwrap();
                        let req_id = req["requestId"].as_str().unwrap_or("");
                        let reply = serde_json::to_vec(&json!({
                            "version": 1,
                            "requestId": req_id,
                            "result": { "pluginId": "proxy", "prefix": "proxy_" }
                        }))
                        .unwrap();
                        let _ = stream.write_u32(reply.len() as u32).await;
                        let _ = stream.write_all(&reply).await;
                        let _ = stream.flush().await;
                    });
                }
            });

            let mut child = Command::new(env!("CARGO_BIN_EXE_nexus-proxy"))
                .args(["--config", config_path.to_str().unwrap()])
                .env_clear()
                .env("PATH", std::env::var_os("PATH").unwrap_or_default())
                .env("NEXUS_HOME", &auth_home)
                .env("NEXUS_PLUGIN_DB_TOKEN", "test-proxy-tok")
                .env("NODE_EXTRA_CA_CERTS", ca_path)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("proxy starts");

            let stderr_lines = Arc::new(Mutex::new(Vec::<String>::new()));
            let stderr_sink = Arc::clone(&stderr_lines);
            let child_stderr = child.stderr.take().unwrap();
            std::thread::spawn(move || {
                let reader = std::io::BufReader::new(child_stderr);
                for line in reader.lines().map_while(Result::ok) {
                    stderr_sink.blocking_lock().push(line);
                }
            });

            let child_stdout = child.stdout.take().unwrap();
            let ready_line = tokio::time::timeout(
                Duration::from_secs(5),
                tokio::task::spawn_blocking(move || {
                    let mut reader = std::io::BufReader::new(child_stdout);
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    line
                }),
            )
            .await
            .expect("ready line in time")
            .unwrap();
            let ready: Value = serde_json::from_str(&ready_line).expect("ready JSON");
            assert_eq!(ready["status"], "ready");
            let instance_id = ready["instanceId"].as_str().unwrap().to_owned();

            Self {
                child,
                control_port,
                model_port,
                key,
                grant_id,
                manifest_digest,
                instance_id,
                state_dir,
                feed_sock,
                feed_token,
                stderr_lines,
                nonce: AtomicUsize::new(1),
            }
        }

        fn next_nonce(&self) -> u64 {
            self.nonce.fetch_add(1, Ordering::Relaxed) as u64
        }

        async fn launch_binding(&self, label: &str, upstream_port: u16) -> (String, String) {
            let binding_id = format!("{:032x}", self.next_nonce() + 100);
            let route_token = format!("{:064x}", self.next_nonce() + 5000);
            let native_digest = "ab".repeat(32);
            let binding = json!({
                "bindingId": binding_id,
                "agentId": format!("agent_{label}"),
                "sessionId": format!("session_{label}"),
                "runtimeId": format!("runtime_{label}"),
                "incarnation": 1,
                "launchGeneration": 1,
                "harness": "custom",
            });
            control_call(
                self.control_port,
                &self.key,
                &self.grant_id,
                &self.manifest_digest,
                Some(&self.instance_id),
                "launch",
                &json!({
                    "binding": binding,
                    "routeToken": route_token,
                    "routeSuffix": "custom",
                    "upstream": {"origin": format!("https://127.0.0.1:{upstream_port}"), "basePath": "/wire"},
                    "ownershipRevision": 1,
                    "leaseExpiresAtMs": now_ms() + 60_000,
                    "nativeInstanceDigest": null,
                }),
                self.next_nonce(),
            )
            .await;
            control_call(
                self.control_port,
                &self.key,
                &self.grant_id,
                &self.manifest_digest,
                Some(&self.instance_id),
                "renew",
                &json!({
                    "bindingId": binding_id,
                    "ownershipRevision": 1,
                    "nativeInstanceDigest": native_digest,
                    "leaseExpiresAtMs": now_ms() + 60_000,
                }),
                self.next_nonce(),
            )
            .await;
            (binding_id, route_token)
        }

        async fn send_post_and_witness(
            &self,
            binding_id: &str,
            route_token: &str,
            path: &str,
            body: Vec<u8>,
            needs_witness: bool,
        ) -> (String, Vec<u8>) {
            let model_port = self.model_port;
            let token = route_token.to_owned();
            let req_path = path.to_owned();
            let req_task = tokio::spawn(async move {
                let mut stream = TcpStream::connect(("127.0.0.1", model_port)).await.unwrap();
                let head = format!(
                    "POST /a/{token}/custom{req_path} HTTP/1.1\r\nHost: 127.0.0.1:{model_port}\r\nContent-Type: application/json\r\nAuthorization: Bearer caller-secret-login\r\nX-Opaque-Ticket: first-request-dynamic-value\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                stream.write_all(head.as_bytes()).await.unwrap();
                stream.write_all(&body).await.unwrap();
                let (resp_head, initial) = read_http_head(&mut stream).await;
                let resp_body = read_http_body(&mut stream, &resp_head, initial).await;
                (resp_head, resp_body)
            });

            if needs_witness {
                let next = control_call(
                    self.control_port,
                    &self.key,
                    &self.grant_id,
                    &self.manifest_digest,
                    Some(&self.instance_id),
                    "witness.next",
                    &json!({"bindingId": binding_id, "afterWitnessId": null, "waitMs": 3_000}),
                    self.next_nonce(),
                )
                .await;
                let witness_id = next["witness"]["witnessId"].as_str().expect("first witness");
                control_call(
                    self.control_port,
                    &self.key,
                    &self.grant_id,
                    &self.manifest_digest,
                    Some(&self.instance_id),
                    "witness.ack",
                    &json!({"bindingId": binding_id, "witnessId": witness_id, "ownershipRevision": 1}),
                    self.next_nonce(),
                )
                .await;
            }

            tokio::time::timeout(Duration::from_secs(15), req_task)
                .await
                .expect("model request finished in time")
                .unwrap()
        }

        fn count_spool_segments(&self) -> usize {
            let spool_dir = self.state_dir.join("recorder-spool");
            fs::read_dir(spool_dir)
                .map(|entries| {
                    entries
                        .filter_map(Result::ok)
                        .filter(|e| {
                            e.file_name()
                                .to_str()
                                .is_some_and(|n| n.starts_with("seg-") && n.ends_with(".bin"))
                        })
                        .count()
                })
                .unwrap_or(0)
        }
    }

    impl Drop for ProxyHarness {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    #[tokio::test]
    async fn stage_capture_auth_reconnect_resume_and_ack_truncation() {
        let temp = TempDir::new("stage");
        let (ca_path, tls_config) = generate_tls(&temp.0);
        let acceptor = TlsAcceptor::from(tls_config);

        // Mock daemon IPC server over Unix socket implementing body-mutating request hook
        // and chunk-mutating response hook (4-byte BE length-prefixed framing).
        let daemon_sock = temp.0.join("daemon.sock");
        let daemon_listener = UnixListener::bind(&daemon_sock).unwrap();
        fs::set_permissions(&daemon_sock, fs::Permissions::from_mode(0o600)).unwrap();
        let daemon_ep = temp.0.join("daemon-endpoint.json");
        write_private(
            &daemon_ep,
            json!({
                "version": 1,
                "path": daemon_sock,
                "token": "daemon-test-token",
            })
            .to_string()
            .as_bytes(),
        );

        let step_counter = Arc::new(AtomicUsize::new(1));
        let daemon_steps = Arc::clone(&step_counter);
        let daemon_task = tokio::spawn(async move {
            loop {
                let Ok((mut conn, _)) = daemon_listener.accept().await else { break };
                let steps = Arc::clone(&daemon_steps);
                tokio::spawn(async move {
                    let Ok(len) = conn.read_u32().await else { return };
                    let mut buf = vec![0u8; len as usize];
                    if conn.read_exact(&mut buf).await.is_err() {
                        return;
                    }
                    let req: Value = serde_json::from_slice(&buf).unwrap();
                    let request_id = req["requestId"].as_str().unwrap().to_owned();
                    let method = req["call"]["method"].as_str().unwrap_or("");
                    let params = &req["call"]["params"];
                    let result = match method {
                        "plugin.proxy.evaluate_request" => {
                            if params["bodyBase64"].is_null() {
                                json!({
                                    "allow": true,
                                    "needBody": true,
                                    "requestMaxBodyBytes": 1048576,
                                })
                            } else {
                                let step_num = steps.fetch_add(1, Ordering::Relaxed);
                                let replaced = format!(
                                    "{{\"prompt\":\"rewritten-by-hook\",\"step\":{step_num}}}"
                                );
                                json!({
                                    "allow": true,
                                    "inspectResponse": true,
                                    "replaceBodyBase64": BASE64.encode(replaced.as_bytes()),
                                    "headersSet": {
                                        "authorization": "Bearer injected-upstream-secret",
                                        "x-hook-applied": "yes"
                                    },
                                    "redactHeaders": ["x-opaque-ticket"],
                                    "hookChanges": [{
                                        "pluginId": "body-rewriter",
                                        "action": "modified",
                                        "bodyChanged": true
                                    }],
                                    "step": {
                                        "stepNumber": step_num,
                                        "turnId": format!("turn-{step_num}")
                                    }
                                })
                            }
                        }
                        "plugin.proxy.evaluate_response" => {
                            let stage = params["stage"].as_str().unwrap_or("");
                            if stage == "head" {
                                json!({ "action": "pass" })
                            } else if stage == "piece" {
                                let is_eof = params["eof"].as_bool().unwrap_or(false);
                                if is_eof {
                                    json!({ "action": "pass" })
                                } else {
                                    json!({
                                        "action": "replace",
                                        "data": BASE64.encode(b"MUTATED-FOR-CALLER\n"),
                                        "actor": "response-filter",
                                        "reason": "redacted_phrase"
                                    })
                                }
                            } else {
                                json!({ "action": "pass" })
                            }
                        }
                        _ => json!({ "allow": true }),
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

        // Stand-in HTTPS model recording every received request body & header.
        let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_port = upstream_listener.local_addr().unwrap().port();
        let received_requests = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
        let rec_clone = Arc::clone(&received_requests);
        let upstream_task = tokio::spawn(async move {
            for _ in 0..2 {
                let (tcp, _) = upstream_listener.accept().await.unwrap();
                let mut tls = acceptor.accept(tcp).await.unwrap();
                let (head, initial) = read_http_head(&mut tls).await;
                let body = read_http_body(&mut tls, &head, initial).await;
                rec_clone.lock().await.push(body);
                let raw_reply = b"RAW-MODEL-ANSWER-UNTOUCHED\n";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nSet-Cookie: session=top-secret-cookie\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    raw_reply.len()
                );
                tls.write_all(resp.as_bytes()).await.unwrap();
                tls.write_all(raw_reply).await.unwrap();
                tls.flush().await.unwrap();
                let _ = tls.shutdown().await;
            }
        });

        let harness = ProxyHarness::spawn(&temp.0, &ca_path, Some(&daemon_ep), 16 * 1024 * 1024).await;

        // Verify socket & spool directory permissions.
        let sock_mode = fs::metadata(&harness.feed_sock).unwrap().permissions().mode() & 0o777;
        assert_eq!(sock_mode, 0o600, "recorder feed socket must be 0600");
        let spool_mode = fs::metadata(harness.state_dir.join("recorder-spool"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(spool_mode, 0o700, "recorder spool directory must be 0700");

        // Wrong token must be refused cleanly.
        let (_bad_conn, bad_reply) = connect_recorder(&harness.feed_sock, "wrong-token", 0).await;
        assert_eq!(bad_reply["ok"], false);
        assert_eq!(bad_reply["error"], "unauthorized");

        // Connect live recorder.
        let (mut rec_conn, ready) = connect_recorder(&harness.feed_sock, &harness.feed_token, 0).await;
        assert_eq!(ready["ok"], true);
        assert_eq!(ready["instanceId"], harness.instance_id);

        let (binding_id, route_token) = harness.launch_binding("alpha", upstream_port).await;

        // First exchange: caller sends original body; request hook rewrites it; response hook mutates reply.
        let original_body = b"{\"prompt\":\"original-before-hook\"}".to_vec();
        let (_resp_head, caller_got) = harness
            .send_post_and_witness(&binding_id, &route_token, "/v1/chat", original_body.clone(), true)
            .await;
        assert_eq!(caller_got, b"MUTATED-FOR-CALLER\n", "caller must receive response-hook replacement");

        // Read all frames of first exchange from live recorder.
        let mut first_exchange = Vec::new();
        let mut last_seq = 0u64;
        loop {
            let rec = tokio::time::timeout(Duration::from_secs(5), read_frame(&mut rec_conn))
                .await
                .expect("recorder frame in time");
            let seq = rec["spoolSeq"].as_u64().unwrap();
            assert!(seq > last_seq, "spoolSeq must strictly increase");
            last_seq = seq;
            let done = rec["kind"] == "exchange_end";
            first_exchange.push(rec);
            if done {
                break;
            }
        }

        // Verify Stage 3 outbound, Stage 4 raw inbound, Stage 5 outcome, and zero login leakage.
        let start = first_exchange.iter().find(|r| r["kind"] == "request_start").expect("request_start");
        assert_eq!(start["step"]["stepNumber"], 1);
        assert_eq!(start["hookChanges"][0]["pluginId"], "body-rewriter");
        assert_eq!(
            BASE64.decode(start["beforeBodyBase64"].as_str().unwrap()).unwrap(),
            original_body
        );
        let all_json = serde_json::to_string(&first_exchange).unwrap();
        assert!(!all_json.contains("caller-secret-login"), "caller login leaked");
        assert!(!all_json.contains("injected-upstream-secret"), "injected auth leaked");
        assert!(!all_json.contains("top-secret-cookie"), "set-cookie leaked");
        assert!(
            !all_json.contains("first-request-dynamic-value"),
            "first-request dynamic redactHeaders leaked into beforeHeaders: {all_json}"
        );

        let mut recorded_req = Vec::new();
        let mut recorded_raw_resp = Vec::new();
        let mut saw_outcome = false;
        for rec in &first_exchange {
            match rec["kind"].as_str().unwrap() {
                "request_piece" => {
                    recorded_req.extend(BASE64.decode(rec["data"].as_str().unwrap()).unwrap());
                }
                "response_piece" => {
                    recorded_raw_resp.extend(BASE64.decode(rec["data"].as_str().unwrap()).unwrap());
                }
                "response_hook_outcome" => {
                    saw_outcome = true;
                    assert_eq!(rec["action"], "modified");
                    assert_eq!(rec["actor"], "response-filter");
                    assert_eq!(rec["reason"], "redacted_phrase");
                }
                _ => {}
            }
        }
        assert!(saw_outcome, "response_hook_outcome marker must be recorded");
        assert_eq!(
            recorded_req,
            received_requests.lock().await[0],
            "Stage 3 request bytes must match stand-in model byte-for-byte"
        );
        assert_eq!(
            recorded_raw_resp, b"RAW-MODEL-ANSWER-UNTOUCHED\n",
            "Stage 4 response bytes must capture raw pre-hook model output"
        );

        // Ack first exchange and confirm spool segment unlinks.
        send_ack(&mut rec_conn, last_seq).await;
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert_eq!(harness.count_spool_segments(), 0, "acked segment must unlink");

        // Kill/disconnect recorder completely, send second exchange while offline.
        drop(rec_conn);
        let (_resp_head_two, _caller_got_two) = harness
            .send_post_and_witness(
                &binding_id,
                &route_token,
                "/v1/chat",
                b"{\"prompt\":\"while-recorder-dead\"}".to_vec(),
                false,
            )
            .await;

        // Reconnect from last_seq and confirm zero lost records.
        let (mut rec_conn_reconnected, ready_again) =
            connect_recorder(&harness.feed_sock, &harness.feed_token, last_seq).await;
        assert_eq!(ready_again["ok"], true);
        assert_eq!(ready_again["lastAckedSeq"], last_seq);

        let mut second_exchange = Vec::new();
        let mut final_seq = last_seq;
        loop {
            let rec = tokio::time::timeout(Duration::from_secs(5), read_frame(&mut rec_conn_reconnected))
                .await
                .expect("spooled frame on reconnect");
            let seq = rec["spoolSeq"].as_u64().unwrap();
            assert_eq!(seq, final_seq + 1, "zero missing spool sequences across reconnect");
            final_seq = seq;
            let done = rec["kind"] == "exchange_end";
            second_exchange.push(rec);
            if done {
                break;
            }
        }
        let mut second_req = Vec::new();
        for rec in &second_exchange {
            if rec["kind"] == "request_piece" {
                second_req.extend(BASE64.decode(rec["data"].as_str().unwrap()).unwrap());
            }
        }
        assert_eq!(second_req, received_requests.lock().await[1]);
        send_ack(&mut rec_conn_reconnected, final_seq).await;
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert_eq!(harness.count_spool_segments(), 0, "reconnected ack must truncate spool");

        upstream_task.await.unwrap();
        daemon_task.abort();
    }

    #[tokio::test]
    async fn early_half_ceiling_warning_and_last_resort_recorder_gap() {
        let temp = TempDir::new("ceiling");
        let (ca_path, tls_config) = generate_tls(&temp.0);
        let acceptor = TlsAcceptor::from(tls_config);

        let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_port = upstream_listener.local_addr().unwrap().port();
        let upstream_task = tokio::spawn(async move {
            for _ in 0..8 {
                let (tcp, _) = upstream_listener.accept().await.unwrap();
                let mut tls = acceptor.accept(tcp).await.unwrap();
                let (head, initial) = read_http_head(&mut tls).await;
                let _ = read_http_body(&mut tls, &head, initial).await;
                let resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
                tls.write_all(resp.as_bytes()).await.unwrap();
                tls.flush().await.unwrap();
                let _ = tls.shutdown().await;
            }
        });

        // 64 KiB spool ceiling (minimum clamp); no recorder connected so spool fills.
        let harness = ProxyHarness::spawn(&temp.0, &ca_path, None, 64 * 1024).await;
        let (binding_id, route_token) = harness.launch_binding("ceiling", upstream_port).await;

        let payload = vec![b'A'; 12 * 1024]; // 12 KiB base64 ~= 16 KiB per request; 8 requests ~= 128 KiB > 64 KiB
        for idx in 0..8 {
            harness
                .send_post_and_witness(&binding_id, &route_token, "/v1/fill", payload.clone(), idx == 0)
                .await;
        }
        upstream_task.await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;

        // Verify early 50% warning and gap log were emitted (stderr or NEXUS_HOME/logs/spool-proxy.jsonl).
        let mut logs = harness.stderr_lines.lock().await.join("\n");
        let log_file = temp.0.join("auth-home/logs/spool-proxy.jsonl");
        if let Ok(file_logs) = fs::read_to_string(&log_file) {
            logs.push('\n');
            logs.push_str(&file_logs);
        }
        assert!(
            logs.contains("proxy.recorder_spool.warn_half_ceiling"),
            "expected early 50% ceiling warning in logs, got:\n{logs}"
        );
        assert!(
            logs.contains("proxy.recorder_spool.gap"),
            "expected spool ceiling gap event in logs, got:\n{logs}"
        );

        // Connect recorder after overflow and confirm an explicit recorder_gap record is delivered.
        let (mut rec_conn, ready) = connect_recorder(&harness.feed_sock, &harness.feed_token, 0).await;
        assert_eq!(ready["ok"], true);
        let mut saw_gap = false;
        let mut last_seq = 0u64;
        for _ in 0..32 {
            let Ok(rec) = tokio::time::timeout(Duration::from_millis(500), read_frame(&mut rec_conn)).await
            else {
                break;
            };
            last_seq = rec["spoolSeq"].as_u64().unwrap();
            if rec["kind"] == "recorder_gap" {
                assert_eq!(rec["reason"], "spool_ceiling");
                assert!(rec["droppedCount"].as_u64().unwrap() > 0);
                saw_gap = true;
            }
        }
        assert!(saw_gap, "recorder must receive explicit recorder_gap marker after ceiling eviction");
        send_ack(&mut rec_conn, last_seq).await;
    }

    #[tokio::test]
    async fn ten_concurrent_one_mb_agents_with_stalled_recorder_zero_overflow() {
        let temp = TempDir::new("tenmb");
        let (ca_path, tls_config) = generate_tls(&temp.0);
        let acceptor = TlsAcceptor::from(tls_config);

        const AGENT_COUNT: usize = 10;
        const REQUEST_BYTES: usize = 1024 * 1024; // 1 MiB per agent

        let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_port = upstream_listener.local_addr().unwrap().port();
        let received_by_path = Arc::new(Mutex::new(HashMap::<String, Vec<u8>>::new()));
        let rec_map = Arc::clone(&received_by_path);

        let upstream_task = tokio::spawn(async move {
            let mut handlers = Vec::new();
            for _ in 0..AGENT_COUNT {
                let (tcp, _) = upstream_listener.accept().await.unwrap();
                let acc = acceptor.clone();
                let sink = Arc::clone(&rec_map);
                handlers.push(tokio::spawn(async move {
                    let mut tls = acc.accept(tcp).await.unwrap();
                    let (head, initial) = read_http_head(&mut tls).await;
                    let req_line = head.lines().next().unwrap_or("");
                    let path = req_line.split_whitespace().nth(1).unwrap_or("").to_owned();
                    let body = read_http_body(&mut tls, &head, initial).await;
                    sink.lock().await.insert(path, body);
                    let resp = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\ndone";
                    tls.write_all(resp.as_bytes()).await.unwrap();
                    tls.flush().await.unwrap();
                    let _ = tls.shutdown().await;
                }));
            }
            for h in handlers {
                h.await.unwrap();
            }
        });

        // 64 MiB disk spool ceiling; enough for all 10 × 1 MiB base64-encoded exchanges (~14 MiB).
        let harness = Arc::new(
            ProxyHarness::spawn(&temp.0, &ca_path, None, 64 * 1024 * 1024).await,
        );

        // Connect a STALLED recorder: completes handshake, then NEVER reads another byte!
        let (stalled_recorder, stalled_ready) =
            connect_recorder(&harness.feed_sock, &harness.feed_token, 0).await;
        assert_eq!(stalled_ready["ok"], true);

        // Launch 10 distinct agent bindings up front.
        let mut bindings = Vec::new();
        for agent_idx in 0..AGENT_COUNT {
            let (binding_id, route_token) = harness
                .launch_binding(&format!("load_{agent_idx}"), upstream_port)
                .await;
            bindings.push((agent_idx, binding_id, route_token));
        }

        // Fire all 10 × 1 MiB requests concurrently while the recorder is completely stalled.
        let started = Instant::now();
        let mut expected_payloads = HashMap::<String, Vec<u8>>::new();
        let mut tasks = Vec::new();
        for (agent_idx, binding_id, route_token) in bindings {
            let mut body = vec![b'a' + (agent_idx as u8); REQUEST_BYTES];
            let marker = format!("AGENT-{agent_idx:02}-PAYLOAD-END");
            let start_pos = REQUEST_BYTES - marker.len();
            body[start_pos..].copy_from_slice(marker.as_bytes());
            let path = format!("/v1/agent/{agent_idx}");
            expected_payloads.insert(format!("/wire{path}"), body.clone());
            let h = Arc::clone(&harness);
            tasks.push(tokio::spawn(async move {
                let (resp_head, resp_body) = h
                    .send_post_and_witness(&binding_id, &route_token, &path, body, true)
                    .await;
                assert!(resp_head.starts_with("HTTP/1.1 200 "), "agent {agent_idx} failed: {resp_head}");
                assert_eq!(resp_body, b"done");
            }));
        }
        for t in tasks {
            t.await.unwrap();
        }
        upstream_task.await.unwrap();
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_secs(15),
            "10 concurrent 1 MiB requests stalled unexpectedly: {elapsed:?}"
        );

        // Verify stand-in model received all 10 × 1 MiB payloads untouched.
        {
            let got = received_by_path.lock().await;
            assert_eq!(got.len(), AGENT_COUNT);
            for (path, expected) in &expected_payloads {
                assert_eq!(got.get(path).unwrap(), expected, "upstream mismatch for {path}");
            }
        }

        // Zero in-memory queue overflow must have occurred!
        tokio::time::sleep(Duration::from_millis(300)).await;
        let logs = harness.stderr_lines.lock().await.join("\n");
        assert!(
            !logs.contains("proxy.recorder_spool.queue_overflow"),
            "in-memory recorder queue overflowed under 10x1MB load:\n{logs}"
        );

        // Drop the stalled recorder and connect a healthy one to drain all 10 exchanges.
        drop(stalled_recorder);
        let (mut healthy_rec, healthy_ready) =
            connect_recorder(&harness.feed_sock, &harness.feed_token, 0).await;
        assert_eq!(healthy_ready["ok"], true);

        let mut exchange_paths = HashMap::<String, String>::new();
        let mut exchange_bodies = HashMap::<String, Vec<u8>>::new();
        let mut finished_exchanges = 0usize;
        let mut last_seq = 0u64;
        while finished_exchanges < AGENT_COUNT {
            let rec = tokio::time::timeout(Duration::from_secs(15), read_frame(&mut healthy_rec))
                .await
                .expect("healthy recorder drains all 10x1MB exchanges");
            let seq = rec["spoolSeq"].as_u64().unwrap();
            assert_eq!(seq, last_seq + 1, "spoolSeq must have zero gaps");
            last_seq = seq;
            match rec["kind"].as_str().unwrap() {
                "recorder_gap" => panic!("unexpected recorder_gap under 10x1MB load: {rec}"),
                "request_start" => {
                    let ex_id = rec["exchangeId"].as_str().unwrap().to_owned();
                    let path = format!("/wire{}", rec["path"].as_str().unwrap());
                    exchange_paths.insert(ex_id, path);
                }
                "request_piece" => {
                    let ex_id = rec["exchangeId"].as_str().unwrap().to_owned();
                    let chunk = BASE64.decode(rec["data"].as_str().unwrap()).unwrap();
                    assert!(
                        chunk.len() <= 256 * 1024,
                        "request_piece must be chunked <= 256 KiB, got {} bytes",
                        chunk.len()
                    );
                    exchange_bodies.entry(ex_id).or_default().extend(chunk);
                }
                "exchange_end" => {
                    finished_exchanges += 1;
                }
                _ => {}
            }
        }
        assert_eq!(exchange_paths.len(), AGENT_COUNT);
        for (ex_id, path) in &exchange_paths {
            let recorded = exchange_bodies.get(ex_id).expect("recorded body");
            let expected = expected_payloads.get(path).expect("expected payload");
            assert_eq!(
                recorded.len(),
                expected.len(),
                "length mismatch for {path}"
            );
            assert_eq!(recorded, expected, "byte mismatch for {path}");
        }

        // Ack all 10 exchanges and confirm spool segments unlink cleanly.
        send_ack(&mut healthy_rec, last_seq).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(harness.count_spool_segments(), 0, "spool must unlink after full ack");
    }
}
