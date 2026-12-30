//! End-to-end checks for the generic pass-through proxy:
//! 1. Source files under `src/` contain no program, provider, or account names.
//! 2. A made-up program with a made-up binary format passes through byte for byte.
//! 3. Streaming arrives piece by piece in both directions.

use std::fs;
use std::path::{Path, PathBuf};

fn rust_files(folder: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(folder).expect("read src dir") {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
}

#[test]
fn source_contains_no_program_provider_or_account_names() {
    let forbidden = ["claude", "codex", "anthropic", "openai", "account"];
    let mut sources = Vec::new();
    rust_files(&Path::new(env!("CARGO_MANIFEST_DIR")).join("src"), &mut sources);
    assert!(sources.len() >= 10);
    let mut hits = Vec::new();
    for path in sources {
        let text = fs::read_to_string(&path).expect("read source");
        for (index, line) in text.lines().enumerate() {
            let lower = line.to_ascii_lowercase();
            for word in forbidden {
                if lower.contains(word) {
                    hits.push(format!("{}:{} contains '{word}'", path.display(), index + 1));
                }
            }
        }
    }
    assert!(hits.is_empty(), "forbidden terms found in src:\n{}", hits.join("\n"));
}

#[cfg(unix)]
mod end_to_end {
    use super::*;
    use base64::Engine;
    use base64::engine::general_purpose::{STANDARD as BASE64, URL_SAFE_NO_PAD};
    use hmac::{Hmac, Mac};
    use serde_json::{Value, json};
    use sha2::{Digest, Sha256};
    use std::os::unix::fs::PermissionsExt;
    use std::process::{Command, Stdio};
    use std::sync::Arc;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::Notify;
    use tokio_rustls::TlsAcceptor;
    use tokio_rustls::rustls::ServerConfig;
    use tokio_rustls::rustls::pki_types::pem::PemObject;
    use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
            let path = fs::canonicalize("/tmp")
                .unwrap()
                .join(format!("nexus-proxy-generic-{}-{nanos}", std::process::id()));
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
            "-days", "1", "-sha256", "-subj", "/CN=Disposable Proxy Test CA",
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

    async fn read_ndjson_records(
        reader: &mut BufReader<TcpStream>,
        pending: &mut String,
        want: usize,
    ) -> Vec<Value> {
        let mut out = Vec::new();
        while out.len() < want {
            while let Some(pos) = pending.find('\n') {
                let line = pending.drain(..=pos).collect::<String>();
                let trimmed = line.trim();
                if !trimmed.is_empty() {
                    out.push(serde_json::from_str(trimmed).expect("valid NDJSON record"));
                    if out.len() >= want {
                        return out;
                    }
                }
            }
            let chunk = tokio::time::timeout(Duration::from_secs(5), read_chunked_piece(reader))
                .await
                .expect("stream chunk in time")
                .expect("stream stayed open");
            pending.push_str(&String::from_utf8(chunk).expect("utf-8 NDJSON"));
        }
        out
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
        reader.read_line(&mut size_line).await.unwrap();
        let size = usize::from_str_radix(size_line.trim(), 16).unwrap();
        if size == 0 {
            let mut trailer = String::new();
            reader.read_line(&mut trailer).await.unwrap();
            return None;
        }
        let mut buf = vec![0u8; size];
        reader.read_exact(&mut buf).await.unwrap();
        let mut crlf = [0u8; 2];
        reader.read_exact(&mut crlf).await.unwrap();
        Some(buf)
    }

    #[tokio::test]
    async fn made_up_program_passes_byte_for_byte_and_streams_piece_by_piece() {
        let temp = TempDir::new();
        let (ca_path, tls_config) = generate_tls(&temp.0);
        let acceptor = TlsAcceptor::from(tls_config);

        let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_port = upstream_listener.local_addr().unwrap().port();

        let req_bytes: Vec<u8> = (0u8..=255).collect();
        let resp_bytes: Vec<u8> = (0u8..=255).rev().collect();
        let expected_req = req_bytes.clone();
        let expected_resp = resp_bytes.clone();

        let upstream_got_req_chunk1 = Arc::new(Notify::new());
        let release_resp_chunk2 = Arc::new(Notify::new());
        let got_req_chunk1_server = Arc::clone(&upstream_got_req_chunk1);
        let release_resp_chunk2_server = Arc::clone(&release_resp_chunk2);

        let upstream_task = tokio::spawn(async move {
            // Connection 1: made-up binary format byte-for-byte
            let (tcp, _) = upstream_listener.accept().await.unwrap();
            let tls = acceptor.accept(tcp).await.unwrap();
            let mut reader = BufReader::new(tls);
            let (line, headers) = read_http_head(&mut reader).await;
            assert_eq!(line, "PUT /wire/v9/custom-bin?alpha=1&beta=2 HTTP/1.1");
            assert!(headers.iter().any(|(k, v)| k == "X-Custom-Casing" && v == "opaque-42"), "{headers:?}");
            assert!(headers.iter().any(|(k, v)| k.eq_ignore_ascii_case("content-type") && v == "application/x-made-up"));
            let len: usize = headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                .unwrap()
                .1
                .parse()
                .unwrap();
            let mut body = vec![0u8; len];
            reader.read_exact(&mut body).await.unwrap();
            assert_eq!(body, expected_req);

            let mut tls = reader.into_inner();
            let head = format!(
                "HTTP/1.1 201 Created\r\nContent-Type: application/x-made-up-reply\r\nContent-Encoding: identity\r\nSet-Cookie: sid=top-secret\r\nX-Upstream-Reply: raw-ok\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                expected_resp.len()
            );
            tls.write_all(head.as_bytes()).await.unwrap();
            tls.write_all(&expected_resp).await.unwrap();
            tls.flush().await.unwrap();
            let _ = tls.shutdown().await;

            // Connection 2: piece-by-piece streaming in both directions
            let (tcp, _) = upstream_listener.accept().await.unwrap();
            let tls = acceptor.accept(tcp).await.unwrap();
            let mut reader = BufReader::new(tls);
            let (line, _) = read_http_head(&mut reader).await;
            assert_eq!(line, "POST /wire/v9/stream HTTP/1.1");
            let piece1 = read_chunked_piece(&mut reader).await.expect("first request chunk");
            assert_eq!(piece1, b"req-piece-1\n");
            got_req_chunk1_server.notify_one();
            let piece2 = read_chunked_piece(&mut reader).await.expect("second request chunk");
            assert_eq!(piece2, b"req-piece-2\n");
            assert!(read_chunked_piece(&mut reader).await.is_none());

            let mut tls = reader.into_inner();
            tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/x-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            let c1 = b"resp-piece-1\n";
            tls.write_all(format!("{:x}\r\n", c1.len()).as_bytes()).await.unwrap();
            tls.write_all(c1).await.unwrap();
            tls.write_all(b"\r\n").await.unwrap();
            tls.flush().await.unwrap();

            // Hold until the client proves it already received piece 1.
            release_resp_chunk2_server.notified().await;
            let c2 = b"resp-piece-2\n";
            tls.write_all(format!("{:x}\r\n", c2.len()).as_bytes()).await.unwrap();
            tls.write_all(c2).await.unwrap();
            tls.write_all(b"\r\n0\r\n\r\n").await.unwrap();
            tls.flush().await.unwrap();
            let _ = tls.shutdown().await;
        });

        let control_port = free_port();
        let model_port = free_port();
        let state_dir = temp.0.join("state");
        fs::create_dir(&state_dir).unwrap();
        fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700)).unwrap();

        let key = [0x5au8; 32];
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
        let grant_id = "19".repeat(16);

        let config = json!({
            "pluginInterface": 1,
            "grantId": grant_id,
            "manifestDigest": manifest_digest,
            "manifestPath": manifest_path,
            "controlKeyPath": key_path,
            "stateDirectory": state_dir,
            "upstreams": {},
        })
        .to_string();
        let config_path = temp.0.join("config.json");
        write_private(&config_path, config.as_bytes());

        let auth_sock = temp.0.join("daemon.sock");
        write_private(
            &temp.0.join("daemon-ipc-endpoint.json"),
            json!({ "version": 1, "path": auth_sock, "token": "test-daemon-tok" })
                .to_string()
                .as_bytes(),
        );
        let auth_listener = tokio::net::UnixListener::bind(&auth_sock).unwrap();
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
            .env("NEXUS_HOME", &temp.0)
            .env("NEXUS_PLUGIN_DB_TOKEN", "test-proxy-tok")
            .env("NODE_EXTRA_CA_CERTS", &ca_path)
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
        .expect("ready line in time")
        .unwrap();
        let ready: Value = serde_json::from_str(&ready_line).expect("ready JSON");
        assert_eq!(ready["status"], "ready");
        let instance_id = ready["instanceId"].as_str().unwrap().to_owned();

        // Register a completely made-up program with a per-route upstream target.
        let binding_id = "55".repeat(16);
        let route_token = "a1".repeat(32);
        let native_digest = "c3".repeat(32);
        let binding = json!({
            "bindingId": binding_id,
            "agentId": "agent_nebula",
            "sessionId": "session_nebula",
            "runtimeId": "runtime_nebula",
            "incarnation": 1,
            "launchGeneration": 1,
            "harness": "nebula",
        });

        let health = control_call(
            control_port, &key, &grant_id, &manifest_digest, None, "health", &json!({}), 1,
        )
        .await;
        assert_eq!(health["instanceId"], instance_id);

        control_call(
            control_port,
            &key,
            &grant_id,
            &manifest_digest,
            Some(&instance_id),
            "launch",
            &json!({
                "binding": binding,
                "routeToken": route_token,
                "routeSuffix": "nebula",
                "upstream": {"origin": format!("https://127.0.0.1:{upstream_port}"), "basePath": "/wire"},
                "ownershipRevision": 1,
                "leaseExpiresAtMs": now_ms() + 60_000,
                "nativeInstanceDigest": null,
            }),
            2,
        )
        .await;

        control_call(
            control_port,
            &key,
            &grant_id,
            &manifest_digest,
            Some(&instance_id),
            "renew",
            &json!({
                "bindingId": binding_id,
                "ownershipRevision": 1,
                "nativeInstanceDigest": native_digest,
                "leaseExpiresAtMs": now_ms() + 60_000,
            }),
            3,
        )
        .await;

        // Unauthenticated raw-stream request is refused.
        {
            let mut bad = TcpStream::connect(("127.0.0.1", control_port)).await.unwrap();
            bad.write_all(
                format!("GET /nexus/v1/stream HTTP/1.1\r\nHost: 127.0.0.1:{control_port}\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            )
            .await
            .unwrap();
            let mut reply = String::new();
            bad.read_to_string(&mut reply).await.unwrap();
            assert!(reply.starts_with("HTTP/1.1 400 "), "expected 400 for unsigned stream, got: {reply}");
        }

        // Connect a stalled reader that never reads a byte; model traffic must not stall.
        let mut stalled_reader = TcpStream::connect(("127.0.0.1", control_port)).await.unwrap();
        let stalled_pq = "/nexus/v1/stream?after=0";
        let stalled_proof = sign_stream_proof(&key, stalled_pq);
        stalled_reader
            .write_all(
                format!(
                    "GET {stalled_pq} HTTP/1.1\r\nHost: 127.0.0.1:{control_port}\r\nX-Nexus-Stream-Proof: {stalled_proof}\r\nConnection: close\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();

        // Connect an active live reader starting from after=0.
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
        let (stream_status, stream_headers) = read_http_head(&mut live_reader).await;
        assert_eq!(stream_status, "HTTP/1.1 200 OK");
        assert!(stream_headers.iter().any(|(k, v)| k.eq_ignore_ascii_case("content-type") && v == "application/x-ndjson"));
        assert!(
            stream_headers
                .iter()
                .any(|(k, v)| k.eq_ignore_ascii_case("x-nexus-stream-instance") && v == &instance_id),
            "missing x-nexus-stream-instance header: {stream_headers:?}"
        );
        let mut live_pending = String::new();

        // 1) Made-up binary request/response goes through byte for byte (and confirms first witness).
        let req_task = {
            let token = route_token.clone();
            let body = req_bytes.clone();
            tokio::spawn(async move {
                let mut stream = TcpStream::connect(("127.0.0.1", model_port)).await.unwrap();
                let head = format!(
                    "PUT /a/{token}/nebula/v9/custom-bin?alpha=1&beta=2 HTTP/1.1\r\nHost: 127.0.0.1:{model_port}\r\nContent-Type: application/x-made-up\r\nAuthorization: Bearer never-expose\r\nX-Api-Key: secret-api-key\r\nCookie: c=secret\r\nX-Custom-Casing: opaque-42\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                stream.write_all(head.as_bytes()).await.unwrap();
                stream.write_all(&body).await.unwrap();
                let mut reader = BufReader::new(stream);
                let (status_line, headers) = read_http_head(&mut reader).await;
                let mut out = Vec::new();
                reader.read_to_end(&mut out).await.unwrap();
                (status_line, headers, out)
            })
        };

        let next = control_call(
            control_port,
            &key,
            &grant_id,
            &manifest_digest,
            Some(&instance_id),
            "witness.next",
            &json!({"bindingId": binding_id, "afterWitnessId": null, "waitMs": 2_000}),
            4,
        )
        .await;
        let witness_id = next["witness"]["witnessId"].as_str().expect("first request witness");
        assert_eq!(next["witness"]["payloadDigest"], sha256_hex(&req_bytes));

        control_call(
            control_port,
            &key,
            &grant_id,
            &manifest_digest,
            Some(&instance_id),
            "witness.ack",
            &json!({"bindingId": binding_id, "witnessId": witness_id, "ownershipRevision": 1}),
            5,
        )
        .await;

        let (status_line, resp_headers, got_resp) =
            tokio::time::timeout(Duration::from_secs(5), req_task).await.unwrap().unwrap();
        assert_eq!(status_line, "HTTP/1.1 201 Created");
        assert!(resp_headers.iter().any(|(k, v)| k == "X-Upstream-Reply" && v == "raw-ok"), "{resp_headers:?}");
        assert_eq!(got_resp, resp_bytes);

        // 2) Streaming request & response arrive piece by piece without buffering.
        let mut stream = TcpStream::connect(("127.0.0.1", model_port)).await.unwrap();
        stream
            .write_all(
                format!(
                    "POST /a/{route_token}/nebula/v9/stream HTTP/1.1\r\nHost: 127.0.0.1:{model_port}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let req1 = b"req-piece-1\n";
        stream.write_all(format!("{:x}\r\n", req1.len()).as_bytes()).await.unwrap();
        stream.write_all(req1).await.unwrap();
        stream.write_all(b"\r\n").await.unwrap();
        stream.flush().await.unwrap();

        // Upstream MUST see chunk 1 before we ever send chunk 2.
        tokio::time::timeout(Duration::from_secs(3), upstream_got_req_chunk1.notified())
            .await
            .expect("request piece 1 streamed through before piece 2 was sent");

        let req2 = b"req-piece-2\n";
        stream.write_all(format!("{:x}\r\n", req2.len()).as_bytes()).await.unwrap();
        stream.write_all(req2).await.unwrap();
        stream.write_all(b"\r\n0\r\n\r\n").await.unwrap();
        stream.flush().await.unwrap();

        let mut reader = BufReader::new(stream);
        let (status_line, _) = read_http_head(&mut reader).await;
        assert_eq!(status_line, "HTTP/1.1 200 OK");

        // Client MUST receive response piece 1 BEFORE upstream sends piece 2.
        let got1 = tokio::time::timeout(Duration::from_secs(3), read_chunked_piece(&mut reader))
            .await
            .expect("response piece 1 streamed through before piece 2 was sent")
            .expect("piece 1 bytes");
        assert_eq!(got1, b"resp-piece-1\n");

        release_resp_chunk2.notify_one();
        let got2 = tokio::time::timeout(Duration::from_secs(3), read_chunked_piece(&mut reader))
            .await
            .expect("response piece 2 arrived")
            .expect("piece 2 bytes");
        assert_eq!(got2, b"resp-piece-2\n");
        assert!(read_chunked_piece(&mut reader).await.is_none());

        upstream_task.await.unwrap();

        // Live reader observed exchange 1 (start, request_piece+, response_head, response_piece+, end)
        // and exchange 2 (start, request_piece+, response_head, response_piece+, end).
        let mut first_exchange = Vec::new();
        let mut last_num = 0u64;
        loop {
            let rec = read_ndjson_records(&mut live_reader, &mut live_pending, 1)
                .await
                .into_iter()
                .next()
                .unwrap();
            let num = rec["number"].as_u64().unwrap();
            assert_eq!(num, last_num + 1, "numbers must be strictly consecutive");
            last_num = num;
            let is_end = rec["kind"] == "end";
            first_exchange.push(rec);
            if is_end {
                break;
            }
        }
        assert_eq!(first_exchange[0]["kind"], "start");
        assert_eq!(first_exchange[0]["number"], 1);
        assert_eq!(first_exchange[0]["bindingId"], binding_id);
        assert_eq!(first_exchange[0]["method"], "PUT");
        assert_eq!(first_exchange[0]["path"], "/v9/custom-bin");
        assert_eq!(first_exchange[0]["query"], "?alpha=1&beta=2");
        let start_text = first_exchange[0].to_string();
        assert!(!start_text.contains("never-expose"), "authorization leaked: {start_text}");
        assert!(!start_text.contains("secret-api-key"), "x-api-key leaked: {start_text}");
        assert!(!start_text.contains("c=secret"), "cookie leaked: {start_text}");

        let mut decoded_req = Vec::new();
        let mut decoded_resp = Vec::new();
        let mut saw_resp_head = false;
        for rec in &first_exchange {
            match rec["kind"].as_str().unwrap() {
                "request_piece" => {
                    decoded_req.extend(BASE64.decode(rec["data"].as_str().unwrap()).unwrap());
                }
                "response_head" => {
                    saw_resp_head = true;
                    assert_eq!(rec["status"], 201);
                    let head_text = rec.to_string();
                    assert!(!head_text.contains("top-secret"), "set-cookie leaked: {head_text}");
                    assert!(head_text.contains("content-encoding"), "content-encoding missing: {head_text}");
                }
                "response_piece" => {
                    decoded_resp.extend(BASE64.decode(rec["data"].as_str().unwrap()).unwrap());
                }
                _ => {}
            }
        }
        assert!(saw_resp_head, "response_head missing");
        assert_eq!(decoded_req, req_bytes);
        assert_eq!(decoded_resp, resp_bytes);
        let first_end = first_exchange.last().unwrap();
        assert_eq!(first_end["kind"], "end");
        assert_eq!(first_end["ok"], true);
        assert_eq!(first_end["status"], 201);
        let first_end_num = last_num;

        // Read until exchange 2's `end` record arrives on the live reader.
        let mut second_records = Vec::new();
        loop {
            let batch = read_ndjson_records(&mut live_reader, &mut live_pending, 1).await;
            let rec = batch.into_iter().next().unwrap();
            let num = rec["number"].as_u64().unwrap();
            assert_eq!(num, last_num + 1, "numbers must be strictly consecutive");
            last_num = num;
            let is_end = rec["kind"] == "end";
            second_records.push(rec);
            if is_end {
                break;
            }
        }
        assert_eq!(second_records.first().unwrap()["kind"], "start");
        assert_eq!(second_records.first().unwrap()["path"], "/v9/stream");
        assert_eq!(second_records.last().unwrap()["ok"], true);

        // Slow/late reader catches up from after=first_end_num and gets all of exchange 2 by number.
        let mut catchup_tcp = TcpStream::connect(("127.0.0.1", control_port)).await.unwrap();
        let catchup_pq = format!("/nexus/v1/stream?after={first_end_num}");
        let catchup_proof = sign_stream_proof(&key, &catchup_pq);
        catchup_tcp
            .write_all(
                format!(
                    "GET {catchup_pq} HTTP/1.1\r\nHost: 127.0.0.1:{control_port}\r\nX-Nexus-Stream-Proof: {catchup_proof}\r\nConnection: close\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut catchup_reader = BufReader::new(catchup_tcp);
        let (catchup_status, _) = read_http_head(&mut catchup_reader).await;
        assert_eq!(catchup_status, "HTTP/1.1 200 OK");
        let mut catchup_pending = String::new();
        let caught_up = read_ndjson_records(&mut catchup_reader, &mut catchup_pending, second_records.len()).await;
        assert_eq!(caught_up.first().unwrap()["number"], first_end_num + 1);
        assert_eq!(caught_up.last().unwrap()["number"], last_num);
        assert_eq!(caught_up.last().unwrap()["kind"], "end");

        // Reader presenting a stale run id with high `after` resets to record 1 of the current run.
        let stale_run = "00".repeat(16);
        let mut restart_tcp = TcpStream::connect(("127.0.0.1", control_port)).await.unwrap();
        let restart_pq = format!("/nexus/v1/stream?after=9999&run={stale_run}");
        let restart_proof = sign_stream_proof(&key, &restart_pq);
        restart_tcp
            .write_all(
                format!(
                    "GET {restart_pq} HTTP/1.1\r\nHost: 127.0.0.1:{control_port}\r\nX-Nexus-Stream-Proof: {restart_proof}\r\nConnection: close\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut restart_reader = BufReader::new(restart_tcp);
        let (restart_status, restart_headers) = read_http_head(&mut restart_reader).await;
        assert_eq!(restart_status, "HTTP/1.1 200 OK");
        assert!(
            restart_headers
                .iter()
                .any(|(k, v)| k.eq_ignore_ascii_case("x-nexus-stream-instance") && v == &instance_id)
        );
        let mut restart_pending = String::new();
        let restarted = read_ndjson_records(&mut restart_reader, &mut restart_pending, 1).await;
        assert_eq!(restarted[0]["number"], 1);
        drop(restart_reader);

        drop(stalled_reader);
        drop(live_reader);
        drop(catchup_reader);

        // Clean shutdown via SIGTERM.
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
        .expect("clean shutdown")
        .unwrap();
        assert!(exit.success(), "proxy exit status: {exit}");
    }
}
