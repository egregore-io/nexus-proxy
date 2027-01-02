//! Raw numbered pass-through stream for local readers.
//!
//! Every admitted model exchange emits records (`start`, `request_piece`,
//! `response_head`, `response_piece`, `end`) into a bounded in-memory ring with
//! monotonically increasing `number` values (`1, 2, 3, ...`).
//!
//! Secret headers (`authorization`, `x-api-key`, `cookie`, `set-cookie`,
//! `proxy-authorization`) are stripped before records enter the ring. Emitting
//! never awaits any reader, so a slow or stalled reader cannot hold up a single
//! byte of model traffic. Slow readers catch up by `after=<number>` and receive
//! a `gap` marker if records were evicted before they caught up.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use hyper::HeaderMap;
use hyper::body::{Body, Bytes, Frame};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll};
use tokio::sync::futures::OwnedNotified;
use tokio::sync::{Notify, OwnedSemaphorePermit};

use crate::clock::wall_ms;
use crate::control_auth::random_id;
use crate::hooks::HookChange;
use crate::model::AnyError;
use crate::protocol::is_opaque_id;

pub const STREAM_PATH: &str = "/nexus/v1/stream";
pub const STREAM_PROOF_HEADER: &str = "x-nexus-stream-proof";
pub const STREAM_INSTANCE_HEADER: &str = "x-nexus-stream-instance";

const DEFAULT_MAX_RECORDS: usize = 4_096;
const DEFAULT_MAX_BYTES: usize = 16 * 1024 * 1024;
const MAX_PULL_BATCH: usize = 256;
/// Upper bound on raw pre-hook body bytes inlined as `beforeBodyBase64` inside a
/// single `start` record so large hook-inspected bodies never exceed the ring or
/// evict earlier records / `start` / `end`.
pub const MAX_BEFORE_BODY_AUDIT_BYTES: usize = 256 * 1024;

const BASELINE_SECRET_HEADERS: [&str; 6] = [
    "authorization",
    "x-api-key",
    "api-key",
    "cookie",
    "set-cookie",
    "proxy-authorization",
];

const BASELINE_SECRET_QUERY_PARAMS: [&str; 16] = [
    "key",
    "api_key",
    "apikey",
    "api-key",
    "token",
    "access_token",
    "access-token",
    "auth",
    "secret",
    "credential",
    "password",
    "passwd",
    "sig",
    "signature",
    "session_token",
    "session-token",
];

const ALLOWED_RATELIMIT_HEADERS: [&str; 6] = [
    "x-ratelimit-limit-requests",
    "x-ratelimit-remaining-requests",
    "x-ratelimit-reset-requests",
    "x-ratelimit-limit-tokens",
    "x-ratelimit-remaining-tokens",
    "x-ratelimit-reset-tokens",
];

fn looks_like_secret_header(lower: &str) -> bool {
    if lower == "idempotency-key" || ALLOWED_RATELIMIT_HEADERS.contains(&lower) {
        return false;
    }
    if BASELINE_SECRET_HEADERS.contains(&lower) {
        return true;
    }
    lower.contains("api-key")
        || lower.contains("apikey")
        || lower.contains("auth")
        || lower.contains("token")
        || lower.contains("secret")
        || lower.contains("cookie")
        || lower.contains("credential")
        || lower.contains("password")
        || lower.contains("passwd")
        || lower.contains("bearer")
        || lower.contains("private-key")
        || lower.contains("session-key")
        || lower.ends_with("-key")
        || lower.ends_with("_key")
}

fn looks_like_secret_query_param(lower: &str) -> bool {
    if BASELINE_SECRET_QUERY_PARAMS.contains(&lower) {
        return true;
    }
    lower.contains("api_key")
        || lower.contains("api-key")
        || lower.contains("apikey")
        || lower.contains("secret")
        || lower.contains("password")
        || lower.contains("passwd")
        || lower.contains("credential")
        || lower.ends_with("_key")
        || lower.ends_with("-key")
        || lower.ends_with("_token")
        || lower.ends_with("-token")
        || lower.ends_with("_auth")
        || lower.ends_with("-auth")
}

/// Strip credentials, cookies, dynamic plugin-declared login headers, and unknown key-like
/// headers before any header enters the reader ring or hook observation.
pub fn scrub_headers_with(headers: &HeaderMap, extra_headers: &[String]) -> Vec<(String, String)> {
    headers
        .iter()
        .filter(|(name, _)| {
            let lower = name.as_str().to_ascii_lowercase();
            !looks_like_secret_header(&lower)
                && !extra_headers.iter().any(|secret| lower == secret.as_str())
        })
        .map(|(name, value)| {
            (name.as_str().to_owned(), String::from_utf8_lossy(value.as_bytes()).into_owned())
        })
        .collect()
}

/// Strip credentials, cookies, and unknown key-like headers using the baseline policy.
#[allow(dead_code)]
pub fn scrub_headers(headers: &HeaderMap) -> Vec<(String, String)> {
    scrub_headers_with(headers, &[])
}

/// Remove secret query parameters (key, token, dynamic plugin-declared names, or unknown
/// key/token-like parameter names) before a query string enters the reader ring.
/// Preserves a leading `?` if present and non-secret parameters remain.
pub fn scrub_query_with(query: &str, extra_params: &[String]) -> String {
    if query.is_empty() {
        return String::new();
    }
    let has_leading_q = query.starts_with('?');
    let body = query.strip_prefix('?').unwrap_or(query);
    let mut kept = Vec::new();
    for segment in body.split('&') {
        if segment.is_empty() {
            continue;
        }
        let raw_key = segment.split_once('=').map_or(segment, |(k, _)| k);
        let lower = raw_key.trim().to_ascii_lowercase();
        let is_secret = looks_like_secret_query_param(&lower)
            || extra_params.iter().any(|secret| lower == secret.as_str());
        if !is_secret {
            kept.push(segment);
        }
    }
    if kept.is_empty() {
        String::new()
    } else if has_leading_q {
        format!("?{}", kept.join("&"))
    } else {
        kept.join("&")
    }
}

#[derive(Default)]
struct RedactionLists {
    headers: Vec<String>,
    query_params: Vec<String>,
}

/// Request head fields emitted at the beginning of an exchange.
pub struct StartHead<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub query: &'a str,
    pub headers: &'a HeaderMap,
    pub step: Option<&'a serde_json::Value>,
    pub hook_changes: &'a [HookChange],
    pub before_headers: Option<&'a [(String, String)]>,
    pub before_body: Option<&'a [u8]>,
}

struct StoredRecord {
    number: u64,
    line: Bytes,
}

struct Ring {
    next_number: u64,
    evicted_through: u64,
    total_bytes: usize,
    records: VecDeque<StoredRecord>,
    max_records: usize,
    max_bytes: usize,
    closed: bool,
}

impl Ring {
    fn new(max_records: usize, max_bytes: usize) -> Self {
        Self {
            next_number: 1,
            evicted_through: 0,
            total_bytes: 0,
            records: VecDeque::new(),
            max_records: max_records.max(1),
            max_bytes: max_bytes.max(1),
            closed: false,
        }
    }

    fn push(&mut self, number: u64, line: Bytes) {
        let len = line.len();
        if len > self.max_bytes {
            // A single record larger than the whole ring cannot be retained;
            // clear older records and advance the eviction watermark so readers
            // observe a clean gap instead of unbounded memory growth.
            self.records.clear();
            self.total_bytes = 0;
            self.evicted_through = number;
            return;
        }
        while self.records.len() >= self.max_records
            || (self.total_bytes + len > self.max_bytes && !self.records.is_empty())
        {
            if let Some(old) = self.records.pop_front() {
                self.total_bytes = self.total_bytes.saturating_sub(old.line.len());
                self.evicted_through = old.number;
            }
        }
        self.total_bytes += len;
        self.records.push_back(StoredRecord { number, line });
    }
}

struct Inner {
    instance_id: String,
    ring: Mutex<Ring>,
    redact: Mutex<RedactionLists>,
    notify: Arc<Notify>,
}

/// Shared non-blocking ring buffer of raw numbered exchange records.
#[derive(Clone)]
pub struct RawStream(Arc<Inner>);

impl Default for RawStream {
    fn default() -> Self {
        Self::new()
    }
}

impl RawStream {
    pub fn new() -> Self {
        Self::with_instance(random_id())
    }

    pub fn with_instance(instance_id: String) -> Self {
        Self::with_limits_and_instance(DEFAULT_MAX_RECORDS, DEFAULT_MAX_BYTES, instance_id)
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn with_limits(max_records: usize, max_bytes: usize) -> Self {
        Self::with_limits_and_instance(max_records, max_bytes, random_id())
    }

    pub fn with_limits_and_instance(max_records: usize, max_bytes: usize, instance_id: String) -> Self {
        Self(Arc::new(Inner {
            instance_id,
            ring: Mutex::new(Ring::new(max_records, max_bytes)),
            redact: Mutex::new(RedactionLists::default()),
            notify: Arc::new(Notify::new()),
        }))
    }

    /// Merge general login header and query-parameter names provided by plugins into the
    /// stream redaction policy so no login material ever reaches readers.
    pub fn add_redactions(&self, headers: &[String], query_params: &[String]) {
        if headers.is_empty() && query_params.is_empty() {
            return;
        }
        let mut guard = self.0.redact.lock().unwrap_or_else(|p| p.into_inner());
        for raw in headers {
            let lower = raw.trim().to_ascii_lowercase();
            if !lower.is_empty() && !guard.headers.iter().any(|h| h == &lower) {
                guard.headers.push(lower);
            }
        }
        for raw in query_params {
            let lower = raw.trim().to_ascii_lowercase();
            if !lower.is_empty() && !guard.query_params.iter().any(|p| p == &lower) {
                guard.query_params.push(lower);
            }
        }
    }

    pub fn scrub_headers(&self, headers: &HeaderMap) -> Vec<(String, String)> {
        let guard = self.0.redact.lock().unwrap_or_else(|p| p.into_inner());
        scrub_headers_with(headers, &guard.headers)
    }

    pub fn scrub_query(&self, query: &str) -> String {
        let guard = self.0.redact.lock().unwrap_or_else(|p| p.into_inner());
        scrub_query_with(query, &guard.query_params)
    }

    /// Unique identifier for this proxy process run so reconnecting readers detect restarts.
    pub fn instance_id(&self) -> &str {
        &self.0.instance_id
    }

    fn lock(&self) -> MutexGuard<'_, Ring> {
        self.0.ring.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Close the stream so all connected readers end cleanly on shutdown.
    pub fn close(&self) {
        let mut ring = self.lock();
        ring.closed = true;
        drop(ring);
        self.0.notify.notify_waiters();
    }

    fn emit_line<F>(&self, build: F) -> u64
    where
        F: FnOnce(u64) -> serde_json::Value,
    {
        let mut ring = self.lock();
        let number = ring.next_number;
        ring.next_number = ring.next_number.saturating_add(1);
        let mut serialized = build(number).to_string();
        serialized.push('\n');
        ring.push(number, Bytes::from(serialized));
        drop(ring);
        self.0.notify.notify_waiters();
        number
    }

    pub fn begin_exchange(&self, exchange_id: String, binding_id: String) -> ExchangeStream {
        ExchangeStream(Arc::new(ExchangeInner {
            stream: self.clone(),
            exchange_id,
            binding_id,
            ended: AtomicBool::new(false),
        }))
    }

    /// Create a streaming HTTP response body for a reader starting after `after`.
    pub fn reader(&self, after: u64, permit: Option<OwnedSemaphorePermit>) -> StreamBody {
        StreamBody {
            stream: self.clone(),
            cursor: after,
            pending: VecDeque::new(),
            notified: None,
            _permit: permit,
        }
    }

    fn pull(&self, cursor: &mut u64) -> Pull {
        let ring = self.lock();
        let mut out = Vec::new();
        if *cursor < ring.evicted_through {
            let oldest = ring
                .records
                .front()
                .map(|record| record.number)
                .unwrap_or(ring.evicted_through + 1);
            let mut gap = json!({
                "kind": "gap",
                "oldestAvailable": oldest,
                "requestedAfter": *cursor,
            })
            .to_string();
            gap.push('\n');
            out.push(Bytes::from(gap));
            *cursor = oldest.saturating_sub(1);
        }
        for record in &ring.records {
            if record.number > *cursor {
                out.push(record.line.clone());
                *cursor = record.number;
                if out.len() >= MAX_PULL_BATCH {
                    break;
                }
            }
        }
        if !out.is_empty() {
            Pull::Lines(out)
        } else if ring.closed {
            Pull::Closed
        } else {
            Pull::Waiting
        }
    }

    fn notified(&self) -> OwnedNotified {
        Arc::clone(&self.0.notify).notified_owned()
    }
}

enum Pull {
    Lines(Vec<Bytes>),
    Waiting,
    Closed,
}

struct ExchangeInner {
    stream: RawStream,
    exchange_id: String,
    binding_id: String,
    ended: AtomicBool,
}

/// Handle for emitting the numbered lifecycle of one proxied HTTP exchange.
#[derive(Clone)]
pub struct ExchangeStream(Arc<ExchangeInner>);

impl ExchangeStream {
    pub fn emit_start(&self, head: &StartHead<'_>) -> u64 {
        let headers = self.0.stream.scrub_headers(head.headers);
        let query = self.0.stream.scrub_query(head.query);
        let ts = wall_ms();
        let (before_body_b64, before_body_omitted) = match head.before_body {
            Some(bytes) if bytes.len() <= MAX_BEFORE_BODY_AUDIT_BYTES => {
                (Some(BASE64.encode(bytes)), None)
            }
            Some(bytes) => {
                let digest = hex::encode(Sha256::digest(bytes));
                (None, Some((bytes.len(), digest)))
            }
            None => (None, None),
        };
        self.0.stream.emit_line(|number| {
            let mut obj = json!({
                "kind": "start",
                "number": number,
                "exchangeId": self.0.exchange_id,
                "bindingId": self.0.binding_id,
                "ts": ts,
                "method": head.method,
                "path": head.path,
                "query": query,
                "headers": headers,
            });
            if let Some(step) = head.step {
                obj["step"] = step.clone();
            }
            if !head.hook_changes.is_empty() {
                obj["hookChanges"] = serde_json::Value::Array(
                    head.hook_changes.iter().map(HookChange::to_json).collect(),
                );
            }
            if let Some(before_headers) = head.before_headers {
                obj["beforeHeaders"] = json!(before_headers);
            }
            if let Some(ref encoded) = before_body_b64 {
                obj["beforeBodyBase64"] = encoded.clone().into();
            } else if let Some((byte_len, ref digest)) = before_body_omitted {
                obj["beforeBodyOmitted"] = true.into();
                obj["beforeBodyBytes"] = byte_len.into();
                obj["beforeBodySha256"] = digest.clone().into();
            }
            obj
        })
    }

    pub fn emit_request_piece(&self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        let encoded = BASE64.encode(data);
        let ts = wall_ms();
        self.0.stream.emit_line(|number| {
            json!({
                "kind": "request_piece",
                "number": number,
                "exchangeId": self.0.exchange_id,
                "bindingId": self.0.binding_id,
                "ts": ts,
                "data": encoded,
            })
        });
    }

    pub fn emit_response_head(&self, status: u16, headers: &HeaderMap) -> u64 {
        let headers = self.0.stream.scrub_headers(headers);
        let ts = wall_ms();
        self.0.stream.emit_line(|number| {
            json!({
                "kind": "response_head",
                "number": number,
                "exchangeId": self.0.exchange_id,
                "bindingId": self.0.binding_id,
                "ts": ts,
                "status": status,
                "headers": headers,
            })
        })
    }

    pub fn emit_response_piece(&self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        let encoded = BASE64.encode(data);
        let ts = wall_ms();
        self.0.stream.emit_line(|number| {
            json!({
                "kind": "response_piece",
                "number": number,
                "exchangeId": self.0.exchange_id,
                "bindingId": self.0.binding_id,
                "ts": ts,
                "data": encoded,
            })
        });
    }

    /// Emit the terminal `end` record at most once for this exchange.
    pub fn finish(&self, ok: bool, status: Option<u16>, reason: Option<&str>) {
        if self.0.ended.swap(true, Ordering::SeqCst) {
            return;
        }
        let ts = wall_ms();
        self.0.stream.emit_line(|number| {
            let mut obj = json!({
                "kind": "end",
                "number": number,
                "exchangeId": self.0.exchange_id,
                "bindingId": self.0.binding_id,
                "ts": ts,
                "ok": ok,
            });
            if let Some(code) = status {
                obj["status"] = code.into();
            }
            if let Some(why) = reason {
                obj["reason"] = why.into();
            }
            obj
        });
    }
}

/// Chunked NDJSON HTTP body streaming records to one connected reader.
pub struct StreamBody {
    stream: RawStream,
    cursor: u64,
    pending: VecDeque<Bytes>,
    notified: Option<Pin<Box<OwnedNotified>>>,
    _permit: Option<OwnedSemaphorePermit>,
}

impl Body for StreamBody {
    type Data = Bytes;
    type Error = AnyError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, AnyError>>> {
        let this = self.get_mut();
        loop {
            if let Some(chunk) = this.pending.pop_front() {
                return Poll::Ready(Some(Ok(Frame::data(chunk))));
            }
            // Register waiter before pulling so no emit between pull and poll can be missed.
            if this.notified.is_none() {
                let mut wait = Box::pin(this.stream.notified());
                wait.as_mut().enable();
                this.notified = Some(wait);
            }
            match this.stream.pull(&mut this.cursor) {
                Pull::Lines(lines) => {
                    this.notified = None;
                    this.pending.extend(lines);
                }
                Pull::Closed => return Poll::Ready(None),
                Pull::Waiting => {
                    let wait = this.notified.as_mut().expect("registered above");
                    match wait.as_mut().poll(cx) {
                        Poll::Ready(()) => this.notified = None,
                        Poll::Pending => return Poll::Pending,
                    }
                }
            }
        }
    }
}

/// Parse the optional `after=<u64>` and `run=<opaque_id>` query parameters on `GET /nexus/v1/stream`.
pub fn parse_stream_query(query: Option<&str>) -> Option<(u64, Option<String>)> {
    let Some(query) = query else {
        return Some((0, None));
    };
    if query.is_empty() {
        return Some((0, None));
    }
    let mut after: Option<u64> = None;
    let mut run: Option<String> = None;
    for pair in query.split('&') {
        let (key, value) = pair.split_once('=')?;
        match key {
            "after" => {
                if after.is_some() || value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                    return None;
                }
                after = Some(value.parse().ok()?);
            }
            "run" => {
                if run.is_some() || !is_opaque_id(value) {
                    return None;
                }
                run = Some(value.to_owned());
            }
            _ => return None,
        }
    }
    Some((after.unwrap_or(0), run))
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;
    use hyper::header::{HeaderName, HeaderValue};
    use serde_json::Value;

    #[test]
    fn secret_headers_are_stripped_and_content_encoding_preserved() {
        let mut map = HeaderMap::new();
        map.insert(HeaderName::from_static("authorization"), HeaderValue::from_static("Bearer topsecret"));
        map.insert(HeaderName::from_static("x-api-key"), HeaderValue::from_static("sk-secret"));
        map.insert(HeaderName::from_static("cookie"), HeaderValue::from_static("sid=abc"));
        map.insert(HeaderName::from_static("set-cookie"), HeaderValue::from_static("sid=def"));
        map.insert(HeaderName::from_static("proxy-authorization"), HeaderValue::from_static("Basic xyz"));
        map.insert(HeaderName::from_static("content-encoding"), HeaderValue::from_static("gzip"));
        map.insert(HeaderName::from_static("x-custom-format"), HeaderValue::from_static("nebula"));

        let cleaned = scrub_headers(&map);
        assert_eq!(cleaned.len(), 2);
        assert!(cleaned.iter().any(|(k, v)| k == "content-encoding" && v == "gzip"));
        assert!(cleaned.iter().any(|(k, v)| k == "x-custom-format" && v == "nebula"));
    }

    #[test]
    fn redaction_strips_unknown_key_like_headers_query_params_and_dynamic_plugin_lists() {
        let stream = RawStream::new();
        stream.add_redactions(&["x-opaque-ticket".into()], &["opaque_ticket".into()]);

        let mut map = HeaderMap::new();
        map.insert(HeaderName::from_static("x-goog-api-key"), HeaderValue::from_static("secret-g"));
        map.insert(HeaderName::from_static("x-vendor-key"), HeaderValue::from_static("secret-vk"));
        map.insert(HeaderName::from_static("x-device-token"), HeaderValue::from_static("secret-dt"));
        map.insert(HeaderName::from_static("x-opaque-ticket"), HeaderValue::from_static("secret-op"));
        map.insert(HeaderName::from_static("x-ratelimit-auth-token"), HeaderValue::from_static("secret-rl"));
        map.insert(HeaderName::from_static("x-ratelimit-secret"), HeaderValue::from_static("secret-rl2"));
        map.insert(HeaderName::from_static("x-ratelimit-remaining-tokens"), HeaderValue::from_static("4200"));
        map.insert(HeaderName::from_static("x-ratelimit-remaining-requests"), HeaderValue::from_static("50"));
        map.insert(HeaderName::from_static("idempotency-key"), HeaderValue::from_static("idem-123"));
        map.insert(HeaderName::from_static("content-type"), HeaderValue::from_static("application/json"));

        let cleaned = stream.scrub_headers(&map);
        assert_eq!(cleaned.len(), 4, "unexpected headers left: {cleaned:?}");
        assert!(cleaned.iter().any(|(k, v)| k == "idempotency-key" && v == "idem-123"));
        assert!(cleaned.iter().any(|(k, v)| k == "content-type" && v == "application/json"));
        assert!(cleaned.iter().any(|(k, v)| k == "x-ratelimit-remaining-tokens" && v == "4200"));
        assert!(cleaned.iter().any(|(k, v)| k == "x-ratelimit-remaining-requests" && v == "50"));

        assert_eq!(stream.scrub_query("?key=secret-k&alt=sse"), "?alt=sse");
        assert_eq!(stream.scrub_query("?key=only-secret"), "");
        assert_eq!(
            stream.scrub_query("?api_key=s1&vendor_token=s2&opaque_ticket=s3&keep=yes&beta=true"),
            "?keep=yes&beta=true"
        );
        assert_eq!(stream.scrub_query("alt=sse&custom_key=s4"), "alt=sse");
    }

    #[tokio::test]
    async fn catch_up_by_number_and_gap_marker_work() {
        let stream = RawStream::with_limits(3, 64 * 1024);
        let ex = stream.begin_exchange("ex-1".into(), "bind-1".into());
        let head = HeaderMap::new();
        ex.emit_start(&StartHead {
            method: "POST",
            path: "/v1/run",
            query: "?x=1",
            headers: &head,
            step: None,
            hook_changes: &[],
            before_headers: None,
            before_body: None,
        });
        ex.emit_request_piece(b"req-a");
        ex.emit_response_head(200, &head);
        ex.emit_response_piece(b"res-a");
        ex.finish(true, Some(200), None);
        // 5 records emitted into ring of capacity 3 -> 1 and 2 evicted, 3..=5 kept.
        stream.close();

        // Reader starting from after=0 observes a gap then records 3, 4, 5.
        let raw = stream.reader(0, None).collect().await.unwrap().to_bytes();
        let records: Vec<Value> = String::from_utf8(raw.to_vec())
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(records.len(), 4);
        assert_eq!(records[0]["kind"], "gap");
        assert_eq!(records[0]["oldestAvailable"], 3);
        assert_eq!(records[0]["requestedAfter"], 0);
        assert_eq!(records[1]["number"], 3);
        assert_eq!(records[1]["kind"], "response_head");
        assert_eq!(records[2]["number"], 4);
        assert_eq!(records[2]["kind"], "response_piece");
        assert_eq!(records[3]["number"], 5);
        assert_eq!(records[3]["kind"], "end");

        // Reader starting from after=3 catches up cleanly with 4 and 5, no gap.
        let tail = stream.reader(3, None).collect().await.unwrap().to_bytes();
        let tail_records: Vec<Value> = String::from_utf8(tail.to_vec())
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(tail_records.len(), 2);
        assert_eq!(tail_records[0]["number"], 4);
        assert_eq!(tail_records[1]["number"], 5);
    }

    #[test]
    fn parse_stream_query_handles_after_and_run_id() {
        let run = "ab".repeat(16);
        assert_eq!(parse_stream_query(None), Some((0, None)));
        assert_eq!(parse_stream_query(Some("")), Some((0, None)));
        assert_eq!(parse_stream_query(Some("after=0")), Some((0, None)));
        assert_eq!(parse_stream_query(Some("after=42")), Some((42, None)));
        assert_eq!(parse_stream_query(Some(&format!("after=42&run={run}"))), Some((42, Some(run.clone()))));
        assert_eq!(parse_stream_query(Some(&format!("run={run}"))), Some((0, Some(run))));
        assert_eq!(parse_stream_query(Some("after=")), None);
        assert_eq!(parse_stream_query(Some("after=-1")), None);
        assert_eq!(parse_stream_query(Some("run=not-a-valid-id")), None);
        assert_eq!(parse_stream_query(Some("after=1&after=2")), None);
        assert_eq!(parse_stream_query(Some("other=1")), None);
    }

    #[test]
    fn stream_proof_verifies_exact_path_and_window() {
        let key = crate::control_auth::ControlKey::new(vec![0x42; 32]).unwrap();
        let now = 1_700_000_000_000i64;
        let proof = key.sign_stream_proof("/nexus/v1/stream?after=7", now);
        assert!(key.verify_stream_proof("/nexus/v1/stream?after=7", &proof, now + 1_000));
        assert!(!key.verify_stream_proof("/nexus/v1/stream?after=8", &proof, now + 1_000));
        assert!(!key.verify_stream_proof("/nexus/v1/stream?after=7", &proof, now + 60_000));
        assert!(!key.verify_stream_proof("/nexus/v1/stream?after=7", "bad", now));
    }
}
