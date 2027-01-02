//! The model path: a request arrives at `/a/<secret token>...` on 127.0.0.1,
//! goes to the route's target address byte for byte, and the answer streams
//! back piece by piece as it arrives. The proxy knows no program or format.

mod headers;
mod relay;
mod side_read;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::header::{self, HeaderValue};
use hyper::{Method, Request, Response, StatusCode, Uri};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioTimer};
use rustls::RootCertStore;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use serde_json::json;
use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Duration;

use crate::clock::wall_ms;
use crate::config::Upstream;
use crate::control_auth::{digest, random_id};
use crate::control_state::{ControlState, Permit};
use crate::daemon::events::Events;
use crate::hooks::{HookDecision, Hooks, Question, ResponseAction, ResponseDecision, ResponseHeadQuestion};
use crate::log;
use crate::protocol::is_digest;
use crate::recorder_feed::{RecordRequestHead, RecorderExchange, RecorderFeed};
use crate::refusal::*;
use crate::stream::{ExchangeStream, RawStream, StartHead};
use relay::{InspectedBody, Relayed, ResponseContext, Sent, merge_event_meta};
use side_read::{SideReadCoordinator, extract_single_bearer};

/// Providers close idle connections after a while; ours go first.
const IDLE_CONNECTION: Duration = Duration::from_secs(20);
const IDLE_CONNECTIONS: usize = 32;
/// Maximum request body buffered when a hook asks for single-retry capability.
const MAX_REPLAY_BYTES: usize = 16 * 1024 * 1024;
/// The library wants a number, and would stop at 100. This one is out of the
/// way of every agent and upstream, in both directions.
pub const MAX_HEADERS: usize = 4_096;

pub type AnyError = Box<dyn std::error::Error + Send + Sync>;
pub type AnyBody = UnsyncBoxBody<Bytes, AnyError>;

struct Target {
    token: String,
    /// Everything after `/a/<token>`, starting with `/` or empty.
    after_token: String,
    /// With its question mark, or empty.
    query: String,
}

fn path_safe(path: &str) -> bool {
    !path.contains('\\')
        && !path.bytes().any(|b| b < 0x20 || b == 0x7f)
        && path.split('/').all(|segment| segment != "..")
}

/// `/a/<route token>` or `/a/<route token>/<anything>`
fn target(uri: &Uri) -> Option<Target> {
    if uri.scheme().is_some() || uri.authority().is_some() {
        return None;
    }
    let rest = uri.path().strip_prefix("/a/")?;
    let (token, after_token) = match rest.find('/') {
        Some(at) => (&rest[..at], &rest[at..]),
        None => (rest, ""),
    };
    let query = uri.query().map(|q| format!("?{q}")).unwrap_or_default();
    if !is_digest(token) || !path_safe(after_token) || query.contains('\\') || query.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return None;
    }
    Some(Target { token: token.into(), after_token: after_token.into(), query })
}

/// Why the caller gets an answer from the proxy instead of the upstream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stop {
    Refused(Refusal),
    TimedOut,
}

impl From<Refusal> for Stop {
    fn from(refusal: Refusal) -> Self {
        Self::Refused(refusal)
    }
}

impl Stop {
    fn code(self) -> &'static str {
        match self {
            Self::Refused(refusal) => refusal.0,
            Self::TimedOut => "proxy_timeout",
        }
    }

    fn status(self) -> StatusCode {
        match self {
            Self::TimedOut => StatusCode::GATEWAY_TIMEOUT,
            Self::Refused(CAPACITY) => StatusCode::TOO_MANY_REQUESTS,
            Self::Refused(PROTOCOL_INVALID) => StatusCode::BAD_REQUEST,
            Self::Refused(_) => StatusCode::SERVICE_UNAVAILABLE,
        }
    }

    fn answer(self) -> Response<AnyBody> {
        let body = json!({"error": {"code": self.code()}}).to_string();
        let length = body.len();
        let mut response = Response::new(whole(body.into()));
        *response.status_mut() = self.status();
        let headers = response.headers_mut();
        headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
        headers.insert(header::CONTENT_LENGTH, length.into());
        headers.insert(header::CONNECTION, HeaderValue::from_static("close"));
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        response
    }
}

fn whole(bytes: Bytes) -> AnyBody {
    Full::new(bytes).map_err(|never| match never {}).boxed_unsync()
}

/// The public certificate authorities, and those the person has added for
/// Node programs, so that a company network keeps working.
fn trusted_roots() -> RootCertStore {
    let mut roots = RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
    if let Some(path) = std::env::var_os("NODE_EXTRA_CA_CERTS").filter(|path| !path.is_empty()) {
        match CertificateDer::pem_file_iter(path) {
            Ok(extra) => {
                roots.add_parsable_certificates(extra.flatten());
            }
            Err(_) => eprintln!("[nexus-proxy] the extra certificates in NODE_EXTRA_CA_CERTS could not be read"),
        }
    }
    roots
}

/// Its first choice for the key exchange, X25519MLKEM768, is safe against
/// quantum computers and the same as that of the JavaScript version.
fn cryptography() -> Arc<rustls::crypto::CryptoProvider> {
    rustls::crypto::aws_lc_rs::default_provider().into()
}

type UpstreamClient = Client<HttpsConnector<HttpConnector>, AnyBody>;

pub struct ModelService {
    state: ControlState,
    events: Events,
    stream: RawStream,
    hooks: Hooks,
    recorder: RecorderFeed,
    client: UpstreamClient,
    side_reads: SideReadCoordinator,
}

/// Maximum bytes per `request_piece` emitted to `RawStream` and `RecorderFeed`
/// so multi-megabyte buffered bodies never exceed `MAX_WIRE_FRAME_BYTES` or blow
/// the 16 MiB `RawStream` ring in a single frame.
const PIECE_CHUNK_BYTES: usize = 256 * 1024;

fn emit_chunked_request_pieces(
    exchange: &ExchangeStream,
    recorder: &RecorderExchange,
    attempt: u32,
    bytes: &[u8],
) {
    for chunk in bytes.chunks(PIECE_CHUNK_BYTES) {
        exchange.emit_request_piece(chunk);
        recorder.record_request_piece(attempt, chunk);
    }
}

fn record_chunked_request_pieces(recorder: &RecorderExchange, attempt: u32, bytes: &[u8]) {
    for chunk in bytes.chunks(PIECE_CHUNK_BYTES) {
        recorder.record_request_piece(attempt, chunk);
    }
}

/// Ensures every emitted `start` gets a matching `end` if forwarding stops early.
struct ExchangeGuard {
    exchange: Option<ExchangeStream>,
    recorder: Option<RecorderExchange>,
    attempt: u32,
    started: bool,
}

impl ExchangeGuard {
    fn new(exchange: ExchangeStream, recorder: RecorderExchange) -> Self {
        Self {
            exchange: Some(exchange),
            recorder: Some(recorder),
            attempt: 0,
            started: false,
        }
    }

    fn mark_started(&mut self) {
        self.started = true;
    }

    fn set_attempt(&mut self, attempt: u32) {
        self.attempt = attempt;
    }

    fn take(&mut self) -> (ExchangeStream, RecorderExchange) {
        (
            self.exchange.take().expect("exchange guard taken once"),
            self.recorder.take().expect("recorder guard taken once"),
        )
    }
}

impl Drop for ExchangeGuard {
    fn drop(&mut self) {
        if !self.started {
            return;
        }
        if let Some(exchange) = &self.exchange {
            exchange.finish(false, None, Some("cancelled"));
        }
        if let Some(recorder) = &self.recorder {
            recorder.finish(self.attempt, false, None, Some("cancelled"));
        }
    }
}

enum RequestBody {
    Whole(Bytes),
    Streaming(Incoming),
    Prefixed { prefix: VecDeque<Bytes>, rest: Incoming },
}

/// Buffer up to `max_bytes` from `body` so opting `proxy.request` hooks can inspect or
/// replace it. If a streaming body exceeds `max_bytes`, buffering stops immediately and
/// returns `RequestBody::Prefixed` so a fail-open hook still forwards the full request
/// byte for byte without truncation.
async fn buffer_body_for_hooks(
    body: RequestBody,
    max_bytes: usize,
) -> Result<(RequestBody, Option<Bytes>, Option<&'static str>), Stop> {
    match body {
        RequestBody::Whole(bytes) => {
            if bytes.len() <= max_bytes {
                Ok((RequestBody::Whole(bytes.clone()), Some(bytes), None))
            } else {
                Ok((RequestBody::Whole(bytes), None, Some("too_large")))
            }
        }
        RequestBody::Prefixed { prefix, rest } => Ok((RequestBody::Prefixed { prefix, rest }, None, Some("too_large"))),
        RequestBody::Streaming(mut incoming) => {
            let mut chunks: VecDeque<Bytes> = VecDeque::new();
            let mut total: usize = 0;
            while let Some(frame_res) = incoming.frame().await {
                let frame = frame_res.map_err(|_| PROTOCOL_INVALID)?;
                if let Ok(data) = frame.into_data() {
                    if data.is_empty() {
                        continue;
                    }
                    total = total.saturating_add(data.len());
                    chunks.push_back(data);
                    if total > max_bytes {
                        return Ok((
                            RequestBody::Prefixed { prefix: chunks, rest: incoming },
                            None,
                            Some("too_large"),
                        ));
                    }
                }
            }
            let mut assembled = Vec::with_capacity(total);
            for chunk in chunks {
                assembled.extend_from_slice(&chunk);
            }
            let bytes = Bytes::from(assembled);
            Ok((RequestBody::Whole(bytes.clone()), Some(bytes), None))
        }
    }
}

async fn collect_replay_bytes(body: RequestBody) -> Result<Bytes, Stop> {
    match body {
        RequestBody::Whole(bytes) => {
            if bytes.len() > MAX_REPLAY_BYTES {
                return Err(PROTOCOL_INVALID.into());
            }
            Ok(bytes)
        }
        RequestBody::Streaming(incoming) => Limited::new(incoming, MAX_REPLAY_BYTES)
            .collect()
            .await
            .map_err(|_| PROTOCOL_INVALID.into())
            .map(|c| c.to_bytes()),
        RequestBody::Prefixed { prefix, rest } => {
            let mut assembled = Vec::new();
            for chunk in prefix {
                if assembled.len().saturating_add(chunk.len()) > MAX_REPLAY_BYTES {
                    return Err(PROTOCOL_INVALID.into());
                }
                assembled.extend_from_slice(&chunk);
            }
            let remaining = MAX_REPLAY_BYTES.saturating_sub(assembled.len());
            let tail = Limited::new(rest, remaining)
                .collect()
                .await
                .map_err(|_| PROTOCOL_INVALID)?
                .to_bytes();
            assembled.extend_from_slice(&tail);
            Ok(Bytes::from(assembled))
        }
    }
}

fn build_client(roots: RootCertStore) -> Outcome<UpstreamClient> {
    let tls = rustls::ClientConfig::builder_with_provider(cryptography())
        .with_safe_default_protocol_versions()
        .map_err(|_| UNAVAILABLE)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let mut tcp = HttpConnector::new();
    tcp.enforce_http(false);
    tcp.set_nodelay(true);
    let connector = HttpsConnectorBuilder::new().with_tls_config(tls).https_only().enable_http1().wrap_connector(tcp);
    Ok(Client::builder(TokioExecutor::new())
        .pool_timer(TokioTimer::new())
        .pool_idle_timeout(IDLE_CONNECTION)
        .pool_max_idle_per_host(IDLE_CONNECTIONS)
        .http1_preserve_header_case(true)
        .http1_max_headers(MAX_HEADERS)
        // The proxy never sends a request twice by itself.
        .retry_canceled_requests(false)
        .set_host(false)
        .build(connector))
}

fn is_timeout(error: &(dyn std::error::Error + 'static)) -> bool {
    std::iter::successors(Some(error), |error| error.source())
        .filter_map(|error| error.downcast_ref::<std::io::Error>())
        .any(|error| error.kind() == std::io::ErrorKind::TimedOut)
}

/// The caller left while its request was still on the way. That is not a fault
/// of the upstream and is not reported as one.
fn caller_left(error: &(dyn std::error::Error + 'static)) -> bool {
    std::iter::successors(Some(error), |error| error.source()).any(|error| error.is::<relay::CallerLeft>())
}

fn trace_id(headers: &hyper::HeaderMap) -> String {
    headers
        .get("x-nexus-trace-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|t| !t.is_empty() && t.len() <= 96 && t.chars().all(|c| c.is_ascii_alphanumeric() || "._:-".contains(c)))
        .map(str::to_owned)
        .unwrap_or_else(|| format!("tr_proxy_{}", &random_id()[..12]))
}

fn build_upstream_uri(upstream: &Upstream, downstream_path: &str, query: &str) -> Result<Uri, Stop> {
    let path = if upstream.base_path.is_empty() && downstream_path.is_empty() { "/" } else { downstream_path };
    format!("{}{}{}{}", upstream.origin, upstream.base_path, path, query)
        .parse()
        .map_err(|_| PROTOCOL_INVALID.into())
}

fn log_hook_modify(exchange_id: &str, decision: &HookDecision) {
    if !decision.has_mutations() {
        return;
    }
    log::record(json!({
        "event": "proxy.hook.modify",
        "exchange_id": exchange_id,
        "actor": decision.actor,
        "headers_set_count": decision.headers_set.len(),
        "headers_append_count": decision.headers_append.len(),
        "headers_unset_count": decision.headers_unset.len(),
        "upstream_changed": decision.upstream_override.is_some(),
        "body_changed": decision.replace_body.is_some(),
    }));
}

fn log_hook_stop(stage: &str, exchange_id: &str, status: u16, actor: Option<&str>) {
    log::record(json!({
        "event": "proxy.hook.stop",
        "stage": stage,
        "exchange_id": exchange_id,
        "actor": actor,
        "status": status,
    }));
}

struct SendContext<'a> {
    permit: &'a Permit,
    exchange_stop: &'a mut tokio::sync::watch::Receiver<Option<String>>,
    exchange: &'a ExchangeStream,
    recorder: &'a RecorderExchange,
    attempt: u32,
    binding: &'a serde_json::Value,
    log_id: &'a str,
    event_meta: Option<&'a serde_json::Map<String, serde_json::Value>>,
}

fn parse_retry_after_ms(headers: &hyper::HeaderMap) -> Option<u64> {
    if let Some(raw) = headers.get("retry-after-ms").and_then(|v| v.to_str().ok())
        && let Ok(ms) = raw.trim().parse::<u64>()
    {
        return Some(ms.min(600_000));
    }
    let raw = headers.get(header::RETRY_AFTER).and_then(|v| v.to_str().ok())?;
    let trimmed = raw.trim();
    if let Ok(secs) = trimmed.parse::<f64>()
        && secs.is_finite()
        && secs >= 0.0
    {
        return Some(((secs * 1000.0).ceil() as u64).min(600_000));
    }
    None
}

impl ModelService {
    pub fn with_hooks_and_recorder(
        state: ControlState,
        events: Events,
        stream: RawStream,
        hooks: Hooks,
        recorder: RecorderFeed,
    ) -> Outcome<Arc<Self>> {
        Self::with_roots_and_recorder(state, events, stream, hooks, recorder, trusted_roots())
    }

    #[allow(dead_code)]
    pub fn with_hooks(state: ControlState, events: Events, stream: RawStream, hooks: Hooks) -> Outcome<Arc<Self>> {
        Self::with_hooks_and_recorder(state, events, stream, hooks, RecorderFeed::disabled())
    }

    #[allow(dead_code)]
    pub fn with_roots(
        state: ControlState,
        events: Events,
        stream: RawStream,
        hooks: Hooks,
        roots: RootCertStore,
    ) -> Outcome<Arc<Self>> {
        Self::with_roots_and_recorder(state, events, stream, hooks, RecorderFeed::disabled(), roots)
    }

    pub fn with_roots_and_recorder(
        state: ControlState,
        events: Events,
        stream: RawStream,
        hooks: Hooks,
        recorder: RecorderFeed,
        roots: RootCertStore,
    ) -> Outcome<Arc<Self>> {
        let client = build_client(roots)?;
        Ok(Arc::new(Self {
            state,
            events,
            stream,
            hooks,
            recorder,
            client,
            side_reads: SideReadCoordinator::default(),
        }))
    }

    pub fn close(&self) {
        self.side_reads.close();
    }

    pub async fn handle(self: Arc<Self>, request: Request<Incoming>) -> Response<AnyBody> {
        self.forward(request).await.unwrap_or_else(Stop::answer)
    }

    async fn send_upstream(
        &self,
        method: Method,
        uri: Uri,
        headers: hyper::HeaderMap,
        extensions: Option<hyper::http::Extensions>,
        outgoing_body: AnyBody,
        ctx: &mut SendContext<'_>,
    ) -> Result<Response<Incoming>, Stop> {
        let mut upstream_request = Request::new(outgoing_body);
        *upstream_request.method_mut() = method;
        *upstream_request.uri_mut() = uri;
        *upstream_request.headers_mut() = headers;
        if let Some(ext) = extensions {
            *upstream_request.extensions_mut() = ext;
        }

        tokio::select! {
            answer = self.client.request(upstream_request) => answer.map_err(|error| {
                if caller_left(&error) {
                    ctx.exchange.finish(false, None, Some("caller_left"));
                    ctx.recorder.finish(ctx.attempt, false, None, Some("caller_left"));
                    return UNAVAILABLE.into();
                }
                let timed_out = is_timeout(&error);
                let kind = if timed_out { "timeout" } else { "network" };
                ctx.exchange.finish(false, None, Some(kind));
                ctx.recorder.finish(ctx.attempt, false, None, Some(kind));
                self.events.emit(merge_event_meta(
                    json!({
                        "kind": "proxy_error", "lane": "delivery",
                        "agentId": ctx.binding["agentId"], "sessionId": ctx.binding["sessionId"],
                        "bindingId": ctx.permit.binding_id(),
                        "traceId": ctx.log_id, "errorKind": kind, "ts": wall_ms(),
                    }),
                    ctx.event_meta,
                ));
                if timed_out { Stop::TimedOut } else { UNAVAILABLE.into() }
            }),
            () = ctx.permit.stopped() => {
                ctx.exchange.finish(false, None, Some("route_stopped"));
                ctx.recorder.finish(ctx.attempt, false, None, Some("route_stopped"));
                Err(UNAVAILABLE.into())
            }
            stopped = ctx.exchange_stop.wait_for(Option::is_some) => {
                let reason = stopped.ok().and_then(|v| v.clone()).unwrap_or_else(|| "stopped_by_hook".into());
                ctx.exchange.finish(false, None, Some(&reason));
                ctx.recorder.finish(ctx.attempt, false, None, Some(&reason));
                Err(UNAVAILABLE.into())
            }
        }
    }

    async fn forward(&self, request: Request<Incoming>) -> Result<Response<AnyBody>, Stop> {
        let (head, body) = request.into_parts();
        let log_id = trace_id(&head.headers);
        let started = wall_ms();
        let target = target(&head.uri).ok_or(PROTOCOL_INVALID)?;
        let prepared = self.prepare(&target, &head.method, &head.headers, body).await;
        let (permit, base_headers, body) = prepared.inspect_err(|stop| {
            if *stop == Stop::Refused(ROUTE_EXPIRED) {
                self.events.emit(json!({
                    "kind": "proxy_error", "lane": "delivery", "errorKind": "proxy_route_expired",
                    "status": 503, "ts": wall_ms(),
                }));
            }
            log::record(json!({
                "event": "proxy.model.request", "trace_id": log_id, "retry_count": 0, "wait_ms": 0,
                "status": stop.status().as_u16(), "latency_ms": wall_ms() - started,
                "outcome": match stop { Stop::TimedOut => "timeout", Stop::Refused(_) => "error" },
            }));
        })?;

        let binding = permit.binding().clone();
        let exchange_id = random_id();
        let (mut exchange_stop, exchange_slot) = self.state.active_exchanges().register(&exchange_id);
        let exchange = self.stream.begin_exchange(exchange_id.clone(), permit.binding_id().to_owned());
        let recorder = self.recorder.begin_exchange(
            exchange_id.clone(),
            permit.binding_id().to_owned(),
            binding.clone(),
        );
        let stream_path = if permit.downstream_path().is_empty() { "/" } else { permit.downstream_path() };
        let scrubbed_headers = self.stream.scrub_headers(&head.headers);
        let scrubbed_query = self.stream.scrub_query(&target.query);
        let mut exchange_guard = ExchangeGuard::new(exchange.clone(), recorder.clone());

        let base_upstream_url = format!("{}{}", permit.upstream().origin, permit.upstream().base_path);
        let original_content_encoding = head
            .headers
            .get(header::CONTENT_ENCODING)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);

        // Pre-request hook evaluation (no-op when no daemon endpoint is configured).
        // Zero-buffer fast path: only buffer `Incoming` when an active hook asks for the body
        // (either already cached from startup/previous decision or signaled live via `needBody`).
        let mut body = body;
        let mut pre_hook_body: Option<Bytes> = None;
        let decision = if self.hooks.is_enabled() {
            let mut body_included = false;
            let mut body_b64: Option<String> = None;
            let mut body_omitted_reason: Option<&'static str> = None;
            if self.hooks.should_include_request_body() {
                body_included = true;
                let max_bytes = self.hooks.request_max_body_bytes();
                let (next_body, buffered, omitted) = buffer_body_for_hooks(body, max_bytes).await?;
                body = next_body;
                if let Some(bytes) = buffered {
                    body_b64 = Some(BASE64.encode(&bytes));
                    pre_hook_body = Some(bytes);
                }
                body_omitted_reason = omitted;
            }

            let eval_result = self
                .hooks
                .evaluate(&Question {
                    binding: &binding,
                    binding_id: permit.binding_id(),
                    exchange_id: &exchange_id,
                    method: head.method.as_str(),
                    path: stream_path,
                    query: &scrubbed_query,
                    upstream_url: &base_upstream_url,
                    upstream_host: permit.upstream().host(),
                    headers: &scrubbed_headers,
                    trace_id: &log_id,
                    retry_attempt: 0,
                    upstream_status: None,
                    retry_token: None,
                    body_included,
                    body_base64: body_b64.as_deref(),
                    content_encoding: body_included
                        .then_some(original_content_encoding.as_deref())
                        .flatten(),
                    body_omitted_reason,
                })
                .await;

            // Live hot-enable upgrade: if a body hook was enabled after the last decision,
            // core replies `{ needBody: true, requestMaxBodyBytes }` without running body hooks.
            // Buffer the still-unconsumed body once and re-evaluate cleanly.
            let eval_result = match eval_result {
                Ok(initial) if initial.allow && initial.need_body && !body_included => {
                    let max_bytes = initial
                        .request_max_body_bytes
                        .unwrap_or_else(|| self.hooks.request_max_body_bytes());
                    let (next_body, buffered, omitted) = buffer_body_for_hooks(body, max_bytes).await?;
                    body = next_body;
                    let second_b64 = buffered.as_ref().map(|bytes| BASE64.encode(bytes));
                    pre_hook_body = buffered;
                    self.hooks
                        .evaluate(&Question {
                            binding: &binding,
                            binding_id: permit.binding_id(),
                            exchange_id: &exchange_id,
                            method: head.method.as_str(),
                            path: stream_path,
                            query: &scrubbed_query,
                            upstream_url: &base_upstream_url,
                            upstream_host: permit.upstream().host(),
                            headers: &scrubbed_headers,
                            trace_id: &log_id,
                            retry_attempt: 0,
                            upstream_status: None,
                            retry_token: None,
                            body_included: true,
                            body_base64: second_b64.as_deref(),
                            content_encoding: original_content_encoding.as_deref(),
                            body_omitted_reason: omitted,
                        })
                        .await
                }
                other => other,
            };

            match eval_result {
                Ok(d) => d,
                Err(_) => {
                    if self.hooks.should_fail_closed_request(&binding) {
                        log::record(json!({
                            "event": "proxy.hook.error",
                            "stage": "request",
                            "exchange_id": exchange_id,
                        }));
                        exchange_guard.mark_started();
                        exchange.emit_start(&StartHead {
                            method: head.method.as_str(),
                            path: stream_path,
                            query: &target.query,
                            headers: &head.headers,
                            step: None,
                            hook_changes: &[],
                            before_headers: None,
                            before_body: None,
                        });
                        exchange.finish(false, Some(503), Some("hook_failed"));
                        recorder.finish(0, false, Some(503), Some("hook_failed"));
                        return Err(UNAVAILABLE.into());
                    }
                    log::record(json!({
                        "event": "proxy.hook.fail_open",
                        "stage": "request",
                        "exchange_id": exchange_id,
                    }));
                    HookDecision::passthrough()
                }
            }
        } else {
            HookDecision::passthrough()
        };

        self.stream
            .add_redactions(&decision.redact_headers, &decision.redact_query_params);
        // Recompute scrubbed pre-hook headers/query AFTER registering any dynamic
        // redactions returned by this request's hooks so custom headers never leak
        // into `beforeHeaders` on the very first request after proxy startup.
        let scrubbed_headers = self.stream.scrub_headers(&head.headers);
        let scrubbed_query = self.stream.scrub_query(&target.query);

        if !decision.allow {
            let (code, response) = decision.stop_response();
            log_hook_stop("request", &exchange_id, code, decision.actor.as_deref());
            exchange_guard.mark_started();
            exchange.emit_start(&StartHead {
                method: head.method.as_str(),
                path: stream_path,
                query: &target.query,
                headers: &head.headers,
                step: decision.step.as_ref(),
                hook_changes: &decision.hook_changes,
                before_headers: Some(&scrubbed_headers),
                before_body: pre_hook_body.as_deref(),
            });
            recorder.record_request_stopped(
                &RecordRequestHead {
                    attempt: 0,
                    method: head.method.as_str(),
                    path: stream_path,
                    query: &target.query,
                    headers: &head.headers,
                    step: decision.step.as_ref(),
                    prompt_refs: decision.prompt_refs.as_ref(),
                    event_meta: decision.event_meta.as_ref(),
                    hook_changes: &decision.hook_changes,
                    before_headers: Some(&scrubbed_headers),
                    before_body: pre_hook_body.as_deref(),
                },
                code,
            );
            exchange.finish(false, Some(code), Some("stopped_by_hook"));
            recorder.finish(0, false, Some(code), Some("stopped_by_hook"));
            return Ok(response);
        }
        log_hook_modify(&exchange_id, &decision);

        let mut base_headers = base_headers;
        let replaced_len = decision.replace_body.as_ref().map(Vec::len);
        let body_replaced = replaced_len.is_some();
        if let Some(replacement) = decision.replace_body.as_ref() {
            body = RequestBody::Whole(Bytes::copy_from_slice(replacement));
            if head.method != Method::GET && head.method != Method::HEAD {
                base_headers.remove(header::TRANSFER_ENCODING);
                base_headers.insert(header::CONTENT_LENGTH, replacement.len().into());
            }
            if let Some(ref encoding) = decision.replace_content_encoding {
                let value = HeaderValue::from_str(encoding).map_err(|_| PROTOCOL_INVALID)?;
                base_headers.insert(header::CONTENT_ENCODING, value);
            } else if decision.clear_content_encoding {
                base_headers.remove(header::CONTENT_ENCODING);
            }
        }

        let mut attempt_headers = base_headers.clone();
        decision.apply(&mut attempt_headers)?;
        // Re-stamp Content-Length and strip Transfer-Encoding AFTER hook header
        // mutations so a body replacement always sends consistent framing.
        if let Some(len) = replaced_len
            && head.method != Method::GET
            && head.method != Method::HEAD
        {
            attempt_headers.remove(header::TRANSFER_ENCODING);
            attempt_headers.insert(header::CONTENT_LENGTH, len.into());
        }
        let attempt_upstream = decision.upstream_override.as_ref().unwrap_or(permit.upstream());
        let attempt_uri = build_upstream_uri(attempt_upstream, permit.downstream_path(), &target.query)?;
        attempt_headers.insert(
            header::HOST,
            HeaderValue::from_str(attempt_upstream.host()).map_err(|_| PROTOCOL_INVALID)?,
        );

        let audit_before_headers = (!decision.hook_changes.is_empty()).then_some(scrubbed_headers.as_slice());
        let audit_before_body = if body_replaced || !decision.hook_changes.is_empty() {
            pre_hook_body.as_deref()
        } else {
            None
        };

        // Emit `start` AFTER pre-request hooks so readers see post-hook headers
        // with all login headers and secret query parameters stripped, plus step
        // stamp and request hook audit when a hook modified the request.
        exchange_guard.mark_started();
        exchange.emit_start(&StartHead {
            method: head.method.as_str(),
            path: stream_path,
            query: &target.query,
            headers: &attempt_headers,
            step: decision.step.as_ref(),
            hook_changes: &decision.hook_changes,
            before_headers: audit_before_headers,
            before_body: audit_before_body,
        });
        // Stage 3: capture exact post-hook/post-auth request head (minus logins) on recorder feed.
        recorder.record_request_start(&RecordRequestHead {
            attempt: 0,
            method: head.method.as_str(),
            path: stream_path,
            query: &target.query,
            headers: &attempt_headers,
            step: decision.step.as_ref(),
            prompt_refs: decision.prompt_refs.as_ref(),
            event_meta: decision.event_meta.as_ref(),
            hook_changes: &decision.hook_changes,
            before_headers: audit_before_headers,
            before_body: audit_before_body,
        });

        let mut retry_count = 0u32;
        let mut inspect_response = decision.inspect_response;
        let mut active_event_meta = decision.event_meta.clone();
        let mut active_after_success_read = decision.after_success_read.clone();
        let mut active_supersedes_side_read = decision.supersedes_side_read.clone();
        let mut active_upstream = attempt_upstream.clone();
        let mut active_auth_for_side_read = active_after_success_read
            .as_ref()
            .and_then(|_| extract_single_bearer(&attempt_headers));
        let answer = if !decision.retry_on_statuses.is_empty() {
            // Buffer request body so a single hook-requested retry can replay exact post-hook bytes.
            let replay_bytes = collect_replay_bytes(body).await?;
            if head.method != Method::GET && head.method != Method::HEAD {
                attempt_headers.remove(header::TRANSFER_ENCODING);
                attempt_headers.insert(header::CONTENT_LENGTH, replay_bytes.len().into());
            }
            emit_chunked_request_pieces(&exchange, &recorder, 0, &replay_bytes);
            let mut send_ctx = SendContext {
                permit: &permit,
                exchange_stop: &mut exchange_stop,
                exchange: &exchange,
                recorder: &recorder,
                attempt: 0,
                binding: &binding,
                log_id: &log_id,
                event_meta: active_event_meta.as_ref(),
            };
            let first = self
                .send_upstream(
                    head.method.clone(),
                    attempt_uri,
                    attempt_headers,
                    Some(head.extensions),
                    whole(replay_bytes.clone()),
                    &mut send_ctx,
                )
                .await?;
            let first_status = first.status().as_u16();
            let first_retry_after_ms = parse_retry_after_ms(first.headers());
            if decision.retry_on_statuses.contains(&first_status) {
                drop(first);
                recorder.record_attempt_failed(0, first_status, "retry_status");
                let retry_decision = match self
                    .hooks
                    .evaluate(&Question {
                        binding: &binding,
                        binding_id: permit.binding_id(),
                        exchange_id: &exchange_id,
                        method: head.method.as_str(),
                        path: stream_path,
                        query: &scrubbed_query,
                        upstream_url: &base_upstream_url,
                        upstream_host: permit.upstream().host(),
                        headers: &scrubbed_headers,
                        trace_id: &log_id,
                        retry_attempt: 1,
                        upstream_status: Some(first_status),
                        retry_token: decision.retry_token.as_deref(),
                        body_included: true,
                        body_base64: None,
                        content_encoding: None,
                        body_omitted_reason: None,
                    })
                    .await
                {
                    Ok(d) => d,
                    Err(_) => {
                        if first_status == 401 {
                            self.events.emit(merge_event_meta(
                                json!({
                                    "kind": "proxy_error",
                                    "lane": "delivery",
                                    "agentId": binding["agentId"],
                                    "sessionId": binding["sessionId"],
                                    "bindingId": permit.binding_id(),
                                    "traceId": log_id,
                                    "status": 401,
                                    "errorKind": "auth",
                                    "retriesExhausted": true,
                                    "retryCount": 0,
                                    "reason": "auth_retry_hook_failed",
                                    "ts": wall_ms(),
                                }),
                                active_event_meta.as_ref(),
                            ));
                        }
                        log::record(json!({
                            "event": "proxy.hook.error",
                            "stage": "retry",
                            "exchange_id": exchange_id,
                        }));
                        exchange.finish(false, Some(503), Some("hook_failed"));
                        recorder.finish(1, false, Some(503), Some("hook_failed"));
                        return Err(UNAVAILABLE.into());
                    }
                };
                let retry_event_meta = retry_decision
                    .event_meta
                    .as_ref()
                    .or(active_event_meta.as_ref());
                send_ctx.event_meta = retry_event_meta;
                self.stream
                    .add_redactions(&retry_decision.redact_headers, &retry_decision.redact_query_params);
                if !retry_decision.allow {
                    if first_status == 401 {
                        self.events.emit(merge_event_meta(
                            json!({
                                "kind": "proxy_error",
                                "lane": "delivery",
                                "agentId": binding["agentId"],
                                "sessionId": binding["sessionId"],
                                "bindingId": permit.binding_id(),
                                "traceId": log_id,
                                "status": 401,
                                "errorKind": "auth",
                                "retriesExhausted": true,
                                "retryCount": 0,
                                "reason": retry_decision.reason.as_deref().unwrap_or("auth_retry_denied"),
                                "ts": wall_ms(),
                            }),
                            retry_event_meta,
                        ));
                    } else if first_status == 429 {
                        let mut err_ev = json!({
                            "kind": "proxy_error",
                            "lane": "delivery",
                            "agentId": binding["agentId"],
                            "sessionId": binding["sessionId"],
                            "bindingId": permit.binding_id(),
                            "traceId": log_id,
                            "status": 429,
                            "errorKind": "rate_limit",
                            "retriesExhausted": true,
                            "retryCount": 0,
                            "ts": wall_ms(),
                        });
                        if let Some(ms) = first_retry_after_ms {
                            err_ev["retryAfterMs"] = ms.into();
                        }
                        self.events.emit(merge_event_meta(err_ev, retry_event_meta));
                    }
                    let (code, response) = retry_decision.stop_response();
                    log_hook_stop("request", &exchange_id, code, retry_decision.actor.as_deref());
                    exchange.finish(false, Some(code), Some("stopped_by_hook"));
                    recorder.finish(1, false, Some(code), Some("stopped_by_hook"));
                    return Ok(response);
                }
                log_hook_modify(&exchange_id, &retry_decision);
                inspect_response = retry_decision.inspect_response;
                permit.claim()?;

                let mut retry_headers = base_headers;
                retry_decision.apply(&mut retry_headers)?;
                if head.method != Method::GET && head.method != Method::HEAD {
                    retry_headers.insert(header::CONTENT_LENGTH, replay_bytes.len().into());
                }
                let retry_upstream = retry_decision.upstream_override.as_ref().unwrap_or(permit.upstream());
                let retry_uri = build_upstream_uri(retry_upstream, permit.downstream_path(), &target.query)?;
                retry_headers.insert(
                    header::HOST,
                    HeaderValue::from_str(retry_upstream.host()).map_err(|_| PROTOCOL_INVALID)?,
                );
                if retry_decision.after_success_read.is_some() {
                    active_after_success_read = retry_decision.after_success_read.clone();
                }
                if retry_decision.supersedes_side_read.is_some() {
                    active_supersedes_side_read = retry_decision.supersedes_side_read.clone();
                }
                active_upstream = retry_upstream.clone();
                active_auth_for_side_read = active_after_success_read
                    .as_ref()
                    .and_then(|_| extract_single_bearer(&retry_headers));
                retry_count = 1;
                if first_status == 401 {
                    self.events.emit(merge_event_meta(
                        json!({
                            "kind": "credential_retry_after_401",
                            "lane": "analytics",
                            "agentId": binding["agentId"],
                            "sessionId": binding["sessionId"],
                            "bindingId": permit.binding_id(),
                            "traceId": log_id,
                            "status": first_status,
                            "retryCount": 1,
                            "ts": wall_ms(),
                        }),
                        retry_event_meta,
                    ));
                } else if first_status == 429 {
                    let wait_ms = retry_decision.retry_wait_ms.unwrap_or(0);
                    let mut wait_ev = json!({
                        "kind": "rate_limit_wait",
                        "lane": "delivery",
                        "agentId": binding["agentId"],
                        "sessionId": binding["sessionId"],
                        "bindingId": permit.binding_id(),
                        "traceId": log_id,
                        "status": first_status,
                        "errorKind": "rate_limit",
                        "retryCount": 1,
                        "waitMs": wait_ms,
                        "ts": wall_ms(),
                    });
                    if let Some(ms) = first_retry_after_ms {
                        wait_ev["retryAfterMs"] = ms.into();
                    }
                    self.events.emit(merge_event_meta(wait_ev, retry_event_meta));
                    if wait_ms > 0 {
                        let sleep = tokio::time::sleep(Duration::from_millis(wait_ms));
                        tokio::pin!(sleep);
                        tokio::select! {
                            () = &mut sleep => {}
                            stopped = send_ctx.exchange_stop.wait_for(Option::is_some) => {
                                let stop_reason = stopped
                                    .ok()
                                    .and_then(|v| v.clone())
                                    .unwrap_or_else(|| "stopped".to_string());
                                exchange.finish(false, Some(first_status), Some(&stop_reason));
                                recorder.finish(0, false, Some(first_status), Some(&stop_reason));
                                return Err(UNAVAILABLE.into());
                            }
                        }
                    }
                }
                exchange_guard.set_attempt(1);
                send_ctx.attempt = 1;
                recorder.record_request_start(&RecordRequestHead {
                    attempt: 1,
                    method: head.method.as_str(),
                    path: stream_path,
                    query: &target.query,
                    headers: &retry_headers,
                    step: retry_decision.step.as_ref().or(decision.step.as_ref()),
                    prompt_refs: retry_decision.prompt_refs.as_ref().or(decision.prompt_refs.as_ref()),
                    event_meta: retry_event_meta,
                    hook_changes: &retry_decision.hook_changes,
                    before_headers: None,
                    before_body: None,
                });
                record_chunked_request_pieces(&recorder, 1, &replay_bytes);
                let second = self.send_upstream(
                    head.method.clone(),
                    retry_uri,
                    retry_headers,
                    None,
                    whole(replay_bytes),
                    &mut send_ctx,
                )
                .await?;
                if retry_decision.event_meta.is_some() {
                    active_event_meta = retry_decision.event_meta.clone();
                }
                second
            } else {
                first
            }
        } else {
            let outgoing_body = match body {
                RequestBody::Whole(bytes) => {
                    emit_chunked_request_pieces(&exchange, &recorder, 0, &bytes);
                    whole(bytes)
                }
                RequestBody::Streaming(incoming) => {
                    Sent::new(incoming, exchange.clone(), recorder.clone(), 0).boxed_unsync()
                }
                RequestBody::Prefixed { prefix, rest } => {
                    Sent::with_prefix(prefix, rest, exchange.clone(), recorder.clone(), 0).boxed_unsync()
                }
            };
            let mut send_ctx = SendContext {
                permit: &permit,
                exchange_stop: &mut exchange_stop,
                exchange: &exchange,
                recorder: &recorder,
                attempt: 0,
                binding: &binding,
                log_id: &log_id,
                event_meta: active_event_meta.as_ref(),
            };
            self.send_upstream(
                head.method.clone(),
                attempt_uri,
                attempt_headers,
                Some(head.extensions),
                outgoing_body,
                &mut send_ctx,
            )
            .await?
        };

        if answer.status().is_redirection() {
            // Following a redirect could carry credentials to another place.
            exchange.finish(false, Some(answer.status().as_u16()), Some(ROUTE_UNENFORCEABLE.0));
            recorder.finish(
                retry_count,
                false,
                Some(answer.status().as_u16()),
                Some(ROUTE_UNENFORCEABLE.0),
            );
            return Err(ROUTE_UNENFORCEABLE.into());
        }
        let (mut parts, incoming) = answer.into_parts();
        let status = parts.status.as_u16();
        parts.headers = headers::for_client(&parts.headers)?;

        // Trigger or supersede provider-blind per-key side-reads on successful responses.
        if status == 200
            && let Some(sup) = active_supersedes_side_read
        {
            self.side_reads.record_superseded(permit.binding_id(), &sup);
        } else if (200..300).contains(&status)
            && let Some(spec) = active_after_success_read
            && let Some(auth) = active_auth_for_side_read
        {
            self.side_reads.maybe_trigger(
                self.client.clone(),
                self.stream.clone(),
                permit.binding_id().to_owned(),
                active_upstream,
                auth,
                spec,
            );
        }

        // Surface exhausted 429 rate-limit and 401 auth failures with opaque hook metadata.
        if status == 429 {
            let mut err_ev = json!({
                "kind": "proxy_error",
                "lane": "delivery",
                "agentId": binding["agentId"],
                "sessionId": binding["sessionId"],
                "bindingId": permit.binding_id(),
                "traceId": log_id,
                "status": 429,
                "errorKind": "rate_limit",
                "retriesExhausted": true,
                "retryCount": retry_count,
                "ts": wall_ms(),
            });
            if let Some(ms) = parse_retry_after_ms(&parts.headers) {
                err_ev["retryAfterMs"] = ms.into();
            }
            self.events.emit(merge_event_meta(err_ev, active_event_meta.as_ref()));
        } else if status == 401 {
            self.events.emit(merge_event_meta(
                json!({
                    "kind": "proxy_error",
                    "lane": "delivery",
                    "agentId": binding["agentId"],
                    "sessionId": binding["sessionId"],
                    "bindingId": permit.binding_id(),
                    "traceId": log_id,
                    "status": 401,
                    "errorKind": "auth",
                    "retriesExhausted": retry_count > 0,
                    "retryCount": retry_count,
                    "reason": if retry_count > 0 { "auth_failed_after_retry" } else { "auth_failed" },
                    "ts": wall_ms(),
                }),
                active_event_meta.as_ref(),
            ));
        }

        // Stage 4: capture the raw model response head BEFORE any `proxy.response` hooks run.
        recorder.record_raw_response_head(retry_count, status, &parts.headers);

        if inspect_response && self.hooks.is_enabled() {
            let scrubbed_resp_headers = self.stream.scrub_headers(&parts.headers);
            let head_question = ResponseHeadQuestion {
                binding: &binding,
                binding_id: permit.binding_id(),
                exchange_id: &exchange_id,
                method: head.method.as_str(),
                path: stream_path,
                query: &scrubbed_query,
                status,
                headers: &scrubbed_resp_headers,
                trace_id: &log_id,
            };
            let head_decision = tokio::select! {
                () = permit.stopped() => {
                    exchange.finish(false, Some(status), Some("route_stopped"));
                    recorder.finish(retry_count, false, Some(status), Some("route_stopped"));
                    return Err(UNAVAILABLE.into());
                }
                stopped = exchange_stop.wait_for(Option::is_some) => {
                    let reason = stopped.ok().and_then(|v| v.clone()).unwrap_or_else(|| "stopped_by_hook".into());
                    exchange.finish(false, Some(status), Some(&reason));
                    recorder.finish(retry_count, false, Some(status), Some(&reason));
                    return Err(UNAVAILABLE.into());
                }
                res = self.hooks.evaluate_response_head(&head_question) => match res {
                    Ok(decision) => decision,
                    Err(_) => {
                        if self.hooks.should_fail_closed_response() {
                            log::record(json!({
                                "event": "proxy.hook.error",
                                "stage": "response_head",
                                "exchange_id": exchange_id,
                            }));
                            exchange.finish(false, Some(503), Some("hook_failed"));
                            recorder.finish(retry_count, false, Some(503), Some("hook_failed"));
                            return Err(UNAVAILABLE.into());
                        }
                        log::record(json!({
                            "event": "proxy.hook.fail_open",
                            "stage": "response_head",
                            "exchange_id": exchange_id,
                        }));
                        ResponseDecision::default()
                    }
                },
            };

            match head_decision.action {
                ResponseAction::Stop => {
                    let (code, response) = head_decision.stop_response();
                    log_hook_stop("response_head", &exchange_id, code, head_decision.actor.as_deref());
                    recorder.record_response_hook_outcome(
                        retry_count,
                        "head",
                        "stopped",
                        head_decision.actor.as_deref(),
                        head_decision.reason.as_deref(),
                        Some(code),
                        None,
                    );
                    exchange.finish(false, Some(code), Some("stopped_by_hook"));
                    recorder.finish(retry_count, false, Some(code), Some("stopped_by_hook"));
                    return Ok(response);
                }
                ResponseAction::Hold | ResponseAction::Replace => {
                    log::record(json!({
                        "event": "proxy.hook.error",
                        "stage": "response_head",
                        "exchange_id": exchange_id,
                    }));
                    exchange.finish(false, Some(503), Some("hook_failed"));
                    recorder.finish(retry_count, false, Some(503), Some("hook_failed"));
                    return Err(UNAVAILABLE.into());
                }
                ResponseAction::Pass => {}
            }

            head_decision.apply_headers(&mut parts.headers)?;
            if head_decision.has_header_mutations() {
                log::record(json!({
                    "event": "proxy.hook.modify",
                    "stage": "response_head",
                    "exchange_id": exchange_id,
                    "actor": head_decision.actor,
                    "headers_set_count": head_decision.headers_set.len(),
                    "headers_unset_count": head_decision.headers_unset.len(),
                }));
                recorder.record_response_hook_outcome(
                    retry_count,
                    "head",
                    "modified",
                    head_decision.actor.as_deref(),
                    head_decision.reason.as_deref(),
                    Some(status),
                    None,
                );
            }
            // Drop Content-Length so HTTP/1.1 uses chunked framing cleanly if piece lengths change.
            parts.headers.remove(header::CONTENT_LENGTH);
            exchange.emit_response_head(status, &parts.headers);
            log::record(json!({
                "event": "proxy.model.request", "trace_id": log_id,
                "agent_id": binding["agentId"], "session_id": binding["sessionId"],
                "harness": binding["harness"], "status": status, "retry_count": retry_count,
                "latency_ms": wall_ms() - started, "outcome": "ok",
            }));
            let ctx = ResponseContext {
                binding_id: permit.binding_id().to_owned(),
                binding,
                exchange_id,
                method: head.method.as_str().to_owned(),
                path: stream_path.to_owned(),
                query: scrubbed_query,
                status,
                attempt: retry_count,
                trace_id: log_id,
                event_meta: active_event_meta.clone(),
            };
            let (taken_exchange, taken_recorder) = exchange_guard.take();
            let inspected = InspectedBody::spawn(
                incoming,
                permit,
                taken_exchange,
                taken_recorder,
                exchange_stop,
                exchange_slot,
                self.hooks.clone(),
                self.events.clone(),
                ctx,
            );
            return Ok(Response::from_parts(parts, inspected.boxed_unsync()));
        }

        exchange.emit_response_head(status, &parts.headers);
        log::record(json!({
            "event": "proxy.model.request", "trace_id": log_id,
            "agent_id": binding["agentId"], "session_id": binding["sessionId"],
            "harness": binding["harness"], "status": status, "retry_count": retry_count,
            "latency_ms": wall_ms() - started, "outcome": "ok",
        }));
        let (taken_exchange, taken_recorder) = exchange_guard.take();
        let relayed = Relayed::new(
            incoming,
            permit,
            status,
            retry_count,
            self.events.clone(),
            binding,
            log_id,
            active_event_meta,
            taken_exchange,
            taken_recorder,
            exchange_stop,
            exchange_slot,
        );
        Ok(Response::from_parts(parts, relayed.boxed_unsync()))
    }

    async fn prepare(
        &self,
        target: &Target,
        method: &Method,
        received: &hyper::HeaderMap,
        body: Incoming,
    ) -> Result<(Permit, hyper::HeaderMap, RequestBody), Stop> {
        let mut headers = headers::for_upstream(received)?;

        // The first request of a route is confirmed by the digest of its body.
        // Later requests stream through byte for byte without buffering.
        let (body, payload_digest) = if method == Method::GET || method == Method::HEAD {
            (RequestBody::Whole(Bytes::new()), digest(b""))
        } else if self.state.needs_payload_digest(&target.token) {
            let bytes = Limited::new(body, MAX_REPLAY_BYTES)
                .collect()
                .await
                .map_err(|_| PROTOCOL_INVALID)?
                .to_bytes();
            let payload_digest = digest(&bytes);
            (RequestBody::Whole(bytes), payload_digest)
        } else {
            (RequestBody::Streaming(body), "0".repeat(64))
        };
        let permit = self.state.admit(&target.token, &target.after_token, &payload_digest).await?;

        let length = match &body {
            _ if method == Method::GET || method == Method::HEAD => None,
            RequestBody::Whole(bytes) => Some(bytes.len().into()),
            RequestBody::Streaming(_) | RequestBody::Prefixed { .. } => {
                received.get(header::CONTENT_LENGTH).cloned()
            }
        };
        if let Some(length) = length {
            headers.insert(header::CONTENT_LENGTH, length);
        }
        // Nothing waits between the last check of the route and sending.
        permit.claim()?;
        Ok((permit, headers, body))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn any_clean_path_after_a_valid_token_is_accepted() {
        let token = "ab".repeat(32);
        for (raw, after, query) in [
            (format!("/a/{token}/nebula/v9/custom?beta=true"), "/nebula/v9/custom", "?beta=true"),
            (format!("/a/{token}/arbitrary/path/here"), "/arbitrary/path/here", ""),
            (format!("/a/{token}/v1/messages"), "/v1/messages", ""),
            (format!("/a/{token}"), "", ""),
        ] {
            let parsed = target(&raw.parse().unwrap()).expect(&raw);
            assert_eq!(parsed.token, token);
            assert_eq!(parsed.after_token, after);
            assert_eq!(parsed.query, query);
        }
        for bad in [
            "/a/short/anything",
            "/not-a/something",
            &format!("/a/{token}/../escape"),
            &format!("/a/{token}/a\\b"),
            &format!("/a/{token}/ok?bad=a\\b"),
        ] {
            assert!(target(&bad.parse().unwrap()).is_none(), "{bad}");
        }
    }

    #[test]
    fn retry_after_and_event_meta_preserve_bounds_and_canonical_fields() {
        let mut h = hyper::HeaderMap::new();
        h.insert(header::RETRY_AFTER, HeaderValue::from_static("2.5"));
        assert_eq!(parse_retry_after_ms(&h), Some(2500));
        h.insert("retry-after-ms", HeaderValue::from_static("900000"));
        assert_eq!(parse_retry_after_ms(&h), Some(600_000));

        let mut meta = serde_json::Map::new();
        meta.insert("kind".to_string(), json!("spoofed"));
        meta.insert("loginRef".to_string(), json!("ref_42"));
        let merged = merge_event_meta(json!({"kind": "proxy_error", "status": 429}), Some(&meta));
        assert_eq!(merged["kind"], "proxy_error");
        assert_eq!(merged["loginRef"], "ref_42");
    }
}
