//! The model path: a request arrives at `/a/<secret token>...` on 127.0.0.1,
//! goes to the route's target address byte for byte, and the answer streams
//! back piece by piece as it arrives. The proxy knows no program or format.

mod headers;
mod relay;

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
use crate::refusal::*;
use crate::stream::{ExchangeStream, RawStream, StartHead};
use relay::{InspectedBody, Relayed, ResponseContext, Sent};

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
    client: UpstreamClient,
}

/// Ensures every emitted `start` gets a matching `end` if forwarding stops early.
struct ExchangeGuard {
    exchange: Option<ExchangeStream>,
}

impl ExchangeGuard {
    fn new(exchange: ExchangeStream) -> Self {
        Self { exchange: Some(exchange) }
    }

    fn take(&mut self) -> ExchangeStream {
        self.exchange.take().expect("exchange guard taken once")
    }
}

impl Drop for ExchangeGuard {
    fn drop(&mut self) {
        if let Some(exchange) = &self.exchange {
            exchange.finish(false, None, Some("cancelled"));
        }
    }
}

enum RequestBody {
    Whole(Bytes),
    Streaming(Incoming),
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
    binding: &'a serde_json::Value,
    log_id: &'a str,
}

impl ModelService {
    pub fn with_hooks(state: ControlState, events: Events, stream: RawStream, hooks: Hooks) -> Outcome<Arc<Self>> {
        Self::with_roots(state, events, stream, hooks, trusted_roots())
    }

    pub fn with_roots(
        state: ControlState,
        events: Events,
        stream: RawStream,
        hooks: Hooks,
        roots: RootCertStore,
    ) -> Outcome<Arc<Self>> {
        let client = build_client(roots)?;
        Ok(Arc::new(Self { state, events, stream, hooks, client }))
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
                    return UNAVAILABLE.into();
                }
                let timed_out = is_timeout(&error);
                let kind = if timed_out { "timeout" } else { "network" };
                ctx.exchange.finish(false, None, Some(kind));
                self.events.emit(json!({
                    "kind": "proxy_error", "lane": "delivery",
                    "agentId": ctx.binding["agentId"], "sessionId": ctx.binding["sessionId"],
                    "traceId": ctx.log_id, "errorKind": kind, "ts": wall_ms(),
                }));
                if timed_out { Stop::TimedOut } else { UNAVAILABLE.into() }
            }),
            () = ctx.permit.stopped() => {
                ctx.exchange.finish(false, None, Some("route_stopped"));
                Err(UNAVAILABLE.into())
            }
            stopped = ctx.exchange_stop.wait_for(Option::is_some) => {
                let reason = stopped.ok().and_then(|v| v.clone()).unwrap_or_else(|| "stopped_by_hook".into());
                ctx.exchange.finish(false, None, Some(&reason));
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

        let exchange_id = random_id();
        let (mut exchange_stop, exchange_slot) = self.state.active_exchanges().register(&exchange_id);
        let exchange = self.stream.begin_exchange(exchange_id.clone(), permit.binding_id().to_owned());
        let stream_path = if permit.downstream_path().is_empty() { "/" } else { permit.downstream_path() };
        let scrubbed_headers = self.stream.scrub_headers(&head.headers);
        let scrubbed_query = self.stream.scrub_query(&target.query);
        let mut exchange_guard = ExchangeGuard::new(exchange.clone());

        let binding = permit.binding().clone();
        let base_upstream_url = format!("{}{}", permit.upstream().origin, permit.upstream().base_path);

        // Pre-request hook evaluation (no-op when no daemon endpoint is configured).
        let decision = if self.hooks.is_enabled() {
            match self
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
                })
                .await
            {
                Ok(d) => d,
                Err(_) => {
                    if self.hooks.should_fail_closed_request(&binding) {
                        log::record(json!({
                            "event": "proxy.hook.error",
                            "stage": "request",
                            "exchange_id": exchange_id,
                        }));
                        exchange.emit_start(&StartHead {
                            method: head.method.as_str(),
                            path: stream_path,
                            query: &target.query,
                            headers: &head.headers,
                        });
                        exchange.finish(false, Some(503), Some("hook_failed"));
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

        if !decision.allow {
            let (code, response) = decision.stop_response();
            log_hook_stop("request", &exchange_id, code, decision.actor.as_deref());
            exchange.emit_start(&StartHead {
                method: head.method.as_str(),
                path: stream_path,
                query: &target.query,
                headers: &head.headers,
            });
            exchange.finish(false, Some(code), Some("stopped_by_hook"));
            return Ok(response);
        }
        log_hook_modify(&exchange_id, &decision);

        let mut attempt_headers = base_headers.clone();
        decision.apply(&mut attempt_headers)?;
        let attempt_upstream = decision.upstream_override.as_ref().unwrap_or(permit.upstream());
        let attempt_uri = build_upstream_uri(attempt_upstream, permit.downstream_path(), &target.query)?;
        attempt_headers.insert(
            header::HOST,
            HeaderValue::from_str(attempt_upstream.host()).map_err(|_| PROTOCOL_INVALID)?,
        );

        // Emit `start` AFTER pre-request hooks so readers see post-hook headers
        // with all login headers and secret query parameters stripped.
        exchange.emit_start(&StartHead {
            method: head.method.as_str(),
            path: stream_path,
            query: &target.query,
            headers: &attempt_headers,
        });

        let mut retry_count = 0u32;
        let mut inspect_response = decision.inspect_response;
        let answer = if !decision.retry_on_statuses.is_empty() {
            // Buffer request body so a single hook-requested retry can replay exact bytes.
            let replay_bytes = match body {
                RequestBody::Whole(bytes) => bytes,
                RequestBody::Streaming(incoming) => Limited::new(incoming, MAX_REPLAY_BYTES)
                    .collect()
                    .await
                    .map_err(|_| PROTOCOL_INVALID)?
                    .to_bytes(),
            };
            if head.method != Method::GET && head.method != Method::HEAD {
                attempt_headers.insert(header::CONTENT_LENGTH, replay_bytes.len().into());
            }
            exchange.emit_request_piece(&replay_bytes);
            let mut send_ctx = SendContext {
                permit: &permit,
                exchange_stop: &mut exchange_stop,
                exchange: &exchange,
                binding: &binding,
                log_id: &log_id,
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
            if decision.retry_on_statuses.contains(&first_status) {
                drop(first);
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
                    })
                    .await
                {
                    Ok(d) => d,
                    Err(_) => {
                        log::record(json!({
                            "event": "proxy.hook.error",
                            "stage": "retry",
                            "exchange_id": exchange_id,
                        }));
                        exchange.finish(false, Some(503), Some("hook_failed"));
                        return Err(UNAVAILABLE.into());
                    }
                };
                self.stream
                    .add_redactions(&retry_decision.redact_headers, &retry_decision.redact_query_params);
                if !retry_decision.allow {
                    let (code, response) = retry_decision.stop_response();
                    log_hook_stop("request", &exchange_id, code, retry_decision.actor.as_deref());
                    exchange.finish(false, Some(code), Some("stopped_by_hook"));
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
                retry_count = 1;
                self.send_upstream(
                    head.method.clone(),
                    retry_uri,
                    retry_headers,
                    None,
                    whole(replay_bytes),
                    &mut send_ctx,
                )
                .await?
            } else {
                first
            }
        } else {
            let outgoing_body = match body {
                RequestBody::Whole(bytes) => {
                    exchange.emit_request_piece(&bytes);
                    whole(bytes)
                }
                RequestBody::Streaming(incoming) => Sent::new(incoming, exchange.clone()).boxed_unsync(),
            };
            let mut send_ctx = SendContext {
                permit: &permit,
                exchange_stop: &mut exchange_stop,
                exchange: &exchange,
                binding: &binding,
                log_id: &log_id,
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
            return Err(ROUTE_UNENFORCEABLE.into());
        }
        let (mut parts, incoming) = answer.into_parts();
        let status = parts.status.as_u16();
        parts.headers = headers::for_client(&parts.headers)?;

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
                    return Err(UNAVAILABLE.into());
                }
                stopped = exchange_stop.wait_for(Option::is_some) => {
                    let reason = stopped.ok().and_then(|v| v.clone()).unwrap_or_else(|| "stopped_by_hook".into());
                    exchange.finish(false, Some(status), Some(&reason));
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
                    exchange.finish(false, Some(code), Some("stopped_by_hook"));
                    return Ok(response);
                }
                ResponseAction::Hold | ResponseAction::Replace => {
                    log::record(json!({
                        "event": "proxy.hook.error",
                        "stage": "response_head",
                        "exchange_id": exchange_id,
                    }));
                    exchange.finish(false, Some(503), Some("hook_failed"));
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
                trace_id: log_id,
            };
            let inspected = InspectedBody::spawn(
                incoming,
                permit,
                exchange_guard.take(),
                exchange_stop,
                exchange_slot,
                self.hooks.clone(),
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
        let relayed = Relayed::new(incoming, permit, status, exchange_guard.take(), exchange_stop, exchange_slot);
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
            let bytes = body.collect().await.map_err(|_| PROTOCOL_INVALID)?.to_bytes();
            let payload_digest = digest(&bytes);
            (RequestBody::Whole(bytes), payload_digest)
        } else {
            (RequestBody::Streaming(body), "0".repeat(64))
        };
        let permit = self.state.admit(&target.token, &target.after_token, &payload_digest).await?;

        let length = match &body {
            _ if method == Method::GET || method == Method::HEAD => None,
            RequestBody::Whole(bytes) => Some(bytes.len().into()),
            RequestBody::Streaming(_) => received.get(header::CONTENT_LENGTH).cloned(),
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
}
