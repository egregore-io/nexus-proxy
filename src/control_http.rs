//! The control server on 127.0.0.1: one signed request per connection.


use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::header::{self, HeaderMap};
use hyper::{Method, Request, Response, StatusCode};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use tokio::sync::watch;

use crate::clock::wall_ms;
use crate::control_auth::*;
use crate::control_state::ControlState;
use crate::model::AnyBody;
use crate::protocol::{OPERATIONS, validate_response};
use crate::refusal::*;
use crate::stream::{
    RawStream, STREAM_INSTANCE_HEADER, STREAM_PATH, STREAM_PROOF_HEADER, parse_stream_query,
};

const MAX_HEAD_BYTES: usize = 16_384;
const REPLY_LIFETIME_MS: i64 = 30_000;
const MAX_STREAM_READERS: usize = 32;

/// What carries the operations out: the routes, or a stand-in in a test.
pub trait Routes: Send + Sync + 'static {
    fn read_epoch(&self) -> Outcome<i64>;
    fn execute(&self, operation: &str, payload: &Value, epoch: i64) -> impl Future<Output = Outcome<Value>> + Send;
    fn validate_acknowledgement(&self, operation: &str, payload: &Value, response: &Value, epoch: i64) -> Outcome<()>;
}

impl Routes for ControlState {
    fn read_epoch(&self) -> Outcome<i64> {
        self.read_epoch()
    }

    async fn execute(&self, operation: &str, payload: &Value, epoch: i64) -> Outcome<Value> {
        self.execute(operation, payload, epoch).await
    }

    fn validate_acknowledgement(&self, operation: &str, payload: &Value, response: &Value, epoch: i64) -> Outcome<()> {
        self.validate_acknowledgement(operation, payload, response, epoch)
    }
}

pub struct Limits {
    pub connections: usize,
    pub requests: usize,
    pub operations: usize,
    pub time: Duration,
    pub clock: Box<dyn Fn() -> i64 + Send + Sync>,
}

impl Default for Limits {
    fn default() -> Self {
        Self { connections: 256, requests: 64, operations: 1_024, time: Duration::from_secs(10), clock: Box::new(wall_ms) }
    }
}

/// Repeats of one signed operation share its single execution.
struct Operation {
    name: String,
    body_digest: String,
    expires_at: i64,
    waiters: usize,
    result: watch::Receiver<Option<Value>>,
    /// Dropped to abandon the work once nobody waits for it.
    abandon: Option<watch::Sender<()>>,
}

pub struct ControlService<R> {
    key: ControlKey,
    identity: Identity,
    routes: Arc<R>,
    limits: Limits,
    fence: Mutex<ReplayFence>,
    operations: Mutex<HashMap<(i64, String), Operation>>,
    slots: tokio::sync::Semaphore,
    stream: RawStream,
    stream_slots: Arc<tokio::sync::Semaphore>,
}

fn failure(refusal: Refusal) -> Value {
    json!({"error": {"code": refusal.0}})
}

fn status_of(code: Option<&str>) -> u16 {
    match code {
        None => 200,
        Some("proxy_capacity") => 429,
        Some("proxy_unavailable") => 503,
        Some("proxy_protocol_invalid") => 400,
        Some(_) => 409,
    }
}

fn reply(status: u16, body: String) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(body.into()));
    *response.status_mut() = StatusCode::from_u16(status).unwrap_or(StatusCode::SERVICE_UNAVAILABLE);
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, header::HeaderValue::from_static("application/json"));
    headers.insert(header::CONNECTION, header::HeaderValue::from_static("close"));
    headers.insert(header::CACHE_CONTROL, header::HeaderValue::from_static("no-store"));
    response
}

/// An answer to a sender that has proven nothing.
fn unsigned(refusal: Refusal) -> Response<Full<Bytes>> {
    reply(status_of(Some(refusal.0)), failure(refusal).to_string())
}

fn single<'a>(headers: &'a HeaderMap, name: &str) -> Outcome<&'a str> {
    let mut values = headers.get_all(name).iter();
    match (values.next(), values.next()) {
        (Some(value), None) => value.to_str().map_err(|_| PROTOCOL_INVALID),
        _ => Err(PROTOCOL_INVALID),
    }
}

fn is_json(content_type: &str) -> bool {
    let mut parts = content_type.splitn(2, ';');
    parts.next().is_some_and(|kind| kind.trim_end().eq_ignore_ascii_case("application/json"))
        && parts.next().is_none_or(|charset| charset.trim_start().eq_ignore_ascii_case("charset=utf-8"))
}

/// The operation path and the envelope of a well-formed request.
fn check_head(request: &Request<Incoming>) -> Outcome<(String, String, usize)> {
    let uri = request.uri();
    let path = uri.path();
    let known = path.strip_prefix("/nexus/v1/").is_some_and(|operation| OPERATIONS.contains(&operation));
    if request.method() != Method::POST || !known || uri.query().is_some() || uri.scheme().is_some() {
        return Err(PROTOCOL_INVALID);
    }
    let headers = request.headers();
    let size: usize = headers.iter().map(|(name, value)| name.as_str().len() + value.len() + 4).sum();
    if size + path.len() + 17 > MAX_HEAD_BYTES
        || [header::EXPECT, header::UPGRADE, header::TRANSFER_ENCODING].iter().any(|name| headers.contains_key(name))
        || !is_json(single(headers, "content-type")?)
    {
        return Err(PROTOCOL_INVALID);
    }
    let length = single(headers, "content-length")?;
    let bytes: usize = length.parse().map_err(|_| PROTOCOL_INVALID)?;
    if bytes.to_string() != length || bytes > MAX_BODY_BYTES {
        return Err(PROTOCOL_INVALID);
    }
    Ok((path.into(), single(headers, CONTROL_HEADER)?.into(), bytes))
}

fn boxed(response: Response<Full<Bytes>>) -> Response<AnyBody> {
    response.map(|body| body.map_err(|never| match never {}).boxed_unsync())
}

impl<R: Routes> ControlService<R> {
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn new(key: ControlKey, identity: Identity, routes: R, limits: Limits) -> Arc<Self> {
        Self::with_stream(key, identity, routes, limits, RawStream::new())
    }

    pub fn with_stream(
        key: ControlKey,
        identity: Identity,
        routes: R,
        limits: Limits,
        stream: RawStream,
    ) -> Arc<Self> {
        Arc::new(Self {
            key,
            identity,
            routes: Arc::new(routes),
            fence: Mutex::default(),
            operations: Mutex::default(),
            slots: tokio::sync::Semaphore::new(limits.requests),
            limits,
            stream,
            stream_slots: Arc::new(tokio::sync::Semaphore::new(MAX_STREAM_READERS)),
        })
    }

    pub fn connections(&self) -> usize {
        self.limits.connections
    }

    pub async fn handle(self: Arc<Self>, request: Request<Incoming>) -> Response<AnyBody> {
        if request.method() == Method::GET && request.uri().path() == STREAM_PATH {
            return self.handle_stream(request);
        }
        let Ok(_slot) = self.slots.try_acquire() else { return boxed(unsigned(CAPACITY)) };
        boxed(self.answer(request).await)
    }

    fn handle_stream(&self, request: Request<Incoming>) -> Response<AnyBody> {
        let uri = request.uri();
        if uri.scheme().is_some() || uri.authority().is_some() {
            return boxed(unsigned(PROTOCOL_INVALID));
        }
        let Some((after, run)) = parse_stream_query(uri.query()) else {
            return boxed(unsigned(PROTOCOL_INVALID));
        };
        let Ok(proof) = single(request.headers(), STREAM_PROOF_HEADER) else {
            return boxed(unsigned(PROTOCOL_INVALID));
        };
        let path_and_query = uri.path_and_query().map(|pq| pq.as_str()).unwrap_or(STREAM_PATH);
        if !self.key.verify_stream_proof(path_and_query, proof, (self.limits.clock)()) {
            return boxed(unsigned(PROTOCOL_INVALID));
        }
        let Ok(permit) = Arc::clone(&self.stream_slots).try_acquire_owned() else {
            return boxed(unsigned(CAPACITY));
        };
        let effective_after = match run.as_deref() {
            Some(previous) if previous != self.stream.instance_id() => 0,
            _ => after,
        };
        let body = self.stream.reader(effective_after, Some(permit)).boxed_unsync();
        let mut response = Response::new(body);
        *response.status_mut() = StatusCode::OK;
        let headers = response.headers_mut();
        headers.insert(header::CONTENT_TYPE, header::HeaderValue::from_static("application/x-ndjson"));
        headers.insert(header::CACHE_CONTROL, header::HeaderValue::from_static("no-store"));
        headers.insert(header::CONNECTION, header::HeaderValue::from_static("close"));
        if let Ok(run_val) = header::HeaderValue::from_str(self.stream.instance_id()) {
            headers.insert(STREAM_INSTANCE_HEADER, run_val);
        }
        response
    }

    async fn answer(self: &Arc<Self>, request: Request<Incoming>) -> Response<Full<Bytes>> {
        let deadline = tokio::time::Instant::now() + self.limits.time;
        let Ok((path, envelope, length)) = check_head(&request) else { return unsigned(PROTOCOL_INVALID) };
        let body = Limited::new(request.into_body(), MAX_BODY_BYTES).collect();
        let Ok(Ok(body)) = tokio::time::timeout_at(deadline, body).await else { return unsigned(PROTOCOL_INVALID) };
        let body = body.to_bytes();
        if body.len() != length {
            return unsigned(PROTOCOL_INVALID);
        }
        let verified = self.routes.read_epoch().map_err(Rejected::from).and_then(|epoch| {
            let mut fence = self.fence.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            verify_request(&envelope, &path, &body, &self.key, &self.identity, epoch, (self.limits.clock)(), &mut fence)
        });
        match verified {
            Err(Rejected::Unproven(_)) => unsigned(PROTOCOL_INVALID),
            Err(Rejected::StaleEpoch { proof, message_digest }) => {
                self.signed(&path, &proof, &message_digest, failure(EPOCH_STALE))
            }
            Ok(verified) => {
                let result = tokio::time::timeout_at(deadline, self.operate(&verified, digest(&body))).await;
                let result = result.unwrap_or(Err(UNAVAILABLE)).unwrap_or_else(failure);
                let result = self.recheck(&verified, result);
                self.signed(&path, &verified.proof, &verified.message_digest, result)
            }
        }
    }

    fn operations(&self) -> MutexGuard<'_, HashMap<(i64, String), Operation>> {
        self.operations.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    async fn operate(self: &Arc<Self>, verified: &Verified, body_digest: String) -> Outcome<Value> {
        let proof = &verified.proof;
        let field = |name: &str| proof[name].as_str().unwrap_or_default().to_owned();
        let epoch = proof["coreEpoch"].as_i64().ok_or(PROTOCOL_INVALID)?;
        let id = (epoch, field("requestId"));
        let mut result = {
            let mut operations = self.operations();
            if let Some(operation) = operations.get_mut(&id) {
                if operation.name != field("operation") || operation.body_digest != body_digest {
                    return Err(BINDING_CONFLICT);
                }
                operation.waiters += 1;
                operation.result.clone()
            } else {
                let now = (self.limits.clock)();
                operations.retain(|_, operation| {
                    operation.waiters > 0 || operation.result.borrow().is_none() || operation.expires_at > now
                });
                if operations.len() >= self.limits.operations {
                    return Err(CAPACITY);
                }
                let (abandon, abandoned) = watch::channel(());
                let result = self.start(field("operation"), verified.payload.clone(), epoch, abandoned);
                operations.insert(
                    id.clone(),
                    Operation {
                        name: field("operation"),
                        body_digest,
                        expires_at: proof["expiresAtMs"].as_i64().unwrap_or(0),
                        waiters: 1,
                        result: result.clone(),
                        abandon: Some(abandon),
                    },
                );
                result
            }
        };
        let _waiter = Waiter { service: self, id };
        let value = result.wait_for(Option::is_some).await.map_err(|_| UNAVAILABLE)?;
        value.clone().ok_or(UNAVAILABLE)
    }

    fn start(
        self: &Arc<Self>,
        name: String,
        payload: Value,
        epoch: i64,
        mut abandoned: watch::Receiver<()>,
    ) -> watch::Receiver<Option<Value>> {
        let (finish, result) = watch::channel(None);
        let routes = Arc::clone(&self.routes);
        tokio::spawn(async move {
            let outcome = tokio::select! {
                outcome = routes.execute(&name, &payload, epoch) => outcome,
                // The sender is only ever dropped, once nobody waits.
                _ = abandoned.changed() => Err(UNAVAILABLE),
            };
            finish.send_replace(Some(outcome.unwrap_or_else(failure)));
        });
        result
    }

    /// Time has passed since the work was done; a success must still hold.
    fn recheck(&self, verified: &Verified, result: Value) -> Value {
        let operation = verified.proof["operation"].as_str().unwrap_or_default();
        let epoch = verified.proof["coreEpoch"].as_i64().unwrap_or(0);
        let check = || {
            if self.routes.read_epoch()? != epoch {
                return Err(EPOCH_STALE);
            }
            if result.get("error").is_none() {
                self.routes.validate_acknowledgement(operation, &verified.payload, &result, epoch)?;
            }
            Ok(())
        };
        match check() {
            Ok(()) => result,
            Err(refusal) => failure(refusal),
        }
    }

    fn signed(&self, path: &str, request: &Value, request_digest: &str, result: Value) -> Response<Full<Bytes>> {
        let operation = request["operation"].as_str().unwrap_or_default();
        if validate_response(operation, &result).is_err() {
            return unsigned(UNAVAILABLE);
        }
        let status = status_of(result["error"]["code"].as_str());
        let body = result.to_string();
        let now = (self.limits.clock)();
        let proof = json!({
            "pluginInterface": 1, "direction": "plugin-to-core",
            "grantId": self.identity.grant_id, "manifestDigest": self.identity.manifest_digest,
            "requestId": request["requestId"], "issuedAtMs": now, "expiresAtMs": now + REPLY_LIFETIME_MS,
            "nonce": random_id(), "instanceId": self.identity.instance_id, "coreEpoch": request["coreEpoch"],
            "operation": operation, "status": status, "requestDigest": request_digest,
        });
        let signed = sign_reply(proof, path, body.as_bytes(), &self.key);
        match signed.ok().and_then(|signed| header::HeaderValue::from_str(&signed.header).ok()) {
            Some(envelope) => {
                let mut response = reply(status, body);
                response.headers_mut().insert(CONTROL_HEADER, envelope);
                response
            }
            None => unsigned(UNAVAILABLE),
        }
    }
}

/// Someone who waits for an operation. The last one to leave ends the work.
struct Waiter<'a, R: Routes> {
    service: &'a ControlService<R>,
    id: (i64, String),
}

impl<R: Routes> Drop for Waiter<'_, R> {
    fn drop(&mut self) {
        if let Some(operation) = self.service.operations().get_mut(&self.id) {
            operation.waiters -= 1;
            if operation.waiters == 0 {
                operation.abandon = None;
            }
        }
    }
}

#[cfg(test)]
mod tests;
