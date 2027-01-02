//! Bounded, provider-blind per-key side-reads triggered only after successful
//! (`2xx`) upstream responses when a hook decision supplies `afterSuccessRead`.
//!
//! No background polling loop runs while idle: every read is triggered by live
//! traffic, strictly capped to one in-flight read per key (and at most 8 across
//! the process), sent only to the same validated root origin with a transient
//! single `Bearer` header from the succeeded request (never logged, stored, or
//! emitted), bounded in time and response size, and aborted cleanly on shutdown
//! or when superseded by a client request carrying `supersedesSideRead`.

use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Bytes;
use hyper::header::{self, HeaderMap, HeaderValue};
use hyper::{Method, Request, StatusCode, Uri};
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::task::AbortHandle;

use super::{AnyBody, UpstreamClient, headers};
use crate::config::Upstream;
use crate::control_auth::random_id;
use crate::hooks::{AfterSuccessRead, SupersedesSideRead};
use crate::stream::{RawStream, StartHead};

const MAX_TRACKED_KEYS: usize = 2_048;
const MAX_CONCURRENT_READS: usize = 8;

struct InFlight {
    generation: u64,
    abort: AbortHandle,
}

#[derive(Default)]
struct Inner {
    closed: bool,
    next_generation: u64,
    due: HashMap<String, Instant>,
    due_order: VecDeque<String>,
    in_flight: HashMap<String, InFlight>,
    last_key_by_binding: HashMap<String, String>,
    binding_order: VecDeque<String>,
}

impl Inner {
    fn set_due(&mut self, key: &str, deadline: Instant) {
        if !self.due.contains_key(key) {
            while self.due.len() >= MAX_TRACKED_KEYS {
                let Some(oldest) = self.due_order.pop_front() else { break };
                self.due.remove(&oldest);
            }
            self.due_order.push_back(key.to_owned());
        }
        self.due.insert(key.to_owned(), deadline);
    }

    fn set_binding_key(&mut self, binding_id: &str, key: &str) {
        if !self.last_key_by_binding.contains_key(binding_id) {
            while self.last_key_by_binding.len() >= MAX_TRACKED_KEYS {
                let Some(oldest) = self.binding_order.pop_front() else { break };
                self.last_key_by_binding.remove(&oldest);
            }
            self.binding_order.push_back(binding_id.to_owned());
        }
        self.last_key_by_binding.insert(binding_id.to_owned(), key.to_owned());
    }
}

/// Extract a single valid `Bearer <token>` header from `headers`.
/// Returns `None` if absent, repeated, or malformed so credentials are never
/// guessed or combined.
pub fn extract_single_bearer(headers: &HeaderMap) -> Option<HeaderValue> {
    let mut iter = headers.get_all(header::AUTHORIZATION).iter();
    let first = iter.next()?;
    if iter.next().is_some() {
        return None;
    }
    let text = first.to_str().ok()?;
    let rest = text.get(..7).filter(|prefix| prefix.eq_ignore_ascii_case("bearer "))?;
    let token = &text[rest.len()..];
    if token.is_empty() || token.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return None;
    }
    let mut value = first.clone();
    value.set_sensitive(true);
    Some(value)
}

#[derive(Clone, Default)]
pub struct SideReadCoordinator {
    inner: Arc<Mutex<Inner>>,
}

struct InFlightGuard {
    inner: Arc<Mutex<Inner>>,
    key: String,
    generation: u64,
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        if inner.in_flight.get(&self.key).is_some_and(|entry| entry.generation == self.generation) {
            inner.in_flight.remove(&self.key);
        }
    }
}

impl SideReadCoordinator {
    pub fn close(&self) {
        let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        inner.closed = true;
        for (_, entry) in inner.in_flight.drain() {
            entry.abort.abort();
        }
        inner.due.clear();
        inner.due_order.clear();
        inner.last_key_by_binding.clear();
        inner.binding_order.clear();
    }

    /// Record that a normal `200` client response superseded any pending
    /// side-read for `sup.key`, cancelling an in-flight read and deferring the
    /// next refresh by `sup.interval_ms`.
    pub fn record_superseded(&self, binding_id: &str, sup: &SupersedesSideRead) {
        let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        if inner.closed {
            return;
        }
        inner.set_binding_key(binding_id, &sup.key);
        if let Some(entry) = inner.in_flight.remove(&sup.key) {
            entry.abort.abort();
        }
        let deadline = Instant::now() + Duration::from_millis(sup.interval_ms);
        inner.set_due(&sup.key, deadline);
    }

    /// Trigger at most one bounded side-read for `spec.key` when overdue.
    /// Never blocks the caller and never stores `auth_header` outside the
    /// single transient outbound HTTP request.
    pub fn maybe_trigger(
        &self,
        client: UpstreamClient,
        stream: RawStream,
        binding_id: String,
        upstream: Upstream,
        auth_header: HeaderValue,
        spec: AfterSuccessRead,
    ) {
        if !upstream.base_path.is_empty() {
            return;
        }
        let Ok(uri) = format!("{}{}", upstream.origin, spec.path).parse::<Uri>() else {
            return;
        };
        let Ok(host_header) = HeaderValue::from_str(upstream.host()) else {
            return;
        };
        let method = match spec.method.as_str() {
            "GET" => Method::GET,
            "POST" => Method::POST,
            _ => return,
        };

        let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        if inner.closed {
            return;
        }
        inner.set_binding_key(&binding_id, &spec.key);
        if inner.in_flight.contains_key(&spec.key) || inner.in_flight.len() >= MAX_CONCURRENT_READS {
            return;
        }
        let now = Instant::now();
        if let Some(&deadline) = inner.due.get(&spec.key)
            && now <= deadline
        {
            return;
        }

        inner.set_due(&spec.key, now + Duration::from_millis(spec.retry_ms));
        inner.next_generation = inner.next_generation.wrapping_add(1).max(1);
        let generation = inner.next_generation;
        let key = spec.key.clone();
        let shared = Arc::clone(&self.inner);

        let task = tokio::spawn(async move {
            let _guard = InFlightGuard { inner: Arc::clone(&shared), key: key.clone(), generation };

            let body_bytes = if method == Method::GET {
                Bytes::new()
            } else {
                Bytes::from(spec.body.into_bytes())
            };
            let body_len = body_bytes.len();
            let outgoing: AnyBody = Full::new(body_bytes).map_err(|never| match never {}).boxed_unsync();
            let mut req = Request::new(outgoing);
            *req.method_mut() = method.clone();
            *req.uri_mut() = uri;
            {
                let req_headers = req.headers_mut();
                req_headers.insert(header::HOST, host_header);
                req_headers.insert(header::AUTHORIZATION, auth_header);
                if method != Method::GET {
                    if let Some(ref ct) = spec.content_type
                        && let Ok(val) = HeaderValue::from_str(ct)
                    {
                        req_headers.insert(header::CONTENT_TYPE, val);
                    }
                    req_headers.insert(header::CONTENT_LENGTH, body_len.into());
                }
            }

            let timeout = Duration::from_millis(spec.timeout_ms);
            let fetched = tokio::time::timeout(timeout, async {
                let response = client.request(req).await.ok()?;
                if response.status() != StatusCode::OK {
                    return None;
                }
                let (parts, incoming) = response.into_parts();
                let resp_headers = headers::for_client(&parts.headers).ok()?;
                let collected = Limited::new(incoming, spec.max_bytes).collect().await.ok()?;
                let bytes = collected.to_bytes();
                if bytes.is_empty() || bytes.len() > spec.max_bytes {
                    return None;
                }
                Some((resp_headers, bytes))
            })
            .await
            .ok()
            .flatten();

            let Some((resp_headers, body_bytes)) = fetched else {
                return;
            };

            // Serialize freshness/cancellation verification with synchronous RawStream
            // publication under the coordinator lock so `record_superseded` and `close`
            // cannot win after validation while records are being emitted.
            Self::publish_if_current(
                &shared,
                &stream,
                &key,
                generation,
                &binding_id,
                method.as_str(),
                &spec.path,
                spec.interval_ms,
                &resp_headers,
                &body_bytes,
            );
        });

        inner.in_flight.insert(spec.key, InFlight { generation, abort: task.abort_handle() });
    }

    #[allow(clippy::too_many_arguments)]
    fn publish_if_current(
        shared: &Arc<Mutex<Inner>>,
        stream: &RawStream,
        key: &str,
        generation: u64,
        binding_id: &str,
        method: &str,
        path: &str,
        interval_ms: u64,
        resp_headers: &HeaderMap,
        body_bytes: &[u8],
    ) -> bool {
        let mut inner = shared.lock().unwrap_or_else(|p| p.into_inner());
        if inner.closed
            || inner.in_flight.get(key).is_none_or(|e| e.generation != generation)
            || inner.last_key_by_binding.get(binding_id).is_none_or(|k| k != key)
        {
            return false;
        }
        inner.set_due(key, Instant::now() + Duration::from_millis(interval_ms));
        let exchange = stream.begin_exchange(random_id(), binding_id.to_owned());
        let empty_headers = HeaderMap::new();
        exchange.emit_start(&StartHead {
            method,
            path,
            query: "",
            headers: &empty_headers,
            step: None,
            hook_changes: &[],
            before_headers: None,
            before_body: None,
        });
        exchange.emit_response_head(200, resp_headers);
        exchange.emit_response_piece(body_bytes);
        exchange.finish(true, Some(200), None);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_single_bearer_accepts_only_one_clean_token() {
        let mut h = HeaderMap::new();
        assert!(extract_single_bearer(&h).is_none());

        h.insert(header::AUTHORIZATION, HeaderValue::from_static("Bearer demo-token-123"));
        assert!(extract_single_bearer(&h).is_some());

        h.append(header::AUTHORIZATION, HeaderValue::from_static("Bearer second"));
        assert!(extract_single_bearer(&h).is_none());

        let mut basic = HeaderMap::new();
        basic.insert(header::AUTHORIZATION, HeaderValue::from_static("Basic abc"));
        assert!(extract_single_bearer(&basic).is_none());

        let mut spaced = HeaderMap::new();
        spaced.insert(header::AUTHORIZATION, HeaderValue::from_static("Bearer bad token"));
        assert!(extract_single_bearer(&spaced).is_none());
    }

    #[tokio::test]
    async fn publish_if_current_blocks_superseded_or_closed_reads() {
        let coord = SideReadCoordinator::default();
        let stream = RawStream::new();
        let resp_headers = HeaderMap::new();

        // Register a live generation for key "k1" on binding "b1".
        let gen1 = {
            let mut inner = coord.inner.lock().unwrap();
            inner.set_binding_key("b1", "k1");
            inner.next_generation = 1;
            let dummy = tokio::spawn(async {});
            inner.in_flight.insert("k1".into(), InFlight { generation: 1, abort: dummy.abort_handle() });
            1u64
        };

        // Superseding "k1" prevents the delayed generation from publishing.
        coord.record_superseded("b1", &SupersedesSideRead { key: "k1".into(), interval_ms: 60_000 });
        assert!(!SideReadCoordinator::publish_if_current(
            &coord.inner,
            &stream,
            "k1",
            gen1,
            "b1",
            "POST",
            "/v1internal:retrieveSummary",
            60_000,
            &resp_headers,
            b"{}",
        ));

        // Closing the coordinator also prevents any in-flight generation from publishing.
        let gen2 = {
            let mut inner = coord.inner.lock().unwrap();
            inner.set_binding_key("b1", "k2");
            inner.next_generation = 2;
            let dummy = tokio::spawn(async {});
            inner.in_flight.insert("k2".into(), InFlight { generation: 2, abort: dummy.abort_handle() });
            2u64
        };
        coord.close();
        assert!(!SideReadCoordinator::publish_if_current(
            &coord.inner,
            &stream,
            "k2",
            gen2,
            "b1",
            "POST",
            "/v1internal:retrieveSummary",
            60_000,
            &resp_headers,
            b"{}",
        ));

        stream.close();
        let raw = stream.reader(0, None).collect().await.unwrap().to_bytes();
        assert!(raw.is_empty(), "cancelled side-reads must emit zero RawStream records");
    }
}
