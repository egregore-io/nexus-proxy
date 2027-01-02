//! Generic pre-request hook client and active-exchange stop registry.
//!
//! The proxy knows nothing about which plugins are registered or why they
//! modify or stop a request. When connected to Nexus (`daemonEndpointPath`),
//! it asks Nexus to run the ordered `proxy.request` hook chain and carries out
//! the returned decision: leave unchanged, modify headers/upstream, stop with
//! a refusal, or retry once on a hook-declared status code. Any hook error,
//! timeout, or malformed reply fails closed so a request never leaves with
//! unintended headers.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use http_body_util::{BodyExt, Full};
use hyper::header::{self, HeaderMap, HeaderName, HeaderValue};
use hyper::{Response, StatusCode};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::watch;

use crate::config::Upstream;
use crate::control_auth::random_id;
use crate::daemon::{CallError, call, operator};
use crate::model::AnyBody;
use crate::refusal::{Outcome, PROTOCOL_INVALID};

const DEFAULT_HOOK_TIMEOUT: Duration = Duration::from_secs(20);
const MIN_HOOK_TIMEOUT_MS: u64 = 50;
const MAX_HOOK_TIMEOUT_MS: u64 = 60_000;
const MAX_STOP_BODY_BYTES: usize = 65_536;
pub const DEFAULT_REQUEST_HOOK_MAX_BODY_BYTES: usize = 8 * 1024 * 1024;
pub const HARD_CAP_REQUEST_HOOK_MAX_BODY_BYTES: usize = 16 * 1024 * 1024;

/// Why a hook call could not produce a usable decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookError {
    Call(CallError),
    Malformed,
}

impl From<CallError> for HookError {
    fn from(error: CallError) -> Self {
        Self::Call(error)
    }
}

/// Request facts passed to Nexus's `proxy.request` hook chain.
pub struct Question<'a> {
    pub binding: &'a Value,
    pub binding_id: &'a str,
    pub exchange_id: &'a str,
    pub method: &'a str,
    pub path: &'a str,
    pub query: &'a str,
    pub upstream_url: &'a str,
    pub upstream_host: &'a str,
    pub headers: &'a [(String, String)],
    pub trace_id: &'a str,
    pub retry_attempt: u32,
    pub upstream_status: Option<u16>,
    pub retry_token: Option<&'a str>,
    pub body_included: bool,
    pub body_base64: Option<&'a str>,
    pub content_encoding: Option<&'a str>,
    pub body_omitted_reason: Option<&'a str>,
}

/// Audit entry describing one plugin that modified or stopped a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookChange {
    pub plugin_id: String,
    pub action: String,
    pub reason: Option<String>,
    pub body_changed: bool,
    pub headers_changed: bool,
    pub upstream_changed: bool,
}

impl HookChange {
    pub fn to_json(&self) -> Value {
        let mut obj = json!({
            "pluginId": self.plugin_id,
            "action": self.action,
            "bodyChanged": self.body_changed,
            "headersChanged": self.headers_changed,
            "upstreamChanged": self.upstream_changed,
        });
        if let Some(ref reason) = self.reason {
            obj["reason"] = reason.clone().into();
        }
        obj
    }
}

/// Optional generic side-read directive executed by the proxy only after a `2xx`
/// upstream response when `key` is overdue (no idle background polling).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AfterSuccessRead {
    pub key: String,
    pub method: String,
    pub path: String,
    pub body: String,
    pub content_type: Option<String>,
    pub interval_ms: u64,
    pub retry_ms: u64,
    pub timeout_ms: u64,
    pub max_bytes: usize,
}

/// Optional directive noting that a `200` client response supersedes any pending
/// side-read for `key` and defers the next read by `interval_ms`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SupersedesSideRead {
    pub key: String,
    pub interval_ms: u64,
}

/// Validated generic decision returned by Nexus's `proxy.request` hook chain.
#[derive(Debug, Clone, Default)]
pub struct HookDecision {
    pub allow: bool,
    pub need_body: bool,
    pub status: Option<u16>,
    pub body: Option<Value>,
    pub reason: Option<String>,
    pub actor: Option<String>,
    pub headers_set: Vec<(String, String)>,
    pub headers_append: Vec<(String, String)>,
    pub headers_unset: Vec<String>,
    pub redact_headers: Vec<String>,
    pub redact_query_params: Vec<String>,
    pub upstream_override: Option<Upstream>,
    pub retry_on_statuses: Vec<u16>,
    pub retry_token: Option<String>,
    pub inspect_response: bool,
    pub request_fail_closed: Option<bool>,
    pub response_fail_closed: Option<bool>,
    pub request_include_body: Option<bool>,
    pub request_max_body_bytes: Option<usize>,
    pub replace_body: Option<Vec<u8>>,
    pub replace_content_encoding: Option<String>,
    pub clear_content_encoding: bool,
    pub hook_changes: Vec<HookChange>,
    pub step: Option<Value>,
    pub prompt_refs: Option<Value>,
    pub event_meta: Option<serde_json::Map<String, Value>>,
    pub retry_wait_ms: Option<u64>,
    pub after_success_read: Option<AfterSuccessRead>,
    pub supersedes_side_read: Option<SupersedesSideRead>,
    pub modified: bool,
}

impl HookDecision {
    pub fn passthrough() -> Self {
        Self { allow: true, ..Self::default() }
    }

    pub fn has_mutations(&self) -> bool {
        self.modified
            || self.replace_body.is_some()
            || !self.headers_set.is_empty()
            || !self.headers_append.is_empty()
            || !self.headers_unset.is_empty()
            || self.upstream_override.is_some()
    }

    /// Apply header removals, replacements, and comma-joined appends to `headers`.
    pub fn apply(&self, headers: &mut HeaderMap) -> Outcome<()> {
        let mut parsed_set = Vec::with_capacity(self.headers_set.len());
        for (name, value) in &self.headers_set {
            let key = HeaderName::try_from(name.as_str()).map_err(|_| PROTOCOL_INVALID)?;
            let mut val = HeaderValue::from_str(value).map_err(|_| PROTOCOL_INVALID)?;
            val.set_sensitive(true);
            parsed_set.push((key, val));
        }

        let mut parsed_append = Vec::with_capacity(self.headers_append.len());
        for (name, extra) in &self.headers_append {
            let key = HeaderName::try_from(name.as_str()).map_err(|_| PROTOCOL_INVALID)?;
            HeaderValue::from_str(extra).map_err(|_| PROTOCOL_INVALID)?;
            parsed_append.push((key, extra.as_str()));
        }

        for name in &self.headers_unset {
            if let Ok(key) = HeaderName::try_from(name.as_str()) {
                headers.remove(key);
            }
        }

        for (key, val) in parsed_set {
            headers.remove(&key);
            headers.insert(key, val);
        }

        for (key, extra) in parsed_append {
            let mut parts: Vec<String> = Vec::new();
            for existing in headers.get_all(&key).iter().filter_map(|v| v.to_str().ok()) {
                for token in existing.split(',').map(str::trim).filter(|t| !t.is_empty()) {
                    if !parts.iter().any(|p| p == token) {
                        parts.push(token.to_owned());
                    }
                }
            }
            for token in extra.split(',').map(str::trim).filter(|t| !t.is_empty()) {
                if !parts.iter().any(|p| p == token) {
                    parts.push(token.to_owned());
                }
            }
            if !parts.is_empty() {
                let mut joined = HeaderValue::from_str(&parts.join(",")).map_err(|_| PROTOCOL_INVALID)?;
                joined.set_sensitive(true);
                headers.remove(&key);
                headers.insert(key, joined);
            }
        }
        Ok(())
    }

    /// Build the HTTP refusal returned to the caller when `allow == false`.
    pub fn stop_response(&self) -> (u16, Response<AnyBody>) {
        build_stop_response(self.status, self.body.as_ref(), self.reason.as_deref())
    }
}

/// Build an HTTP JSON stop response shared by request and response-head hooks.
pub fn build_stop_response(
    status: Option<u16>,
    body: Option<&Value>,
    reason: Option<&str>,
) -> (u16, Response<AnyBody>) {
    let code = status.filter(|s| (400..=599).contains(s)).unwrap_or(403);
    let status_code = StatusCode::from_u16(code).unwrap_or(StatusCode::FORBIDDEN);
    let raw_body = match body {
        Some(value) => {
            let text = value.to_string();
            if text.len() <= MAX_STOP_BODY_BYTES {
                text
            } else {
                json!({"error": {"code": "proxy_stopped"}}).to_string()
            }
        }
        None => {
            let mut error = json!({"code": "proxy_stopped"});
            if let Some(reason) = reason {
                error["message"] = reason.into();
            }
            json!({"error": error}).to_string()
        }
    };
    let len = raw_body.len();
    let response_body = Full::new(hyper::body::Bytes::from(raw_body))
        .map_err(|never| match never {})
        .boxed_unsync();
    let mut response = Response::new(response_body);
    *response.status_mut() = status_code;
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
    headers.insert(header::CONTENT_LENGTH, len.into());
    headers.insert(header::CONNECTION, HeaderValue::from_static("close"));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    (code, response)
}

/// Action returned by Nexus's `proxy.response` hook chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ResponseAction {
    #[default]
    Pass,
    Hold,
    Replace,
    Stop,
}

/// Response head facts passed to Nexus's `proxy.response` hook chain.
pub struct ResponseHeadQuestion<'a> {
    pub binding: &'a Value,
    pub binding_id: &'a str,
    pub exchange_id: &'a str,
    pub method: &'a str,
    pub path: &'a str,
    pub query: &'a str,
    pub status: u16,
    pub headers: &'a [(String, String)],
    pub trace_id: &'a str,
}

/// Response byte piece passed to Nexus's `proxy.response` hook chain.
pub struct ResponsePieceQuestion<'a> {
    pub binding: &'a Value,
    pub binding_id: &'a str,
    pub exchange_id: &'a str,
    pub method: &'a str,
    pub path: &'a str,
    pub query: &'a str,
    pub status: u16,
    pub seq: u64,
    pub data: &'a [u8],
    pub eof: bool,
    pub held_bytes: usize,
    pub trace_id: &'a str,
}

/// Validated generic decision returned by `plugin.proxy.evaluate_response`.
#[derive(Debug, Clone, Default)]
pub struct ResponseDecision {
    pub action: ResponseAction,
    pub actor: Option<String>,
    pub status: Option<u16>,
    pub body: Option<Value>,
    pub reason: Option<String>,
    pub headers_set: Vec<(String, String)>,
    pub headers_unset: Vec<String>,
    pub data: Option<Vec<u8>>,
    pub response_fail_closed: Option<bool>,
    pub modified: bool,
}

impl ResponseDecision {
    pub fn has_header_mutations(&self) -> bool {
        self.modified || !self.headers_set.is_empty() || !self.headers_unset.is_empty()
    }

    /// Apply header removals and replacements for `stage: "head"`.
    pub fn apply_headers(&self, headers: &mut HeaderMap) -> Outcome<()> {
        let mut parsed_set = Vec::with_capacity(self.headers_set.len());
        for (name, value) in &self.headers_set {
            let key = HeaderName::try_from(name.as_str()).map_err(|_| PROTOCOL_INVALID)?;
            let val = HeaderValue::from_str(value).map_err(|_| PROTOCOL_INVALID)?;
            parsed_set.push((key, val));
        }

        for name in &self.headers_unset {
            if let Ok(key) = HeaderName::try_from(name.as_str()) {
                headers.remove(key);
            }
        }

        for (key, val) in parsed_set {
            headers.remove(&key);
            headers.insert(key, val);
        }
        Ok(())
    }

    /// Build the HTTP refusal returned to the caller on a `stage: "head"` stop.
    pub fn stop_response(&self) -> (u16, Response<AnyBody>) {
        build_stop_response(self.status, self.body.as_ref(), self.reason.as_deref())
    }
}

fn read_string_map(map: &serde_json::Map<String, Value>, key: &str, out: &mut Vec<(String, String)>) -> Result<(), HookError> {
    let Some(val) = map.get(key) else { return Ok(()) };
    if val.is_null() {
        return Ok(());
    }
    let Some(obj) = val.as_object() else { return Err(HookError::Malformed) };
    for (k, v) in obj {
        let Some(text) = v.as_str() else { return Err(HookError::Malformed) };
        out.push((k.clone(), text.to_owned()));
    }
    Ok(())
}

/// Strictly validate the JSON reply from `plugin.proxy.evaluate_request`.
pub fn parse_decision(value: Value) -> Result<HookDecision, HookError> {
    let Some(map) = value.as_object() else {
        return Err(HookError::Malformed);
    };
    let allow = match map.get("allow") {
        None => true,
        Some(Value::Bool(flag)) => *flag,
        Some(_) => return Err(HookError::Malformed),
    };
    let need_body = match map.get("needBody") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(flag)) => *flag,
        Some(_) => return Err(HookError::Malformed),
    };
    let status = match map.get("status") {
        None | Some(Value::Null) => None,
        Some(v) => {
            let code = v.as_u64().and_then(|n| u16::try_from(n).ok()).ok_or(HookError::Malformed)?;
            if !(400..=599).contains(&code) {
                return Err(HookError::Malformed);
            }
            Some(code)
        }
    };
    let body = match map.get("body") {
        None | Some(Value::Null) => None,
        Some(v) => Some(v.clone()),
    };
    let reason = match map.get("reason") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_owned())
        }
        Some(_) => return Err(HookError::Malformed),
    };
    let actor = match map.get("actor") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_owned())
        }
        Some(_) => return Err(HookError::Malformed),
    };

    let mut headers_set = Vec::new();
    read_string_map(map, "headers", &mut headers_set)?;
    read_string_map(map, "headersSet", &mut headers_set)?;

    let mut headers_append = Vec::new();
    read_string_map(map, "headersAppend", &mut headers_append)?;

    let mut headers_unset = Vec::new();
    if let Some(val) = map.get("headersUnset")
        && !val.is_null()
    {
        let Some(items) = val.as_array() else { return Err(HookError::Malformed) };
        for item in items {
            let Some(name) = item.as_str() else { return Err(HookError::Malformed) };
            headers_unset.push(name.to_owned());
        }
    }

    let upstream_val = map
        .get("upstreamOverride")
        .filter(|v| !v.is_null())
        .or_else(|| map.get("upstreamUrl").filter(|v| !v.is_null()));
    let upstream_override = match upstream_val {
        None => None,
        Some(v) => Some(Upstream::from_value(v).ok_or(HookError::Malformed)?),
    };

    let mut retry_on_statuses = Vec::new();
    if let Some(val) = map.get("retryOnStatuses")
        && !val.is_null()
    {
        let Some(items) = val.as_array() else { return Err(HookError::Malformed) };
        for item in items {
            let code = item.as_u64().and_then(|n| u16::try_from(n).ok()).ok_or(HookError::Malformed)?;
            if !(400..=599).contains(&code) {
                return Err(HookError::Malformed);
            }
            if !retry_on_statuses.contains(&code) {
                retry_on_statuses.push(code);
            }
        }
    }

    let mut redact_headers = Vec::new();
    if let Some(val) = map.get("redactHeaders")
        && !val.is_null()
    {
        let Some(items) = val.as_array() else { return Err(HookError::Malformed) };
        for item in items {
            let Some(name) = item.as_str() else { return Err(HookError::Malformed) };
            let lower = name.trim().to_ascii_lowercase();
            if !lower.is_empty() && !redact_headers.contains(&lower) {
                redact_headers.push(lower);
            }
        }
    }

    let mut redact_query_params = Vec::new();
    if let Some(val) = map.get("redactQueryParams")
        && !val.is_null()
    {
        let Some(items) = val.as_array() else { return Err(HookError::Malformed) };
        for item in items {
            let Some(name) = item.as_str() else { return Err(HookError::Malformed) };
            let lower = name.trim().to_ascii_lowercase();
            if !lower.is_empty() && !redact_query_params.contains(&lower) {
                redact_query_params.push(lower);
            }
        }
    }

    let request_fail_closed = match map.get("requestFailClosed") {
        None | Some(Value::Null) => None,
        Some(Value::Bool(flag)) => Some(*flag),
        Some(_) => return Err(HookError::Malformed),
    };

    let response_fail_closed = match map.get("responseFailClosed") {
        None | Some(Value::Null) => None,
        Some(Value::Bool(flag)) => Some(*flag),
        Some(_) => return Err(HookError::Malformed),
    };

    let retry_token = match map.get("retryToken") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => (!s.is_empty()).then(|| s.clone()),
        Some(_) => return Err(HookError::Malformed),
    };

    let inspect_response = match map.get("inspectResponse") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(flag)) => *flag,
        Some(_) => return Err(HookError::Malformed),
    };

    let request_include_body = match map.get("requestIncludeBody") {
        None | Some(Value::Null) => None,
        Some(Value::Bool(flag)) => Some(*flag),
        Some(_) => return Err(HookError::Malformed),
    };

    let request_max_body_bytes = match map.get("requestMaxBodyBytes") {
        None | Some(Value::Null) => None,
        Some(v) => {
            let n = v.as_u64().and_then(|raw| usize::try_from(raw).ok()).ok_or(HookError::Malformed)?;
            if n == 0 {
                return Err(HookError::Malformed);
            }
            Some(n.min(HARD_CAP_REQUEST_HOOK_MAX_BODY_BYTES))
        }
    };

    let replace_body = match map.get("replaceBodyBase64") {
        None | Some(Value::Null) => None,
        Some(Value::String(encoded)) => {
            let decoded = BASE64.decode(encoded).map_err(|_| HookError::Malformed)?;
            if decoded.len() > HARD_CAP_REQUEST_HOOK_MAX_BODY_BYTES {
                return Err(HookError::Malformed);
            }
            Some(decoded)
        }
        Some(_) => return Err(HookError::Malformed),
    };

    let replace_content_encoding = match map.get("replaceContentEncoding") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_owned())
        }
        Some(_) => return Err(HookError::Malformed),
    };

    let clear_content_encoding = match map.get("clearContentEncoding") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(flag)) => *flag,
        Some(_) => return Err(HookError::Malformed),
    };

    let mut hook_changes = Vec::new();
    if let Some(val) = map.get("hookChanges")
        && !val.is_null()
    {
        let Some(items) = val.as_array() else { return Err(HookError::Malformed) };
        for item in items {
            let Some(obj) = item.as_object() else { return Err(HookError::Malformed) };
            let plugin_id = obj
                .get("pluginId")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or(HookError::Malformed)?
                .to_owned();
            let action = obj
                .get("action")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| matches!(*s, "modified" | "stopped"))
                .ok_or(HookError::Malformed)?
                .to_owned();
            let change_reason = match obj.get("reason") {
                None | Some(Value::Null) => None,
                Some(Value::String(s)) => {
                    let trimmed = s.trim();
                    (!trimmed.is_empty()).then(|| trimmed.to_owned())
                }
                Some(_) => return Err(HookError::Malformed),
            };
            let body_changed = match obj.get("bodyChanged") {
                None | Some(Value::Null) => false,
                Some(Value::Bool(b)) => *b,
                Some(_) => return Err(HookError::Malformed),
            };
            let headers_changed = match obj.get("headersChanged") {
                None | Some(Value::Null) => false,
                Some(Value::Bool(b)) => *b,
                Some(_) => return Err(HookError::Malformed),
            };
            let upstream_changed = match obj.get("upstreamChanged") {
                None | Some(Value::Null) => false,
                Some(Value::Bool(b)) => *b,
                Some(_) => return Err(HookError::Malformed),
            };
            hook_changes.push(HookChange {
                plugin_id,
                action,
                reason: change_reason,
                body_changed,
                headers_changed,
                upstream_changed,
            });
        }
    }

    let step = match map.get("step") {
        None | Some(Value::Null) => None,
        Some(v) if v.is_object() => Some(v.clone()),
        Some(_) => return Err(HookError::Malformed),
    };

    let prompt_refs = match map.get("promptRefs") {
        None | Some(Value::Null) => None,
        Some(v) if v.is_array() => Some(v.clone()),
        Some(_) => return Err(HookError::Malformed),
    };

    let event_meta = parse_event_meta(map.get("eventMeta"))?;

    let retry_wait_ms = match map.get("retryWaitMs") {
        None | Some(Value::Null) => None,
        Some(v) => {
            let ms = v.as_u64().ok_or(HookError::Malformed)?;
            if ms > 600_000 {
                return Err(HookError::Malformed);
            }
            Some(ms)
        }
    };

    let after_success_read = parse_after_success_read(map.get("afterSuccessRead"))?;
    let supersedes_side_read = parse_supersedes_side_read(map.get("supersedesSideRead"))?;

    let modified = match map.get("modified") {
        None | Some(Value::Null) => {
            replace_body.is_some()
                || !headers_set.is_empty()
                || !headers_append.is_empty()
                || !headers_unset.is_empty()
                || upstream_override.is_some()
        }
        Some(Value::Bool(flag)) => *flag,
        Some(_) => return Err(HookError::Malformed),
    };

    Ok(HookDecision {
        allow,
        need_body,
        status,
        body,
        reason,
        actor,
        headers_set,
        headers_append,
        headers_unset,
        redact_headers,
        redact_query_params,
        upstream_override,
        retry_on_statuses,
        retry_token,
        inspect_response,
        request_fail_closed,
        response_fail_closed,
        request_include_body,
        request_max_body_bytes,
        replace_body,
        replace_content_encoding,
        clear_content_encoding,
        hook_changes,
        step,
        prompt_refs,
        event_meta,
        retry_wait_ms,
        after_success_read,
        supersedes_side_read,
        modified,
    })
}

fn clean_side_read_key(raw: Option<&Value>) -> Result<String, HookError> {
    let text = raw.and_then(Value::as_str).map(str::trim).ok_or(HookError::Malformed)?;
    if text.is_empty() || text.len() > 128 || text.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(HookError::Malformed);
    }
    Ok(text.to_owned())
}

fn parse_after_success_read(raw: Option<&Value>) -> Result<Option<AfterSuccessRead>, HookError> {
    let Some(val) = raw else { return Ok(None) };
    if val.is_null() {
        return Ok(None);
    }
    let Some(obj) = val.as_object() else { return Err(HookError::Malformed) };
    let key = clean_side_read_key(obj.get("key"))?;
    let method = match obj.get("method") {
        None | Some(Value::Null) => "POST".to_owned(),
        Some(Value::String(s)) if matches!(s.as_str(), "POST" | "GET") => s.clone(),
        Some(_) => return Err(HookError::Malformed),
    };
    let path = obj.get("path").and_then(Value::as_str).ok_or(HookError::Malformed)?;
    if !path.starts_with('/')
        || path.len() > 256
        || path.contains('\\')
        || path.contains('?')
        || path.contains('#')
        || path.bytes().any(|b| b <= 0x20 || b == 0x7f)
        || path.split('/').any(|seg| seg == "..")
    {
        return Err(HookError::Malformed);
    }
    let body = match obj.get("body") {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) if s.len() <= 4_096 => s.clone(),
        Some(_) => return Err(HookError::Malformed),
    };
    let content_type = match obj.get("contentType") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() || trimmed.len() > 128 || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
                return Err(HookError::Malformed);
            }
            Some(trimmed.to_owned())
        }
        Some(_) => return Err(HookError::Malformed),
    };
    let bounded_u64 = |field: &str, default: u64, min: u64, max: u64| -> Result<u64, HookError> {
        match obj.get(field) {
            None | Some(Value::Null) => Ok(default),
            Some(v) => {
                let n = v.as_u64().ok_or(HookError::Malformed)?;
                if n < min || n > max {
                    return Err(HookError::Malformed);
                }
                Ok(n)
            }
        }
    };
    let interval_ms = bounded_u64("intervalMs", 600_000, 1_000, 3_600_000)?;
    let retry_ms = bounded_u64("retryMs", 60_000, 1_000, 600_000)?;
    let timeout_ms = bounded_u64("timeoutMs", 10_000, 500, 30_000)?;
    let max_bytes = bounded_u64("maxBytes", 65_536, 1_024, 262_144)? as usize;
    Ok(Some(AfterSuccessRead {
        key,
        method,
        path: path.to_owned(),
        body,
        content_type,
        interval_ms,
        retry_ms,
        timeout_ms,
        max_bytes,
    }))
}

fn parse_supersedes_side_read(raw: Option<&Value>) -> Result<Option<SupersedesSideRead>, HookError> {
    let Some(val) = raw else { return Ok(None) };
    if val.is_null() {
        return Ok(None);
    }
    let Some(obj) = val.as_object() else { return Err(HookError::Malformed) };
    let key = clean_side_read_key(obj.get("key"))?;
    let interval_ms = match obj.get("intervalMs") {
        None | Some(Value::Null) => 600_000,
        Some(v) => {
            let n = v.as_u64().ok_or(HookError::Malformed)?;
            if !(1_000..=3_600_000).contains(&n) {
                return Err(HookError::Malformed);
            }
            n
        }
    };
    Ok(Some(SupersedesSideRead { key, interval_ms }))
}

fn parse_event_meta(raw: Option<&Value>) -> Result<Option<serde_json::Map<String, Value>>, HookError> {
    let Some(val) = raw else { return Ok(None) };
    if val.is_null() {
        return Ok(None);
    }
    let Some(obj) = val.as_object() else { return Err(HookError::Malformed) };
    if obj.len() > 16 {
        return Err(HookError::Malformed);
    }
    let mut out = serde_json::Map::with_capacity(obj.len());
    for (k, v) in obj {
        if k.is_empty() || k.len() > 64 || !k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-') {
            return Err(HookError::Malformed);
        }
        match v {
            Value::Null | Value::Bool(_) | Value::Number(_) => {
                out.insert(k.clone(), v.clone());
            }
            Value::String(s) if s.len() <= 256 => {
                out.insert(k.clone(), v.clone());
            }
            _ => return Err(HookError::Malformed),
        }
    }
    Ok((!out.is_empty()).then_some(out))
}

/// Strictly validate the JSON reply from `plugin.proxy.evaluate_response`.
pub fn parse_response_decision(value: Value) -> Result<ResponseDecision, HookError> {
    let Some(map) = value.as_object() else {
        return Err(HookError::Malformed);
    };
    let action = match map.get("action") {
        None | Some(Value::Null) => ResponseAction::Pass,
        Some(Value::String(s)) => match s.trim() {
            "pass" => ResponseAction::Pass,
            "hold" => ResponseAction::Hold,
            "replace" => ResponseAction::Replace,
            "stop" => ResponseAction::Stop,
            _ => return Err(HookError::Malformed),
        },
        Some(_) => return Err(HookError::Malformed),
    };
    let status = match map.get("status") {
        None | Some(Value::Null) => None,
        Some(v) => {
            let code = v.as_u64().and_then(|n| u16::try_from(n).ok()).ok_or(HookError::Malformed)?;
            if !(400..=599).contains(&code) {
                return Err(HookError::Malformed);
            }
            Some(code)
        }
    };
    let body = match map.get("body") {
        None | Some(Value::Null) => None,
        Some(v) => Some(v.clone()),
    };
    let reason = match map.get("reason") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_owned())
        }
        Some(_) => return Err(HookError::Malformed),
    };
    let actor = match map.get("actor") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_owned())
        }
        Some(_) => return Err(HookError::Malformed),
    };

    let mut headers_set = Vec::new();
    read_string_map(map, "headers", &mut headers_set)?;
    read_string_map(map, "headersSet", &mut headers_set)?;

    let mut headers_unset = Vec::new();
    if let Some(val) = map.get("headersUnset")
        && !val.is_null()
    {
        let Some(items) = val.as_array() else { return Err(HookError::Malformed) };
        for item in items {
            let Some(name) = item.as_str() else { return Err(HookError::Malformed) };
            headers_unset.push(name.to_owned());
        }
    }

    let data = match map.get("data") {
        None | Some(Value::Null) => None,
        Some(Value::String(encoded)) => Some(BASE64.decode(encoded).map_err(|_| HookError::Malformed)?),
        Some(_) => return Err(HookError::Malformed),
    };
    if action == ResponseAction::Replace && data.is_none() {
        return Err(HookError::Malformed);
    }

    let modified = match map.get("modified") {
        None | Some(Value::Null) => {
            action == ResponseAction::Replace || !headers_set.is_empty() || !headers_unset.is_empty()
        }
        Some(Value::Bool(flag)) => *flag,
        Some(_) => return Err(HookError::Malformed),
    };

    let response_fail_closed = match map.get("responseFailClosed") {
        None | Some(Value::Null) => None,
        Some(Value::Bool(flag)) => Some(*flag),
        Some(_) => return Err(HookError::Malformed),
    };

    Ok(ResponseDecision {
        action,
        actor,
        status,
        body,
        reason,
        headers_set,
        headers_unset,
        data,
        response_fail_closed,
        modified,
    })
}

/// Client for asking Nexus to run registered `proxy.request` hooks.
#[derive(Clone)]
pub struct Hooks {
    endpoint_file: Option<PathBuf>,
    plugin_token: String,
    timeout: Duration,
    request_fail_closed: Arc<AtomicBool>,
    response_fail_closed: Arc<AtomicBool>,
    request_include_body: Arc<AtomicBool>,
    request_max_body_bytes: Arc<AtomicUsize>,
}

impl Default for Hooks {
    fn default() -> Self {
        Self::new(None)
    }
}

fn parse_env_bool(var: &str, default_val: bool) -> bool {
    match std::env::var(var).ok().as_deref().map(str::trim) {
        Some("0") | Some("false") | Some("open") | Some("no") => false,
        Some("1") | Some("true") | Some("closed") | Some("yes") => true,
        _ => default_val,
    }
}

impl Hooks {
    pub fn new(endpoint_file: Option<PathBuf>) -> Self {
        let plugin_token = std::env::var("NEXUS_PLUGIN_DB_TOKEN").unwrap_or_default();
        let timeout = std::env::var("NEXUS_PROXY_HOOK_TIMEOUT_MS")
            .ok()
            .and_then(|raw| raw.trim().parse::<u64>().ok())
            .map(|ms| Duration::from_millis(ms.clamp(MIN_HOOK_TIMEOUT_MS, MAX_HOOK_TIMEOUT_MS)))
            .unwrap_or(DEFAULT_HOOK_TIMEOUT);
        let request_fail_closed = Arc::new(AtomicBool::new(parse_env_bool(
            "NEXUS_PROXY_REQUEST_HOOKS_FAIL_CLOSED",
            true,
        )));
        let response_fail_closed = Arc::new(AtomicBool::new(parse_env_bool(
            "NEXUS_PROXY_RESPONSE_HOOKS_FAIL_CLOSED",
            true,
        )));
        let request_include_body = Arc::new(AtomicBool::new(parse_env_bool(
            "NEXUS_PROXY_REQUEST_HOOKS_INCLUDE_BODY",
            false,
        )));
        let max_body = std::env::var("NEXUS_PROXY_REQUEST_HOOKS_MAX_BODY_BYTES")
            .ok()
            .and_then(|raw| raw.trim().parse::<usize>().ok())
            .filter(|&n| n > 0)
            .map(|n| n.min(HARD_CAP_REQUEST_HOOK_MAX_BODY_BYTES))
            .unwrap_or(DEFAULT_REQUEST_HOOK_MAX_BODY_BYTES);
        let request_max_body_bytes = Arc::new(AtomicUsize::new(max_body));
        Self {
            endpoint_file,
            plugin_token,
            timeout,
            request_fail_closed,
            response_fail_closed,
            request_include_body,
            request_max_body_bytes,
        }
    }

    /// True when at least one active `proxy.request` hook opted into inspecting the request body.
    pub fn should_include_request_body(&self) -> bool {
        self.request_include_body.load(Ordering::Relaxed)
    }

    /// Current byte ceiling for buffering request bodies for opting `proxy.request` hooks.
    pub fn request_max_body_bytes(&self) -> usize {
        self.request_max_body_bytes
            .load(Ordering::Relaxed)
            .clamp(1, HARD_CAP_REQUEST_HOOK_MAX_BODY_BYTES)
    }

    /// True when a core failure/timeout on `proxy.request` must refuse the request.
    /// Routes marked `failMode: "closed"` by core ALWAYS fail closed regardless of hook mode.
    pub fn should_fail_closed_request(&self, binding: &Value) -> bool {
        let route_fail_closed = binding
            .get("failMode")
            .and_then(Value::as_str)
            .is_some_and(|mode| mode.eq_ignore_ascii_case("closed"));
        route_fail_closed || self.request_fail_closed.load(Ordering::Relaxed)
    }

    /// True when a core failure/timeout on `proxy.response` must abort the answer.
    pub fn should_fail_closed_response(&self) -> bool {
        self.response_fail_closed.load(Ordering::Relaxed)
    }

    fn update_fail_policy(&self, request_closed: Option<bool>, response_closed: Option<bool>) {
        if let Some(flag) = request_closed {
            self.request_fail_closed.store(flag, Ordering::Relaxed);
        }
        if let Some(flag) = response_closed {
            self.response_fail_closed.store(flag, Ordering::Relaxed);
        }
    }

    fn update_request_body_policy(&self, include_body: Option<bool>, max_body_bytes: Option<usize>) {
        if let Some(flag) = include_body {
            self.request_include_body.store(flag, Ordering::Relaxed);
        }
        if let Some(limit) = max_body_bytes {
            self.request_max_body_bytes.store(
                limit.clamp(1, HARD_CAP_REQUEST_HOOK_MAX_BODY_BYTES),
                Ordering::Relaxed,
            );
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.endpoint_file.is_some()
    }

    pub async fn evaluate(&self, question: &Question<'_>) -> Result<HookDecision, HookError> {
        let Some(file) = self.endpoint_file.as_deref() else {
            return Ok(HookDecision::passthrough());
        };
        let field = |name: &str| question.binding[name].as_str().unwrap_or_default();
        let mut params = json!({
            "exchangeId": question.exchange_id,
            "bindingId": question.binding_id,
            "binding": question.binding,
            "agentId": field("agentId"),
            "sessionId": field("sessionId"),
            "harness": field("harness"),
            "method": question.method,
            "path": question.path,
            "query": question.query,
            "upstreamUrl": question.upstream_url,
            "upstreamHost": question.upstream_host,
            "headers": question.headers,
            "traceId": question.trace_id,
            "retryAttempt": question.retry_attempt,
            "upstreamStatus": question.upstream_status,
            "retryToken": question.retry_token,
            "bodyIncluded": question.body_included,
        });
        if let Some(encoded) = question.body_base64 {
            params["bodyBase64"] = encoded.into();
        }
        if let Some(encoding) = question.content_encoding {
            params["contentEncoding"] = encoding.into();
        }
        if let Some(reason) = question.body_omitted_reason {
            params["bodyOmittedReason"] = reason.into();
        }
        if !self.plugin_token.is_empty() {
            params["pluginToken"] = self.plugin_token.clone().into();
        }
        let raw = call(
            file,
            format!("hook_{}", random_id()),
            operator(),
            "plugin.proxy.evaluate_request",
            params,
            self.timeout,
        )
        .await?;
        let decision = parse_decision(raw)?;
        self.update_fail_policy(decision.request_fail_closed, decision.response_fail_closed);
        self.update_request_body_policy(decision.request_include_body, decision.request_max_body_bytes);
        Ok(decision)
    }

    pub async fn evaluate_response_head(
        &self,
        question: &ResponseHeadQuestion<'_>,
    ) -> Result<ResponseDecision, HookError> {
        let Some(file) = self.endpoint_file.as_deref() else {
            return Ok(ResponseDecision::default());
        };
        let field = |name: &str| question.binding[name].as_str().unwrap_or_default();
        let mut params = json!({
            "exchangeId": question.exchange_id,
            "bindingId": question.binding_id,
            "binding": question.binding,
            "agentId": field("agentId"),
            "sessionId": field("sessionId"),
            "harness": field("harness"),
            "stage": "head",
            "method": question.method,
            "path": question.path,
            "query": question.query,
            "status": question.status,
            "headers": question.headers,
            "traceId": question.trace_id,
        });
        if !self.plugin_token.is_empty() {
            params["pluginToken"] = self.plugin_token.clone().into();
        }
        let raw = call(
            file,
            format!("hook_{}", random_id()),
            operator(),
            "plugin.proxy.evaluate_response",
            params,
            self.timeout,
        )
        .await?;
        let decision = parse_response_decision(raw)?;
        self.update_fail_policy(None, decision.response_fail_closed);
        Ok(decision)
    }

    pub async fn evaluate_response_piece(
        &self,
        question: &ResponsePieceQuestion<'_>,
    ) -> Result<ResponseDecision, HookError> {
        let Some(file) = self.endpoint_file.as_deref() else {
            return Ok(ResponseDecision::default());
        };
        let field = |name: &str| question.binding[name].as_str().unwrap_or_default();
        let mut params = json!({
            "exchangeId": question.exchange_id,
            "bindingId": question.binding_id,
            "binding": question.binding,
            "agentId": field("agentId"),
            "sessionId": field("sessionId"),
            "harness": field("harness"),
            "stage": "piece",
            "method": question.method,
            "path": question.path,
            "query": question.query,
            "status": question.status,
            "seq": question.seq,
            "data": BASE64.encode(question.data),
            "eof": question.eof,
            "heldBytes": question.held_bytes,
            "traceId": question.trace_id,
        });
        if !self.plugin_token.is_empty() {
            params["pluginToken"] = self.plugin_token.clone().into();
        }
        let raw = call(
            file,
            format!("hook_{}", random_id()),
            operator(),
            "plugin.proxy.evaluate_response",
            params,
            self.timeout,
        )
        .await?;
        let decision = parse_response_decision(raw)?;
        self.update_fail_policy(None, decision.response_fail_closed);
        Ok(decision)
    }
}

/// Registry of currently active exchanges so a hook can stop an in-flight answer.
#[derive(Clone, Default)]
pub struct ActiveExchanges(Arc<Mutex<HashMap<String, watch::Sender<Option<String>>>>>);

/// Guard removing an exchange from [`ActiveExchanges`] when it finishes or drops.
pub struct ExchangeSlot {
    exchanges: ActiveExchanges,
    exchange_id: String,
}

impl Drop for ExchangeSlot {
    fn drop(&mut self) {
        self.exchanges
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&self.exchange_id);
    }
}

impl ActiveExchanges {
    pub fn register(&self, exchange_id: &str) -> (watch::Receiver<Option<String>>, ExchangeSlot) {
        let (tx, rx) = watch::channel(None);
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(exchange_id.to_owned(), tx);
        (rx, ExchangeSlot { exchanges: self.clone(), exchange_id: exchange_id.to_owned() })
    }

    pub fn stop(&self, exchange_id: &str, reason: Option<String>) -> bool {
        let sender = self
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(exchange_id)
            .cloned();
        match sender {
            Some(tx) => {
                tx.send_replace(Some(reason.unwrap_or_else(|| "stopped_by_hook".into())));
                true
            }
            None => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_decision_rejects_malformed_answers_and_unsafe_upstreams() {
        assert_eq!(parse_decision(json!("not-an-object")).unwrap_err(), HookError::Malformed);
        assert_eq!(parse_decision(json!({"allow": "yes"})).unwrap_err(), HookError::Malformed);
        assert_eq!(parse_decision(json!({"headersSet": {"x-a": 123}})).unwrap_err(), HookError::Malformed);
        assert_eq!(parse_decision(json!({"headersUnset": [123]})).unwrap_err(), HookError::Malformed);
        assert_eq!(
            parse_decision(json!({"upstreamOverride": "http://insecure.example"})).unwrap_err(),
            HookError::Malformed
        );
        assert_eq!(
            parse_decision(json!({"upstreamOverride": "https://user:pass@evil.example"})).unwrap_err(),
            HookError::Malformed
        );
        assert_eq!(parse_decision(json!({"retryOnStatuses": [200]})).unwrap_err(), HookError::Malformed);
        assert_eq!(parse_decision(json!({"status": 200})).unwrap_err(), HookError::Malformed);
        assert_eq!(parse_decision(json!({"inspectResponse": "yes"})).unwrap_err(), HookError::Malformed);
        assert_eq!(parse_decision(json!({"needBody": "yes"})).unwrap_err(), HookError::Malformed);
        assert_eq!(parse_decision(json!({"requestMaxBodyBytes": 0})).unwrap_err(), HookError::Malformed);
        assert_eq!(parse_decision(json!({"replaceBodyBase64": "!!!not-base64!!!"})).unwrap_err(), HookError::Malformed);
        assert_eq!(
            parse_decision(json!({"hookChanges": [{"pluginId": "p1", "action": "unknown"}]})).unwrap_err(),
            HookError::Malformed
        );
        assert!(!parse_decision(json!({})).unwrap().inspect_response);
        assert!(parse_decision(json!({"inspectResponse": true})).unwrap().inspect_response);
        let with_body = parse_decision(json!({
            "allow": true,
            "requestIncludeBody": true,
            "requestMaxBodyBytes": 1024,
            "replaceBodyBase64": BASE64.encode(b"updated-body"),
            "clearContentEncoding": true,
            "hookChanges": [{
                "pluginId": "body-editor",
                "action": "modified",
                "reason": "redacted",
                "bodyChanged": true,
                "headersChanged": false,
                "upstreamChanged": false
            }],
            "step": {"stepNumber": 1000000001, "stepId": "st_1"}
        }))
        .unwrap();
        assert_eq!(with_body.replace_body.as_deref(), Some(b"updated-body".as_slice()));
        assert!(with_body.clear_content_encoding);
        assert_eq!(with_body.request_include_body, Some(true));
        assert_eq!(with_body.request_max_body_bytes, Some(1024));
        assert_eq!(with_body.hook_changes.len(), 1);
        assert_eq!(with_body.hook_changes[0].plugin_id, "body-editor");
        assert!(with_body.hook_changes[0].body_changed);
        assert_eq!(with_body.step.as_ref().unwrap()["stepNumber"], 1000000001);
    }

    #[test]
    fn parse_response_decision_validates_actions_payloads_and_statuses() {
        let pass = parse_response_decision(json!({})).unwrap();
        assert_eq!(pass.action, ResponseAction::Pass);
        assert!(pass.data.is_none());
        assert!(!pass.modified);

        let hold = parse_response_decision(json!({"action": "hold", "actor": "inspector"})).unwrap();
        assert_eq!(hold.action, ResponseAction::Hold);
        assert_eq!(hold.actor.as_deref(), Some("inspector"));

        let replaced = parse_response_decision(json!({
            "action": "replace",
            "data": BASE64.encode(b"new-bytes"),
        }))
        .unwrap();
        assert_eq!(replaced.action, ResponseAction::Replace);
        assert_eq!(replaced.data.as_deref(), Some(b"new-bytes".as_slice()));
        assert!(replaced.modified);

        let stopped = parse_response_decision(json!({
            "action": "stop",
            "status": 403,
            "reason": "blocked",
            "data": BASE64.encode(b"stop-frame"),
        }))
        .unwrap();
        assert_eq!(stopped.action, ResponseAction::Stop);
        assert_eq!(stopped.status, Some(403));
        assert_eq!(stopped.reason.as_deref(), Some("blocked"));
        assert_eq!(stopped.data.as_deref(), Some(b"stop-frame".as_slice()));

        assert_eq!(parse_response_decision(json!("bad")).unwrap_err(), HookError::Malformed);
        assert_eq!(parse_response_decision(json!({"action": "drop"})).unwrap_err(), HookError::Malformed);
        assert_eq!(parse_response_decision(json!({"action": 1})).unwrap_err(), HookError::Malformed);
        assert_eq!(parse_response_decision(json!({"action": "replace"})).unwrap_err(), HookError::Malformed);
        assert_eq!(parse_response_decision(json!({"action": "replace", "data": "%%%bad%%%"})).unwrap_err(), HookError::Malformed);
        assert_eq!(parse_response_decision(json!({"action": "stop", "data": 42})).unwrap_err(), HookError::Malformed);
        assert_eq!(parse_response_decision(json!({"status": 200})).unwrap_err(), HookError::Malformed);
        assert_eq!(parse_response_decision(json!({"headersSet": {"x-a": 1}})).unwrap_err(), HookError::Malformed);
        assert_eq!(parse_response_decision(json!({"headersUnset": [1]})).unwrap_err(), HookError::Malformed);
    }

    #[test]
    fn apply_strips_sets_and_appends_headers_cleanly() {
        let decision = parse_decision(json!({
            "allow": true,
            "headersUnset": ["x-old-key"],
            "headersSet": {"authorization": "Bearer fake-token-123"},
            "headersAppend": {"x-features": "feat-b, feat-a"},
            "upstreamOverride": "https://api.example.test/v2",
            "retryOnStatuses": [401],
            "retryToken": "tok-1"
        }))
        .unwrap();

        let mut headers = HeaderMap::new();
        headers.insert(HeaderName::from_static("x-old-key"), HeaderValue::from_static("host-secret"));
        headers.insert(HeaderName::from_static("authorization"), HeaderValue::from_static("Bearer host-old"));
        headers.insert(HeaderName::from_static("x-features"), HeaderValue::from_static("feat-a"));

        decision.apply(&mut headers).unwrap();
        assert!(headers.get("x-old-key").is_none());
        assert_eq!(headers.get("authorization").unwrap(), "Bearer fake-token-123");
        assert!(headers.get("authorization").unwrap().is_sensitive());
        assert_eq!(headers.get("x-features").unwrap(), "feat-a,feat-b");
        assert_eq!(decision.upstream_override.unwrap().origin, "https://api.example.test");
        assert_eq!(decision.retry_on_statuses, vec![401]);
        assert_eq!(decision.retry_token.as_deref(), Some("tok-1"));
    }

    #[test]
    fn parse_decision_validates_event_meta_and_retry_wait_ms() {
        let decision = parse_decision(json!({
            "allow": true,
            "eventMeta": {"loginRef": "ref_1", "loginHandle": "handle_a", "flag": true, "n": 2},
            "retryWaitMs": 1500
        }))
        .unwrap();
        let meta = decision.event_meta.expect("eventMeta parsed");
        assert_eq!(meta.get("loginRef").and_then(Value::as_str), Some("ref_1"));
        assert_eq!(decision.retry_wait_ms, Some(1500));

        assert_eq!(
            parse_decision(json!({"allow": true, "eventMeta": {"nested": {"a": 1}}})).unwrap_err(),
            HookError::Malformed
        );
        assert_eq!(
            parse_decision(json!({"allow": true, "eventMeta": ["bad"]})).unwrap_err(),
            HookError::Malformed
        );
        assert_eq!(
            parse_decision(json!({"allow": true, "retryWaitMs": 600_001})).unwrap_err(),
            HookError::Malformed
        );
    }

    #[test]
    fn parse_decision_validates_side_read_directives() {
        let decision = parse_decision(json!({
            "allow": true,
            "afterSuccessRead": {
                "key": "grp_alpha",
                "method": "POST",
                "path": "/v1internal:retrieveSummary",
                "body": "{}",
                "contentType": "application/json",
                "intervalMs": 600_000,
                "retryMs": 60_000,
                "timeoutMs": 10_000,
                "maxBytes": 65_536
            },
            "supersedesSideRead": {
                "key": "grp_alpha",
                "intervalMs": 600_000
            }
        }))
        .unwrap();
        let after = decision.after_success_read.expect("afterSuccessRead parsed");
        assert_eq!(after.key, "grp_alpha");
        assert_eq!(after.path, "/v1internal:retrieveSummary");
        assert_eq!(after.interval_ms, 600_000);
        let sup = decision.supersedes_side_read.expect("supersedesSideRead parsed");
        assert_eq!(sup.key, "grp_alpha");

        for bad in [
            json!({"allow": true, "afterSuccessRead": {"key": "", "path": "/ok"}}),
            json!({"allow": true, "afterSuccessRead": {"key": "k", "path": "no-slash"}}),
            json!({"allow": true, "afterSuccessRead": {"key": "k", "path": "/../escape"}}),
            json!({"allow": true, "afterSuccessRead": {"key": "k", "path": "/ok?q=1"}}),
            json!({"allow": true, "afterSuccessRead": {"key": "k", "path": "/ok", "method": "DELETE"}}),
            json!({"allow": true, "supersedesSideRead": {"key": "k", "intervalMs": 10}}),
        ] {
            assert_eq!(parse_decision(bad).unwrap_err(), HookError::Malformed);
        }
    }
}
