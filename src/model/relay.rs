//! Bodies on their way through. Every piece goes on the moment it arrives.

use http_body_util::BodyExt;
use hyper::body::{Body, Bytes, Frame, Incoming, SizeHint};
use serde_json::{Value, json};
use std::collections::VecDeque;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use tokio::sync::{mpsc, watch};

use super::AnyError;
use crate::clock::wall_ms;
use crate::control_state::Permit;
use crate::daemon::events::Events;
use crate::hooks::{ExchangeSlot, Hooks, ResponseAction, ResponseDecision, ResponsePieceQuestion, HookError};
use crate::log;
use crate::recorder_feed::RecorderExchange;
use crate::refusal::UNAVAILABLE;
use crate::stream::ExchangeStream;

const MAX_HOLD_BYTES: usize = 4 * 1024 * 1024;
const INSPECTED_CHANNEL_CAPACITY: usize = 8;

/// The rest of a request will never come.
#[derive(Debug)]
pub struct CallerLeft;

impl std::fmt::Display for CallerLeft {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the caller left while sending its request")
    }
}

impl std::error::Error for CallerLeft {}

/// A request that streams from the caller to the upstream byte for byte,
/// optionally replaying already-read leading chunks when an oversized body
/// bypasses a fail-open body hook.
pub struct Sent {
    prefix: VecDeque<Bytes>,
    body: Incoming,
    exchange: ExchangeStream,
    recorder: RecorderExchange,
    attempt: u32,
}

impl Sent {
    pub fn new(body: Incoming, exchange: ExchangeStream, recorder: RecorderExchange, attempt: u32) -> Self {
        Self { prefix: VecDeque::new(), body, exchange, recorder, attempt }
    }

    pub fn with_prefix(
        prefix: VecDeque<Bytes>,
        body: Incoming,
        exchange: ExchangeStream,
        recorder: RecorderExchange,
        attempt: u32,
    ) -> Self {
        Self { prefix, body, exchange, recorder, attempt }
    }
}

impl Body for Sent {
    type Data = Bytes;
    type Error = AnyError;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, AnyError>>> {
        if let Some(chunk) = self.prefix.pop_front() {
            self.exchange.emit_request_piece(&chunk);
            self.recorder.record_request_piece(self.attempt, &chunk);
            return Poll::Ready(Some(Ok(Frame::data(chunk))));
        }
        let frame = ready!(Pin::new(&mut self.body).poll_frame(cx)).transpose().map_err(|_| CallerLeft)?;
        if let Some(frame) = &frame
            && let Some(data) = frame.data_ref()
        {
            self.exchange.emit_request_piece(data);
            self.recorder.record_request_piece(self.attempt, data);
        }
        Poll::Ready(frame.map(Ok))
    }

    fn is_end_stream(&self) -> bool {
        self.prefix.is_empty() && self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        if self.prefix.is_empty() {
            return self.body.size_hint();
        }
        let extra: u64 = self.prefix.iter().map(|chunk| chunk.len() as u64).sum();
        let inner = self.body.size_hint();
        let mut hint = SizeHint::new();
        hint.set_lower(inner.lower().saturating_add(extra));
        if let Some(upper) = inner.upper() {
            hint.set_upper(upper.saturating_add(extra));
        }
        hint
    }
}

/// Merge opaque hook-supplied event metadata onto an event object without overwriting
/// any canonical proxy-owned field (`kind`, `lane`, `ts`, `agentId`, `sessionId`, etc.).
pub(super) fn merge_event_meta(
    mut event: Value,
    meta: Option<&serde_json::Map<String, Value>>,
) -> Value {
    if let (Some(obj), Some(extra)) = (event.as_object_mut(), meta) {
        for (k, v) in extra {
            obj.entry(k.clone()).or_insert_with(|| v.clone());
        }
    }
    event
}

fn emit_mid_stream_error(
    events: &Events,
    binding: &Value,
    binding_id: &str,
    trace_id: &str,
    status: u16,
    bytes_in: u64,
    event_meta: Option<&serde_json::Map<String, Value>>,
) {
    events.emit(merge_event_meta(
        json!({
            "kind": "proxy_error",
            "lane": "delivery",
            "agentId": binding["agentId"],
            "sessionId": binding["sessionId"],
            "bindingId": binding_id,
            "traceId": trace_id,
            "status": status,
            "errorKind": "network",
            "midStream": true,
            "streamCloseReason": "upstream_error",
            "bytesIn": bytes_in,
            "ts": wall_ms(),
        }),
        event_meta,
    ));
}

/// An answer on its way to the caller. Dropping it, because the caller went
/// away or the route or exchange ended, closes the connection to the upstream.
pub struct Relayed {
    body: Incoming,
    stopped: Pin<Box<dyn Future<Output = Option<String>> + Send>>,
    status: u16,
    attempt: u32,
    bytes_in: u64,
    events: Events,
    binding: Value,
    binding_id: String,
    trace_id: String,
    event_meta: Option<serde_json::Map<String, Value>>,
    exchange: ExchangeStream,
    recorder: RecorderExchange,
    _slot: ExchangeSlot,
    _permit: Permit,
}

async fn wait_stop(
    permit_stopped: impl Future<Output = ()> + Send,
    mut exchange_stop: watch::Receiver<Option<String>>,
) -> Option<String> {
    tokio::select! {
        () = permit_stopped => None,
        res = exchange_stop.wait_for(Option::is_some) => {
            res.ok().and_then(|val| val.clone()).or_else(|| Some("stopped_by_hook".into()))
        }
    }
}

impl Relayed {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        body: Incoming,
        permit: Permit,
        status: u16,
        attempt: u32,
        events: Events,
        binding: Value,
        trace_id: String,
        event_meta: Option<serde_json::Map<String, Value>>,
        exchange: ExchangeStream,
        recorder: RecorderExchange,
        exchange_stop: watch::Receiver<Option<String>>,
        slot: ExchangeSlot,
    ) -> Self {
        let binding_id = permit.binding_id().to_owned();
        let stopped = Box::pin(wait_stop(permit.stopped(), exchange_stop));
        Self {
            stopped,
            body,
            status,
            attempt,
            bytes_in: 0,
            events,
            binding,
            binding_id,
            trace_id,
            event_meta,
            exchange,
            recorder,
            _slot: slot,
            _permit: permit,
        }
    }
}

impl Drop for Relayed {
    fn drop(&mut self) {
        if self.body.is_end_stream() {
            self.exchange.finish(true, Some(self.status), None);
            self.recorder.finish(self.attempt, true, Some(self.status), None);
        } else {
            self.exchange.finish(false, Some(self.status), Some("caller_closed"));
            self.recorder.finish(self.attempt, false, Some(self.status), Some("caller_closed"));
        }
    }
}

impl Body for Relayed {
    type Data = Bytes;
    type Error = AnyError;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, AnyError>>> {
        if let Poll::Ready(hook_reason) = self.stopped.as_mut().poll(cx) {
            let reason = hook_reason.as_deref().unwrap_or("route_stopped");
            self.exchange.finish(false, Some(self.status), Some(reason));
            self.recorder.finish(self.attempt, false, Some(self.status), Some(reason));
            return Poll::Ready(Some(Err(UNAVAILABLE.into())));
        }
        loop {
            match ready!(Pin::new(&mut self.body).poll_frame(cx)) {
                Some(Ok(frame)) => {
                    let Some(data) = frame.data_ref() else {
                        continue;
                    };
                    self.bytes_in = self.bytes_in.saturating_add(data.len() as u64);
                    self.recorder.record_raw_response_piece(self.attempt, data);
                    self.exchange.emit_response_piece(data);
                    return Poll::Ready(Some(Ok(frame)));
                }
                // A broken stream ends as an error, so the caller never takes a part for the whole.
                Some(Err(error)) => {
                    emit_mid_stream_error(
                        &self.events,
                        &self.binding,
                        &self.binding_id,
                        &self.trace_id,
                        self.status,
                        self.bytes_in,
                        self.event_meta.as_ref(),
                    );
                    self.exchange.finish(false, Some(self.status), Some("upstream_error"));
                    self.recorder.finish(self.attempt, false, Some(self.status), Some("upstream_error"));
                    return Poll::Ready(Some(Err(error.into())));
                }
                None => {
                    self.exchange.finish(true, Some(self.status), None);
                    self.recorder.finish(self.attempt, true, Some(self.status), None);
                    return Poll::Ready(None);
                }
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        let ended = self.body.is_end_stream();
        if ended {
            self.exchange.finish(true, Some(self.status), None);
            self.recorder.finish(self.attempt, true, Some(self.status), None);
        }
        ended
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

/// Owned exchange metadata sent with each `stage: "piece"` response hook call.
pub struct ResponseContext {
    pub binding: Value,
    pub binding_id: String,
    pub exchange_id: String,
    pub method: String,
    pub path: String,
    pub query: String,
    pub status: u16,
    pub attempt: u32,
    pub trace_id: String,
    pub event_meta: Option<serde_json::Map<String, Value>>,
}

/// Streaming response body whose pieces pass through `plugin.proxy.evaluate_response`.
pub struct InspectedBody {
    rx: mpsc::Receiver<Result<Frame<Bytes>, AnyError>>,
    status: u16,
    attempt: u32,
    exchange: ExchangeStream,
    recorder: RecorderExchange,
    finished: bool,
}

enum PieceOutcome {
    Continue,
    Stop,
}

async fn send_error(tx: &mpsc::Sender<Result<Frame<Bytes>, AnyError>>, error: AnyError) {
    // A closed receiver means the caller disconnected; nothing left to deliver.
    let _ = tx.send(Err(error)).await;
}

async fn send_data(
    tx: &mpsc::Sender<Result<Frame<Bytes>, AnyError>>,
    data: Bytes,
    exchange: &ExchangeStream,
    recorder: &RecorderExchange,
    attempt: u32,
    status: u16,
) -> bool {
    exchange.emit_response_piece(&data);
    if tx.send(Ok(Frame::data(data))).await.is_err() {
        exchange.finish(false, Some(status), Some("caller_closed"));
        recorder.finish(attempt, false, Some(status), Some("caller_closed"));
        return false;
    }
    true
}

fn log_piece_error(exchange_id: &str, reason: Option<&str>) {
    let mut rec = json!({
        "event": "proxy.hook.error",
        "stage": "response_piece",
        "exchange_id": exchange_id,
    });
    if let Some(why) = reason {
        rec["reason"] = why.into();
    }
    log::record(rec);
}

#[allow(clippy::too_many_arguments)]
async fn handle_piece_decision(
    result: Result<ResponseDecision, HookError>,
    fail_closed: bool,
    data: Bytes,
    eof: bool,
    held: &mut Vec<u8>,
    tx: &mpsc::Sender<Result<Frame<Bytes>, AnyError>>,
    exchange: &ExchangeStream,
    recorder: &RecorderExchange,
    ctx: &ResponseContext,
) -> PieceOutcome {
    let decision = match result {
        Ok(decision) => decision,
        Err(_) => {
            if fail_closed {
                held.clear();
                log_piece_error(&ctx.exchange_id, None);
                exchange.finish(false, Some(ctx.status), Some("hook_failed"));
                recorder.finish(ctx.attempt, false, Some(ctx.status), Some("hook_failed"));
                send_error(tx, UNAVAILABLE.into()).await;
                return PieceOutcome::Stop;
            }
            log::record(json!({
                "event": "proxy.hook.fail_open",
                "stage": "response_piece",
                "exchange_id": ctx.exchange_id,
            }));
            ResponseDecision::default()
        }
    };

    match decision.action {
        ResponseAction::Pass => {
            if eof {
                if !held.is_empty()
                    && !send_data(tx, Bytes::from(std::mem::take(held)), exchange, recorder, ctx.attempt, ctx.status).await
                {
                    return PieceOutcome::Stop;
                }
                exchange.finish(true, Some(ctx.status), None);
                recorder.finish(ctx.attempt, true, Some(ctx.status), None);
                return PieceOutcome::Stop;
            }
            let out = if held.is_empty() {
                data
            } else {
                held.extend_from_slice(&data);
                Bytes::from(std::mem::take(held))
            };
            if send_data(tx, out, exchange, recorder, ctx.attempt, ctx.status).await {
                PieceOutcome::Continue
            } else {
                PieceOutcome::Stop
            }
        }
        ResponseAction::Hold => {
            if eof {
                held.clear();
                log_piece_error(&ctx.exchange_id, Some("hold_at_eof"));
                exchange.finish(false, Some(ctx.status), Some("hook_failed"));
                recorder.finish(ctx.attempt, false, Some(ctx.status), Some("hook_failed"));
                send_error(tx, UNAVAILABLE.into()).await;
                return PieceOutcome::Stop;
            }
            if held.len().checked_add(data.len()).is_none_or(|n| n > MAX_HOLD_BYTES) {
                held.clear();
                log_piece_error(&ctx.exchange_id, Some("hold_limit_exceeded"));
                exchange.finish(false, Some(ctx.status), Some("hold_limit_exceeded"));
                recorder.finish(ctx.attempt, false, Some(ctx.status), Some("hold_limit_exceeded"));
                send_error(tx, UNAVAILABLE.into()).await;
                return PieceOutcome::Stop;
            }
            held.extend_from_slice(&data);
            PieceOutcome::Continue
        }
        ResponseAction::Replace => {
            held.clear();
            log::record(json!({
                "event": "proxy.hook.modify",
                "stage": "response_piece",
                "exchange_id": ctx.exchange_id,
                "actor": decision.actor,
            }));
            recorder.record_response_hook_outcome(
                ctx.attempt,
                "piece",
                "modified",
                decision.actor.as_deref(),
                decision.reason.as_deref(),
                Some(ctx.status),
                decision.data.as_deref(),
            );
            if let Some(bytes) = decision.data
                && !bytes.is_empty()
                && !send_data(tx, Bytes::from(bytes), exchange, recorder, ctx.attempt, ctx.status).await
            {
                return PieceOutcome::Stop;
            }
            if eof {
                exchange.finish(true, Some(ctx.status), None);
                recorder.finish(ctx.attempt, true, Some(ctx.status), None);
                PieceOutcome::Stop
            } else {
                PieceOutcome::Continue
            }
        }
        ResponseAction::Stop => {
            held.clear();
            log::record(json!({
                "event": "proxy.hook.stop",
                "stage": "response_piece",
                "exchange_id": ctx.exchange_id,
                "actor": decision.actor,
            }));
            let reason = decision.reason.as_deref().unwrap_or("stopped_by_hook");
            recorder.record_response_hook_outcome(
                ctx.attempt,
                "piece",
                "stopped",
                decision.actor.as_deref(),
                Some(reason),
                Some(ctx.status),
                decision.data.as_deref(),
            );
            if let Some(bytes) = decision.data {
                if !bytes.is_empty()
                    && !send_data(tx, Bytes::from(bytes), exchange, recorder, ctx.attempt, ctx.status).await
                {
                    return PieceOutcome::Stop;
                }
                exchange.finish(false, Some(ctx.status), Some(reason));
                recorder.finish(ctx.attempt, false, Some(ctx.status), Some(reason));
            } else {
                exchange.finish(false, Some(ctx.status), Some(reason));
                recorder.finish(ctx.attempt, false, Some(ctx.status), Some(reason));
                send_error(tx, UNAVAILABLE.into()).await;
            }
            PieceOutcome::Stop
        }
    }
}

async fn wait_exchange_stop(rx: &mut watch::Receiver<Option<String>>) -> String {
    rx.wait_for(Option::is_some)
        .await
        .ok()
        .and_then(|val| val.clone())
        .unwrap_or_else(|| "stopped_by_hook".into())
}

#[allow(clippy::too_many_arguments)]
async fn pump_inspected(
    mut body: Incoming,
    tx: mpsc::Sender<Result<Frame<Bytes>, AnyError>>,
    permit: Permit,
    exchange: ExchangeStream,
    recorder: RecorderExchange,
    mut exchange_stop: watch::Receiver<Option<String>>,
    _slot: ExchangeSlot,
    hooks: Hooks,
    events: Events,
    ctx: ResponseContext,
) {
    let mut held: Vec<u8> = Vec::new();
    let mut seq: u64 = 0;
    let mut bytes_in: u64 = 0;

    loop {
        let next = tokio::select! {
            () = tx.closed() => {
                held.clear();
                exchange.finish(false, Some(ctx.status), Some("caller_closed"));
                recorder.finish(ctx.attempt, false, Some(ctx.status), Some("caller_closed"));
                return;
            }
            () = permit.stopped() => {
                held.clear();
                exchange.finish(false, Some(ctx.status), Some("route_stopped"));
                recorder.finish(ctx.attempt, false, Some(ctx.status), Some("route_stopped"));
                send_error(&tx, UNAVAILABLE.into()).await;
                return;
            }
            reason = wait_exchange_stop(&mut exchange_stop) => {
                held.clear();
                exchange.finish(false, Some(ctx.status), Some(&reason));
                recorder.finish(ctx.attempt, false, Some(ctx.status), Some(&reason));
                send_error(&tx, UNAVAILABLE.into()).await;
                return;
            }
            frame = body.frame() => frame,
        };

        let (data, eof) = match next {
            Some(Ok(frame)) => match frame.into_data() {
                Ok(bytes) => {
                    bytes_in = bytes_in.saturating_add(bytes.len() as u64);
                    // Stage 4: capture raw model bytes BEFORE `proxy.response` hooks run.
                    recorder.record_raw_response_piece(ctx.attempt, &bytes);
                    (bytes, false)
                }
                Err(_) => continue,
            },
            Some(Err(error)) => {
                held.clear();
                emit_mid_stream_error(
                    &events,
                    &ctx.binding,
                    &ctx.binding_id,
                    &ctx.trace_id,
                    ctx.status,
                    bytes_in,
                    ctx.event_meta.as_ref(),
                );
                exchange.finish(false, Some(ctx.status), Some("upstream_error"));
                recorder.finish(ctx.attempt, false, Some(ctx.status), Some("upstream_error"));
                send_error(&tx, error.into()).await;
                return;
            }
            None => (Bytes::new(), true),
        };

        seq = seq.saturating_add(1);
        let question = ResponsePieceQuestion {
            binding: &ctx.binding,
            binding_id: &ctx.binding_id,
            exchange_id: &ctx.exchange_id,
            method: &ctx.method,
            path: &ctx.path,
            query: &ctx.query,
            status: ctx.status,
            seq,
            data: &data,
            eof,
            held_bytes: held.len(),
            trace_id: &ctx.trace_id,
        };

        let result = tokio::select! {
            () = tx.closed() => {
                held.clear();
                exchange.finish(false, Some(ctx.status), Some("caller_closed"));
                recorder.finish(ctx.attempt, false, Some(ctx.status), Some("caller_closed"));
                return;
            }
            () = permit.stopped() => {
                held.clear();
                exchange.finish(false, Some(ctx.status), Some("route_stopped"));
                recorder.finish(ctx.attempt, false, Some(ctx.status), Some("route_stopped"));
                send_error(&tx, UNAVAILABLE.into()).await;
                return;
            }
            reason = wait_exchange_stop(&mut exchange_stop) => {
                held.clear();
                exchange.finish(false, Some(ctx.status), Some(&reason));
                recorder.finish(ctx.attempt, false, Some(ctx.status), Some(&reason));
                send_error(&tx, UNAVAILABLE.into()).await;
                return;
            }
            res = hooks.evaluate_response_piece(&question) => res,
        };

        match handle_piece_decision(
            result,
            hooks.should_fail_closed_response(),
            data,
            eof,
            &mut held,
            &tx,
            &exchange,
            &recorder,
            &ctx,
        )
        .await
        {
            PieceOutcome::Continue => {}
            PieceOutcome::Stop => return,
        }
    }
}

impl InspectedBody {
    #[allow(clippy::too_many_arguments)]
    pub fn spawn(
        body: Incoming,
        permit: Permit,
        exchange: ExchangeStream,
        recorder: RecorderExchange,
        exchange_stop: watch::Receiver<Option<String>>,
        slot: ExchangeSlot,
        hooks: Hooks,
        events: Events,
        ctx: ResponseContext,
    ) -> Self {
        let status = ctx.status;
        let attempt = ctx.attempt;
        let (tx, rx) = mpsc::channel(INSPECTED_CHANNEL_CAPACITY);
        tokio::spawn(pump_inspected(
            body,
            tx,
            permit,
            exchange.clone(),
            recorder.clone(),
            exchange_stop,
            slot,
            hooks,
            events,
            ctx,
        ));
        Self { rx, status, attempt, exchange, recorder, finished: false }
    }
}

impl Drop for InspectedBody {
    fn drop(&mut self) {
        if !self.finished {
            self.exchange.finish(false, Some(self.status), Some("caller_closed"));
            self.recorder.finish(self.attempt, false, Some(self.status), Some("caller_closed"));
        }
    }
}

impl Body for InspectedBody {
    type Data = Bytes;
    type Error = AnyError;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, AnyError>>> {
        let frame = ready!(self.rx.poll_recv(cx));
        match &frame {
            None | Some(Err(_)) => self.finished = true,
            Some(Ok(_)) => {}
        }
        Poll::Ready(frame)
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::default()
    }
}
