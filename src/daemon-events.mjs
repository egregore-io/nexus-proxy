import { appendFileSync, existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { createConnection } from "node:net";
import { hostname } from "node:os";
import { isAbsolute, join } from "node:path";

const DIAGNOSTIC_RATE_LIMIT_MS = 10_000;

function resolveSpoolDir() {
  const home = process.env.NEXUS_HOME?.trim();
  if (!home || !isAbsolute(home)) return null;
  return join(home, "logs");
}

function createDiagnosticEmitter() {
  const lastLogged = new Map();
  return function emitProxyDiagnostic(event, summary, error, data = undefined) {
    const nowMs = Date.now();
    const prev = lastLogged.get(event) ?? 0;
    if (nowMs - prev < DIAGNOSTIC_RATE_LIMIT_MS) return;
    lastLogged.set(event, nowMs);
    const errMsg = error instanceof Error ? error.message : String(error ?? "unknown error");
    process.stderr.write(`[nexus-proxy] ${event}: ${summary} (${errMsg})\n`);
    const spoolDir = resolveSpoolDir();
    if (!spoolDir) return;
    const record = {
      v: 1,
      ts_ms: nowMs,
      ts: new Date(nowMs).toISOString(),
      level: "warn",
      component: "proxy",
      event,
      summary,
      outcome: "fail",
      node: process.env.NEXUS_NODE_ID ?? hostname(),
      error: {
        kind: error instanceof Error ? error.name : "Error",
        message: errMsg.slice(0, 500),
      },
      ...(data ? { data } : {}),
    };
    try {
      mkdirSync(spoolDir, { recursive: true, mode: 0o700 });
      appendFileSync(join(spoolDir, "spool-proxy.jsonl"), `${JSON.stringify(record)}\n`, { mode: 0o600 });
    } catch {
      // Already written to stderr above.
    }
  };
}

const PROTOCOL_VERSION = 1;
const MAX_FRAME_BYTES = 16 * 1024 * 1024;
const DEFAULT_MAX_QUEUE_SIZE = 512;
const DEFAULT_RETRY_MS = 250;
const MAX_RETRY_MS = 5_000;

/** Durable priority lanes drained in strict order: recording (0) > delivery (1) > analytics (2). */
export const EVENT_LANES = Object.freeze(["recording", "delivery", "analytics"]);
const LANE_RANK = Object.freeze({ recording: 0, delivery: 1, analytics: 2, preview: 3 });
const DEFAULT_MAX_PREVIEW_QUEUE_SIZE = 32;
const MAX_COALESCED_PREVIEW_BYTES = 48 * 1024;

export const PROXY_DAEMON_CALLER = Object.freeze({
  name: "nexus-proxy",
  project: "default",
  sessionId: "local-operator",
  runtimeId: "local-operator",
  kind: "human",
  locality: "local",
  access: "local-operator",
  tier: "admin",
});

export function laneForEvent(event) {
  const explicit = typeof event?.lane === "string" ? event.lane.trim() : "";
  if (explicit === "recording" || explicit === "delivery" || explicit === "analytics" || explicit === "preview") {
    return explicit;
  }
  const kind = typeof event?.kind === "string" ? event.kind : "";
  if (kind === "text_preview" || kind === "text_preview_clear") return "preview";
  if (kind === "recording" || kind.startsWith("pact_")) return "recording";
  if (kind === "input_seen" || kind === "proxy_error" || kind === "rate_limit_wait") return "delivery";
  return "analytics";
}

/** Encode a single 4-byte big-endian u32 length-prefixed DaemonIpcRequest frame. */
export function encodeDaemonIpcFrame(request) {
  const body = Buffer.from(JSON.stringify(request), "utf8");
  if (body.length === 0 || body.length > MAX_FRAME_BYTES) {
    throw new RangeError("DaemonIpcRequest frame exceeds 16 MiB limit");
  }
  const header = Buffer.allocUnsafe(4);
  header.writeUInt32BE(body.length, 0);
  return Buffer.concat([header, body]);
}

function readDaemonEndpoint(endpointPath) {
  const raw = readFileSync(endpointPath, "utf8");
  const parsed = JSON.parse(raw);
  if (!parsed || typeof parsed !== "object" || parsed.version !== PROTOCOL_VERSION
      || typeof parsed.path !== "string" || !isAbsolute(parsed.path) || parsed.path.length > 4096
      || typeof parsed.token !== "string" || !parsed.token.trim()) {
    throw new TypeError("invalid daemon-ipc-endpoint.json");
  }
  return { socketPath: parsed.path, token: parsed.token };
}

function sendFrameOnce(socketPath, frame, timeoutMs) {
  return new Promise((resolve, reject) => {
    let settled = false;
    const finish = err => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (err) reject(err);
      else resolve();
    };
    const socket = createConnection({ path: socketPath });
    const timer = setTimeout(() => {
      socket.destroy();
      finish(new Error("daemon ipc timeout"));
    }, timeoutMs);
    timer.unref?.();
    socket.once("error", err => { socket.destroy(); finish(err); });
    socket.once("connect", () => {
      socket.end(frame, () => finish(null));
    });
  });
}

/**
 * Bounded, priority-laned local event queue & background drainer from `nexus-proxy`
 * to `nexus-daemon`.
 *
 * - Fire-and-forget on the model hot path: `enqueue(event)` never awaits I/O.
 * - Priority drain order: `recording` > `delivery` > `analytics`.
 * - Backpressure drops/evicts lowest lanes first (`analytics`, then `delivery` only if
 *   `recording` needs space) and NEVER drops `recording`.
 * - Survives daemon restarts: optionally persists pending events to `queuePath` and
 *   re-reads `daemon-ipc-endpoint.json` on each drain attempt with bounded backoff.
 */
export function createDaemonEventForwarder({
  endpointPath,
  socketPath,
  token,
  queuePath,
  maxQueueSize = DEFAULT_MAX_QUEUE_SIZE,
  maxPreviewQueueSize = DEFAULT_MAX_PREVIEW_QUEUE_SIZE,
  timeoutMs = 1500,
  retryMs = DEFAULT_RETRY_MS,
  autoStart = true,
  sendFrame = sendFrameOnce,
  pluginToken = (process.env.NEXUS_PLUGIN_DB_TOKEN || "").trim(),
} = {}) {
  const hasEndpoint = endpointPath !== undefined;
  const hasDirect = socketPath !== undefined || token !== undefined;
  if (hasEndpoint) {
    if (typeof endpointPath !== "string" || !isAbsolute(endpointPath) || endpointPath.length > 4096) {
      throw new TypeError("daemonEndpointPath must be an absolute path");
    }
  } else if (hasDirect) {
    if (typeof socketPath !== "string" || !isAbsolute(socketPath) || socketPath.length > 4096) {
      throw new TypeError("socketPath must be an absolute path");
    }
    if (typeof token !== "string" || !token.trim()) {
      throw new TypeError("token must be a non-empty string");
    }
  } else {
    throw new TypeError("createDaemonEventForwarder requires endpointPath or socketPath + token");
  }
  if (!Number.isSafeInteger(maxQueueSize) || maxQueueSize < 1) {
    throw new TypeError("maxQueueSize must be a positive integer");
  }
  if (!Number.isSafeInteger(maxPreviewQueueSize) || maxPreviewQueueSize < 1) {
    throw new TypeError("maxPreviewQueueSize must be a positive integer");
  }

  const lanes = { recording: [], delivery: [], analytics: [], preview: [] };
  const stats = {
    enqueued: 0,
    delivered: 0,
    dropped: { recording: 0, delivery: 0, analytics: 0, preview: 0 },
  };
  const emitDiagnostic = createDiagnosticEmitter();
  let seq = 0;
  let draining = false;
  let closed = false;
  let retryTimer = null;
  let backoffMs = retryMs;

  const durableSize = () => lanes.recording.length + lanes.delivery.length + lanes.analytics.length;
  const totalSize = () => durableSize() + lanes.preview.length;

  function persistQueue() {
    if (!queuePath) return;
    try {
      const lines = [];
      for (const lane of EVENT_LANES) {
        for (const item of lanes[lane]) lines.push(JSON.stringify({ lane, event: item }));
      }
      const tmp = `${queuePath}.tmp`;
      writeFileSync(tmp, lines.length ? lines.join("\n") + "\n" : "", { mode: 0o600 });
      renameSync(tmp, queuePath);
    } catch (error) {
      // Persistence failure never breaks model forwarding, but is always logged.
      emitDiagnostic("proxy.queue.persist_error", "failed to persist proxy event queue", error, {
        queue_path: queuePath,
        pending: totalSize(),
      });
    }
  }

  function restoreQueue() {
    if (!queuePath || !existsSync(queuePath)) return;
    try {
      const lines = readFileSync(queuePath, "utf8").split("\n").filter(Boolean);
      for (const line of lines) {
        const parsed = JSON.parse(line);
        if (parsed && typeof parsed.event === "object" && EVENT_LANES.includes(parsed.lane)) {
          lanes[parsed.lane].push(parsed.event);
        }
      }
    } catch (error) {
      // Corrupt spool file is ignored safely, with a structured warning.
      emitDiagnostic("proxy.queue.restore_error", "failed to restore proxy event queue", error, {
        queue_path: queuePath,
      });
    }
  }

  function evictForIncoming(incomingLane) {
    if (durableSize() < maxQueueSize) return true;
    // Never drop recording; always shed lowest priority lanes first.
    if (incomingLane === "analytics") {
      stats.dropped.analytics += 1;
      return false;
    }
    if (lanes.analytics.length > 0) {
      lanes.analytics.shift();
      stats.dropped.analytics += 1;
      return true;
    }
    if (incomingLane === "recording" && lanes.delivery.length > 0) {
      lanes.delivery.shift();
      stats.dropped.delivery += 1;
      return true;
    }
    if (incomingLane === "delivery") {
      // Delivery queue full and no analytics left: drop oldest delivery to keep latest signal.
      if (lanes.delivery.length > 0) {
        lanes.delivery.shift();
        stats.dropped.delivery += 1;
        return true;
      }
      stats.dropped.delivery += 1;
      return false;
    }
    // incomingLane === "recording" and every slot is already recording: allow bounded overflow
    // rather than ever dropping a recording event.
    return true;
  }

  function enqueuePreview(event) {
    // Ephemeral preview lane: strictly in-memory, coalesced per (sessionId, previewId) up to
    // MAX_COALESCED_PREVIEW_BYTES, never persisted to disk, and never allowed to evict durable lanes.
    if (event.kind === "text_preview" && typeof event.previewId === "string") {
      const incomingDelta = typeof event.delta === "string" ? event.delta : "";
      for (let i = lanes.preview.length - 1; i >= 0; i -= 1) {
        const prev = lanes.preview[i];
        if (prev.sessionId !== event.sessionId || prev.previewId !== event.previewId) continue;
        if (prev.kind === "text_preview" && !prev.done) {
          const prevDelta = typeof prev.delta === "string" ? prev.delta : "";
          if (Buffer.byteLength(prevDelta, "utf8") + Buffer.byteLength(incomingDelta, "utf8") <= MAX_COALESCED_PREVIEW_BYTES) {
            lanes.preview[i] = {
              ...prev,
              seq: event.seq,
              delta: `${prevDelta}${incomingDelta}`,
              done: Boolean(event.done),
              ts: event.ts ?? prev.ts,
            };
            stats.enqueued += 1;
            return;
          }
        }
        break;
      }
    }
    if (lanes.preview.length >= maxPreviewQueueSize) {
      const dropIdx = lanes.preview.findIndex(item => item.kind === "text_preview");
      lanes.preview.splice(dropIdx >= 0 ? dropIdx : 0, 1);
      stats.dropped.preview += 1;
    }
    lanes.preview.push(event);
    stats.enqueued += 1;
  }

  function peekNext() {
    for (const lane of EVENT_LANES) {
      if (lanes[lane].length > 0) return { lane, event: lanes[lane][0] };
    }
    if (lanes.preview.length > 0) return { lane: "preview", event: lanes.preview[0] };
    return null;
  }

  function scheduleDrain(delayMs = 0) {
    if (closed || draining || retryTimer || totalSize() === 0) return;
    if (delayMs <= 0) {
      queueMicrotask(() => { void drainLoop(); });
      return;
    }
    retryTimer = setTimeout(() => {
      retryTimer = null;
      void drainLoop();
    }, delayMs);
    retryTimer.unref?.();
  }

  async function drainLoop() {
    if (draining || closed) return;
    draining = true;
    try {
      while (!closed) {
        const next = peekNext();
        if (!next) {
          backoffMs = retryMs;
          return;
        }
        const isPreview = next.lane === "preview";
        if (isPreview) {
          // Shift preview BEFORE awaiting IPC so newly arriving deltas only coalesce with unsent
          // queued previews and an IPC failure drops the in-flight frame cleanly without looping.
          lanes.preview.shift();
        }
        try {
          const target = hasEndpoint ? readDaemonEndpoint(endpointPath) : { socketPath, token };
          seq += 1;
          const traceId = typeof next.event?.traceId === "string" && next.event.traceId.startsWith("tr_")
            ? next.event.traceId
            : null;
          const params = pluginToken ? { ...next.event, pluginToken } : next.event;
          const frame = encodeDaemonIpcFrame({
            version: PROTOCOL_VERSION,
            token: target.token,
            requestId: traceId ? `${traceId}:proxy_${seq}` : `proxy_ev_${seq}`,
            caller: PROXY_DAEMON_CALLER,
            call: {
              mode: "query",
              method: "proxy.event",
              params,
            },
          });
          await sendFrame(target.socketPath, frame, timeoutMs);
          if (!isPreview && lanes[next.lane][0] === next.event) {
            lanes[next.lane].shift();
          }
          stats.delivered += 1;
          backoffMs = retryMs;
          if (!isPreview) {
            persistQueue();
          }
        } catch (error) {
          if (isPreview) {
            // Ephemeral preview lane drops on IPC failure without spooling, logging, or backing off durable lanes.
            stats.dropped.preview += 1;
            continue;
          }
          // Daemon unavailable or restarting: keep item queued, log real error, and retry with bounded backoff.
          emitDiagnostic("delivery.proxy.ipc_error", "failed to forward proxy event to daemon IPC", error, {
            lane: next.lane,
            kind: next.event?.kind ?? null,
            trace_id: next.event?.traceId ?? null,
            client_message_id: next.event?.clientMessageId ?? null,
            retry_ms: backoffMs,
            pending: durableSize(),
          });
          const wait = backoffMs;
          backoffMs = Math.min(backoffMs * 2, MAX_RETRY_MS);
          draining = false;
          scheduleDrain(wait);
          return;
        }
      }
    } finally {
      draining = false;
    }
  }

  restoreQueue();
  if (autoStart && totalSize() > 0) scheduleDrain(0);

  function forwardDaemonEvent(event) {
    if (closed || !event || typeof event !== "object") return;
    const lane = laneForEvent(event);
    if (lane === "preview") {
      enqueuePreview(event);
      if (autoStart) scheduleDrain(0);
      return;
    }
    if (!evictForIncoming(lane)) return;
    lanes[lane].push(event);
    stats.enqueued += 1;
    persistQueue();
    if (autoStart) scheduleDrain(0);
  }

  return Object.assign(forwardDaemonEvent, {
    flush: () => drainLoop(),
    close: () => {
      closed = true;
      lanes.preview.length = 0;
      if (retryTimer) { clearTimeout(retryTimer); retryTimer = null; }
      persistQueue();
    },
    stats: () => ({
      enqueued: stats.enqueued,
      delivered: stats.delivered,
      pending: totalSize(),
      pendingByLane: {
        recording: lanes.recording.length,
        delivery: lanes.delivery.length,
        analytics: lanes.analytics.length,
        preview: lanes.preview.length,
      },
      dropped: { ...stats.dropped },
    }),
    laneRank: lane => LANE_RANK[lane],
  });
}
