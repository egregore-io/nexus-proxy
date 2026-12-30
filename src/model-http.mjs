import { createHash, randomBytes, randomUUID } from "node:crypto";
import { closeSync, constants as fsConstants, mkdirSync, openSync, writeSync } from "node:fs";
import { Agent as HttpAgent, createServer, request as httpRequest } from "node:http";
import { Agent as HttpsAgent, request as httpsRequest } from "node:https";
import { hostname } from "node:os";
import { isAbsolute, join } from "node:path";
import { Transform } from "node:stream";
import { pipeline } from "node:stream/promises";
import {
  brotliCompressSync,
  brotliDecompressSync,
  deflateSync,
  gunzipSync,
  gzipSync,
  inflateSync,
  zstdDecompressSync,
} from "node:zlib";
import { ProxyControlError } from "./control-auth.mjs";
import { REFUSAL_CODES } from "./protocol.mjs";
import { installHttpSocketLimits } from "./http-limits.mjs";
import {
  createPassiveDecompressor,
  extractCodexModelContextWindows,
  extractCodexResponsesUsage,
  extractCodexWhamUsage,
  resolveCodexUpstream,
} from "./codex-executor.mjs";
import {
  DEFAULT_ANTIGRAVITY_ORIGIN,
  extractAntigravityModelContextWindows,
  extractAntigravityQuotaSummary,
  extractAntigravityUsage,
  isAntigravityGenerationEndpoint,
  isAntigravityModelsEndpoint,
  isAntigravityQuotaEndpoint,
} from "./antigravity-executor.mjs";
import { extractClaudeOAuthUsage } from "./quota-signals.mjs";
import {
  extractOpenAiChatUsage,
  isKnownOpenCodeProvider,
  resolveOpenCodeUpstream,
} from "./opencode-executor.mjs";
import {
  HERMES_PROVIDER_PROTOCOLS,
  isHermesProviderProtocolAllowed,
  isKnownHermesProvider,
  resolveHermesUpstream,
} from "./hermes-executor.mjs";
import {
  PI_PROVIDER_PROTOCOLS,
  isKnownPiProvider,
  isPiProviderProtocolAllowed,
  resolvePiUpstream,
} from "./pi-executor.mjs";
import {
  ANTIGRAVITY_MAX_TPU_RETRIES,
  MAX_RETRYABLE_ERROR_BODY_BYTES,
  createAccountRateLimitCoordinator,
  isRetryableUpstreamStatus,
  isTransientNetworkError,
  parseProviderRetrySignal,
} from "./rate-limit.mjs";

const HEADER_BYTES = 16_384;
const MAX_CLIENT_MESSAGE_ID_LEN = 128;
const MAX_RETRY_AFTER_MS = 3_600_000;
const STREAMED_PAYLOAD_DIGEST = "0".repeat(64);
const MAX_401_REPLAY_BYTES = 32 * 1024 * 1024;
const HOP = new Set(["connection", "keep-alive", "proxy-connection", "proxy-authenticate", "proxy-authorization",
  "te", "trailer", "transfer-encoding", "upgrade"]);
const SENSITIVE = new Set(["authorization", "x-api-key", "cookie", "content-length", "content-type", "host"]);
const fail = code => { throw new ProxyControlError(code); };
const bodyTooLargeError = (bytes, limit) => Object.assign(
  new Error(`Request body exceeds configured proxy limit (${limit} bytes)`),
  { code: "proxy_body_too_large", statusCode: 413, bytes, limit },
);
const codeOf = error => REFUSAL_CODES.includes(error?.code) ? error.code : "proxy_unavailable";
const bound = (value, min, max) => {
  if (!Number.isSafeInteger(value) || value < min || value > max) fail("proxy_protocol_invalid");
  return value;
};

function sanitizeClientMessageId(raw) {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > MAX_CLIENT_MESSAGE_ID_LEN || /[\0-\x1f\x7f]/.test(trimmed)) return null;
  return trimmed;
}

function sanitizeTraceId(raw) {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 96 || !/^[A-Za-z0-9._:-]+$/.test(trimmed)) return null;
  return trimmed;
}

const MAX_MODEL_ID_LEN = 128;
const MODEL_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:@/+-]{0,127}$/;
const MAX_REQUEST_MODEL_PARSE_BYTES = 512 * 1024;
const LEADING_TOP_LEVEL_MODEL_RE =
  /^\s*\{\s*(?:"[^"\\]{1,40}"\s*:\s*(?:"[^"\\]{0,128}"|-?\d+(?:\.\d+)?|true|false|null)\s*,\s*){0,8}"model"\s*:\s*"([A-Za-z0-9][A-Za-z0-9._:@/+-]{0,127})"/;

export function sanitizeModelId(raw) {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > MAX_MODEL_ID_LEN || !MODEL_ID_RE.test(trimmed)) return null;
  return trimmed;
}

export function extractResponseModelId(evt) {
  if (!evt || typeof evt !== "object") return null;
  return (
    sanitizeModelId(evt?.message?.model) ??
    sanitizeModelId(evt?.response?.model) ??
    sanitizeModelId(evt?.response?.modelVersion) ??
    sanitizeModelId(evt?.modelVersion) ??
    sanitizeModelId(evt?.model)
  );
}

const MAX_REQUEST_POSITION_PARSE_BYTES = 8 * 1024 * 1024;
const MAX_PROXY_SEQUENCE_SESSIONS = 1024;
const MAX_CLAUDE_ROOT_BINDINGS = 512;
const PREVIEW_COALESCE_MS = 60;
const PREVIEW_COALESCE_BYTES = 256;
const MAX_PREVIEW_ID_LEN = 128;
const CLAUDE_COMPACTION_MARKER = "this session is being continued from a previous conversation";

function countCodePoints(text) {
  let count = 0;
  for (let i = 0; i < text.length; i += 1) {
    const code = text.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff && i + 1 < text.length) {
      const next = text.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) i += 1;
    }
    count += 1;
  }
  return count;
}

function sanitizePreviewId(raw) {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > MAX_PREVIEW_ID_LEN || /[\0-\x1f\x7f\s]/.test(trimmed)) return null;
  return trimmed;
}

function extractTextFromMessageContent(content) {
  if (typeof content === "string") return content;
  if (Array.isArray(content)) {
    return content
      .map(block => (typeof block?.text === "string" ? block.text : ""))
      .filter(Boolean)
      .join("\n");
  }
  return "";
}

function extractSystemText(system) {
  if (typeof system === "string") return system;
  if (Array.isArray(system)) {
    return system
      .map(block => (typeof block?.text === "string" ? block.text : ""))
      .filter(Boolean)
      .join("\n");
  }
  return "";
}

function inspectClaudePreviewRequest(bodyBuffer, selected, contentEncoding = "") {
  if (
    selected?.harness !== "claude"
    || selected?.protocol !== "anthropic.messages"
    || selected?.method !== "POST"
    || isSideModelRequest(selected, null)
  ) {
    return null;
  }
  const decoded = decodeBodyForReadOnlyInspect(bodyBuffer, contentEncoding);
  if (!decoded || decoded.length === 0) return null;
  try {
    const parsed = JSON.parse(decoded.toString("utf8"));
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return null;
    if (isSideModelRequest(selected, parsed)) return null;
    if (parsed.stream !== true) return null;
    if (!Array.isArray(parsed.messages) || parsed.messages.length === 0) return null;
    const firstUser = parsed.messages.find(
      m => m && typeof m === "object" && typeof m.role === "string" && m.role.trim().toLowerCase() === "user",
    ) ?? parsed.messages[0];
    if (!firstUser || typeof firstUser !== "object") return null;
    const firstUserText = extractTextFromMessageContent(firstUser.content);
    const firstUserFp = createHash("sha256").update(JSON.stringify(firstUser)).digest("hex");
    const systemHeadFp = createHash("sha256")
      .update(extractSystemText(parsed.system).slice(0, 256))
      .digest("hex");
    return {
      firstUserFp,
      systemHeadFp,
      messagesLen: parsed.messages.length,
      isCompactionContinuation: firstUserText.toLowerCase().includes(CLAUDE_COMPACTION_MARKER),
    };
  } catch {
    return null;
  }
}

/**
 * Fail-closed per-binding root-thread guard for headed-Claude live text previews.
 *
 * Ensures overlapping calls and in-process subagent calls (different `messages[0]`)
 * never leak preview deltas into the parent agent's live chat stream.
 */
export function createClaudeRootThreadTracker(maxBindings = MAX_CLAUDE_ROOT_BINDINGS) {
  const bindings = new Map();
  return {
    begin(bindingId, info) {
      if (!bindingId || !info) return { allowPreview: false, release() {} };
      let state = bindings.get(bindingId);
      if (!state) {
        state = {
          activeNonSideRequests: 0,
          rootFirstUserFp: null,
          rootSystemHeadFp: null,
          rootMessagesLen: 0,
        };
      } else {
        bindings.delete(bindingId);
      }
      bindings.set(bindingId, state);
      while (bindings.size > maxBindings) {
        const oldest = bindings.keys().next().value;
        if (oldest === undefined) break;
        bindings.delete(oldest);
      }

      state.activeNonSideRequests += 1;
      let allowPreview = false;
      if (state.activeNonSideRequests === 1) {
        if (state.rootFirstUserFp === null) {
          state.rootFirstUserFp = info.firstUserFp;
          state.rootSystemHeadFp = info.systemHeadFp;
          state.rootMessagesLen = info.messagesLen;
          allowPreview = true;
        } else if (info.firstUserFp === state.rootFirstUserFp) {
          state.rootMessagesLen = Math.max(state.rootMessagesLen, info.messagesLen);
          allowPreview = true;
        } else if (
          info.isCompactionContinuation
          && info.systemHeadFp === state.rootSystemHeadFp
        ) {
          state.rootFirstUserFp = info.firstUserFp;
          state.rootMessagesLen = info.messagesLen;
          allowPreview = true;
        }
      }

      let released = false;
      return {
        allowPreview,
        release() {
          if (released) return;
          released = true;
          state.activeNonSideRequests = Math.max(0, state.activeNonSideRequests - 1);
        },
      };
    },
  };
}

function decodeBodyForReadOnlyInspect(bodyBuffer, contentEncoding = "") {
  if (!bodyBuffer || bodyBuffer.length === 0 || bodyBuffer.length > MAX_REQUEST_POSITION_PARSE_BYTES) {
    return null;
  }
  const enc = typeof contentEncoding === "string" ? contentEncoding.trim().toLowerCase() : "";
  try {
    if (!enc || enc === "identity") return bodyBuffer;
    if (enc === "gzip" || enc === "x-gzip") {
      return gunzipSync(bodyBuffer, { maxOutputLength: MAX_REQUEST_POSITION_PARSE_BYTES });
    }
    if (enc === "deflate") {
      return inflateSync(bodyBuffer, { maxOutputLength: MAX_REQUEST_POSITION_PARSE_BYTES });
    }
    if (enc === "br") {
      return brotliDecompressSync(bodyBuffer, { maxOutputLength: MAX_REQUEST_POSITION_PARSE_BYTES });
    }
    if (enc === "zstd" && typeof zstdDecompressSync === "function") {
      return zstdDecompressSync(bodyBuffer, { maxOutputLength: MAX_REQUEST_POSITION_PARSE_BYTES });
    }
    return null;
  } catch {
    return null;
  }
}

function findLastUserMessageIndex(items) {
  if (!Array.isArray(items) || items.length === 0) return null;
  for (let i = items.length - 1; i >= 0; i -= 1) {
    const item = items[i];
    if (!item || typeof item !== "object") continue;
    const role = typeof item.role === "string" ? item.role.trim().toLowerCase() : "";
    if (role === "user") return i;
  }
  return items.length - 1;
}

function isSideModelRequest(selected, parsedBody) {
  const path = typeof selected?.path === "string" ? selected.path : "";
  if (
    selected?.isGenerationRequest === false ||
    path.startsWith("/responses/compact") ||
    path.includes("/count_tokens") ||
    selected?.observeClaudeQuota ||
    selected?.observeCodexQuota ||
    selected?.observeCodexModels ||
    selected?.observeAntigravityQuota ||
    selected?.observeAntigravityModels ||
    (selected?.protocol === "google.cloudcode" && path && !isAntigravityGenerationEndpoint(path))
  ) {
    return true;
  }
  if (!parsedBody || typeof parsedBody !== "object" || Array.isArray(parsedBody)) {
    return false;
  }
  // Ignore explicit subagent metadata tags on side requests.
  const meta = parsedBody.metadata;
  if (meta && typeof meta === "object" && (meta.subagent === true || meta.is_subagent === true || meta.purpose === "title" || meta.purpose === "compaction")) {
    return true;
  }
  // Ignore single-shot title-generation / compaction side requests (e.g. Claude/OpenAI Haiku title calls).
  const maxTokens =
    typeof parsedBody.max_tokens === "number"
      ? parsedBody.max_tokens
      : typeof parsedBody.max_output_tokens === "number"
        ? parsedBody.max_output_tokens
        : null;
  const messages = Array.isArray(parsedBody.messages)
    ? parsedBody.messages
    : Array.isArray(parsedBody.input)
      ? parsedBody.input
      : Array.isArray(parsedBody.request?.contents ?? parsedBody.contents)
        ? (parsedBody.request?.contents ?? parsedBody.contents)
        : null;
  const sysText =
    typeof parsedBody.system === "string"
      ? parsedBody.system
      : Array.isArray(parsedBody.system)
        ? parsedBody.system.map((b) => (typeof b?.text === "string" ? b.text : "")).join("\n")
        : typeof parsedBody.instructions === "string"
          ? parsedBody.instructions
          : "";
  if (
    /write a (?:short|brief|concise) title|generate a (?:short|brief|concise) title|summarize this conversation for compaction|conversation title generator/i.test(
      sysText,
    )
  ) {
    return true;
  }
  if (messages && messages.length === 1 && maxTokens !== null && maxTokens <= 256) {
    const first = messages[0];
    const firstText =
      typeof first?.content === "string"
        ? first.content
        : Array.isArray(first?.content)
          ? first.content.map((b) => (typeof b?.text === "string" ? b.text : "")).join("\n")
          : "";
    if (/^(?:generate|write|create)\s+a\s+(?:short|brief|concise)\s+title/i.test(firstText.trim())) {
      return true;
    }
  }
  return false;
}

// Claude inserts context as standalone text blocks. Ignore only entire, balanced
// reminders. Never strip substrings from the operator's text or combine blocks.
function claudeUserText(content) {
  let prompt = null;
  const parts = typeof content === "string" ? [{ type: "text", text: content }] : content;
  if (!Array.isArray(parts)) return null;
  for (const part of parts) {
    if (part?.type !== "text" || typeof part.text !== "string" || !part.text.isWellFormed()) return null;
    const value = part.text.trim();
    if (/<\s*\/?\s*system-reminder/i.test(value)) {
      const open = "<system-reminder>", close = "</system-reminder>";
      if (!value.startsWith(open) || !value.endsWith(close)) return null;
      const body = value.slice(open.length, -close.length);
      if (!body.trim() || /<\s*\/?\s*system-reminder/i.test(body)) return null;
      continue;
    }
    if (prompt !== null) return null;
    prompt = part.text;
  }
  return prompt;
}

// A position can point into history. Only one direct user text at the
// request tail may corroborate a queued prompt; never search earlier messages.
function latestUserDigest(payload, protocol) {
  const google = protocol === "google.cloudcode";
  const items = google ? payload.request?.contents ?? payload.contents
    : protocol === "openai.responses" ? payload.input : payload.messages;
  const last = Array.isArray(items) ? items.at(-1) : null;
  if (last?.role !== "user" || (last.type !== undefined && last.type !== "message")
      || last.tool_calls || last.tool_call_id || last.function_call || last.attachments) return null;
  let text = google ? last.parts : last.content;
  if (protocol === "anthropic.messages") text = claudeUserText(text);
  if (Array.isArray(text)) {
    if (text.length !== 1) return null;
    const part = text[0];
    if (google) {
      if (!part || Object.keys(part).some(key => key !== "text")) return null;
    } else if (part?.type !== "text" && part?.type !== "input_text") return null;
    text = part.text;
  }
  if (typeof text !== "string" || !text.isWellFormed()) return null;
  // Keep nonblank line boundaries. Match the daemon's normalization exactly.
  const normalized = text.replace(/[ \t\u00a0]+/g, " ").replace(/\r/g, "\n")
    .replace(/(?<=^|\n) | (?=\n|$)/g, "").replace(/\n+/g, "\n").replace(/^\n|\n$/g, "");
  return normalized ? createHash("sha256").update(normalized).digest("hex") : null;
}

/**
 * Passively inspect a proxied model request body:
 * - Returns `{ sideRequest: true, index: null }` for side requests (title generation,
 *   compaction, token counting, quota, subagent-tagged calls) so they never disturb
 *   main conversation ordering.
 * - Otherwise returns `{ sideRequest: false, index }` with the 0-based index of the
 *   latest user message in the model request. Strictly read-only and body-free.
 */
export function inspectRequestInputPosition(
  bodyBuffer,
  selectedOrProtocol = "",
  contentEncoding = "",
) {
  const { sideRequest, index } = inspectModelInput(bodyBuffer, selectedOrProtocol, contentEncoding);
  return { sideRequest, index };
}

function inspectModelInput(bodyBuffer, selectedOrProtocol, contentEncoding, withEvidence = false) {
  const selected =
    selectedOrProtocol && typeof selectedOrProtocol === "object"
      ? selectedOrProtocol
      : { protocol: typeof selectedOrProtocol === "string" ? selectedOrProtocol : "" };
  const protocol = selected.protocol ?? "";
  if (isSideModelRequest(selected, null)) {
    return { sideRequest: true, index: null };
  }
  const decoded = decodeBodyForReadOnlyInspect(bodyBuffer, contentEncoding);
  if (!decoded || decoded.length === 0) return { sideRequest: false, index: null };
  try {
    const parsed = JSON.parse(decoded.toString("utf8"));
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return { sideRequest: false, index: null };
    }
    if (isSideModelRequest(selected, parsed)) {
      return { sideRequest: true, index: null };
    }
    const contents = parsed.request?.contents ?? parsed.contents;
    const preferred = protocol === "openai.responses" ? parsed.input
      : protocol === "google.cloudcode" ? contents : parsed.messages;
    const index = findLastUserMessageIndex(preferred) ?? findLastUserMessageIndex(parsed.messages)
      ?? findLastUserMessageIndex(parsed.input) ?? findLastUserMessageIndex(contents);
    const userTextSha256 = withEvidence && index !== null ? latestUserDigest(parsed, protocol) : null;
    return { sideRequest: false, index, userTextSha256 };
  } catch {
    return { sideRequest: false, index: null };
  }
}

export function extractRequestInputPosition(bodyBuffer, protocol = "", contentEncoding = "") {
  const inspected = inspectRequestInputPosition(bodyBuffer, protocol, contentEncoding);
  return inspected.sideRequest ? null : inspected.index;
}

/**
 * Compaction-safe per-session proxy position tracker:
 * - Preserves already-assigned positions for a `clientMessageId` (never recomputes).
 * - Advances monotonically even when compaction shrinks the request's message array.
 */
export function createProxyPositionTracker(maxSessions = MAX_PROXY_SEQUENCE_SESSIONS) {
  const sessions = new Map();
  return {
    assign(sessionId, observedIndex, clientMessageId = null) {
      if (!sessionId) {
        return typeof observedIndex === "number" && Number.isSafeInteger(observedIndex) && observedIndex >= 0
          ? observedIndex
          : null;
      }
      let state = sessions.get(sessionId);
      if (!state) {
        state = {
          lastRawIndex: null,
          highWaterIndex: -1,
          compactedOffset: 0,
          byClientId: new Map(),
        };
      } else {
        sessions.delete(sessionId);
      }
      sessions.set(sessionId, state);
      while (sessions.size > maxSessions) {
        const oldest = sessions.keys().next().value;
        if (oldest === undefined) break;
        sessions.delete(oldest);
      }

      if (clientMessageId && state.byClientId.has(clientMessageId)) {
        return state.byClientId.get(clientMessageId);
      }

      let assigned;
      if (typeof observedIndex === "number" && Number.isSafeInteger(observedIndex) && observedIndex >= 0) {
        if (state.lastRawIndex === null) {
          assigned = observedIndex;
        } else if (observedIndex < state.lastRawIndex) {
          // Compaction shrunk the request: bump offset so post-compaction turns stay strictly monotonic.
          state.compactedOffset = state.highWaterIndex + 1 - observedIndex;
          assigned = state.compactedOffset + observedIndex;
        } else if (observedIndex === state.lastRawIndex) {
          if (clientMessageId) {
            // Brand-new distinct clientMessageId at the same raw index (e.g. OpenAI
            // Responses previous_response_id single-turn input at 0, or consecutive
            // compacted turns at index 1): advance monotonically so two distinct
            // messages never collide on the same proxy position.
            state.compactedOffset = state.highWaterIndex + 1 - observedIndex;
            assigned = state.highWaterIndex + 1;
          } else {
            // Continuation without a new user message id (e.g. tool loop): hold high-water.
            assigned = Math.max(state.highWaterIndex, state.compactedOffset + observedIndex);
          }
        } else {
          assigned = Math.max(state.highWaterIndex + 1, state.compactedOffset + observedIndex);
        }
        state.lastRawIndex = observedIndex;
        state.highWaterIndex = Math.max(state.highWaterIndex, assigned);
      } else {
        assigned = state.highWaterIndex + 1;
        state.highWaterIndex = assigned;
      }

      if (clientMessageId) {
        state.byClientId.set(clientMessageId, assigned);
        if (state.byClientId.size > 512) {
          const oldestCid = state.byClientId.keys().next().value;
          if (oldestCid !== undefined) state.byClientId.delete(oldestCid);
        }
      }
      return assigned;
    },
  };
}

export function extractRequestModelId(bodyBuffer) {
  if (!bodyBuffer || bodyBuffer.length === 0) return null;
  try {
    if (bodyBuffer.length <= MAX_REQUEST_MODEL_PARSE_BYTES) {
      const parsed = JSON.parse(bodyBuffer.toString("utf8"));
      if (!parsed || typeof parsed !== "object") return null;
      return sanitizeModelId(parsed.model) ?? sanitizeModelId(parsed.request?.model) ?? null;
    }
    const prefix = bodyBuffer.subarray(0, 2048).toString("utf8");
    const m = LEADING_TOP_LEVEL_MODEL_RE.exec(prefix);
    return m ? sanitizeModelId(m[1]) : null;
  } catch {
    return null;
  }
}

export function classifyUpstreamStatus(statusCode) {
  if (!Number.isSafeInteger(statusCode)) return null;
  if (statusCode === 429) return "rate_limit";
  if (statusCode === 401 || statusCode === 403) return "auth";
  if (statusCode === 408) return "timeout";
  if (statusCode === 503 || statusCode === 529) return "overload";
  if (statusCode >= 500 && statusCode <= 599) return "server_error";
  return null;
}

export function parseRetryAfterMs(rawHeader, nowMs = Date.now()) {
  const value = Array.isArray(rawHeader) ? rawHeader[0] : rawHeader;
  if (typeof value !== "string") return null;
  const trimmed = value.trim();
  if (!trimmed) return null;
  if (/^\d+$/.test(trimmed)) {
    const seconds = Number(trimmed);
    if (!Number.isFinite(seconds)) return null;
    return Math.min(seconds * 1000, MAX_RETRY_AFTER_MS);
  }
  const parsed = Date.parse(trimmed);
  if (Number.isNaN(parsed)) return null;
  return Math.max(0, Math.min(parsed - nowMs, MAX_RETRY_AFTER_MS));
}

function upstream(value, allowHttp) {
  if (!value || Object.keys(value).some(key => !["origin", "basePath"].includes(key))
      || typeof value.origin !== "string" || typeof value.basePath !== "string") fail("proxy_protocol_invalid");
  let url;
  try { url = new URL(value.origin); } catch { fail("proxy_protocol_invalid"); }
  if (url.username || url.password || url.pathname !== "/" || url.search || url.hash
      || value.origin !== url.origin || url.protocol !== "https:"
        && !(allowHttp && url.protocol === "http:" && url.hostname === "127.0.0.1")
      || !/^(?:\/[A-Za-z0-9_~-]+)*$/.test(value.basePath)) fail("proxy_protocol_invalid");
  return Object.freeze({ origin: url.origin, basePath: value.basePath, tls: url.protocol === "https:" });
}

function headers(raw, { response = false } = {}) {
  if (!Array.isArray(raw) || raw.length % 2) fail("proxy_protocol_invalid");
  const connections = new Set(), seen = new Set();
  let size = 2;
  for (let index = 0; index < raw.length; index += 2) {
    const name = raw[index], value = raw[index + 1];
    if (typeof name !== "string" || typeof value !== "string" || !/^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/.test(name)
        || /[\0\r\n]/.test(value) || (size += Buffer.byteLength(name) + Buffer.byteLength(value) + 4) > HEADER_BYTES) {
      fail("proxy_protocol_invalid");
    }
    const lower = name.toLowerCase();
    if (seen.has(lower) && (SENSITIVE.has(lower) || ["transfer-encoding", "connection"].includes(lower))) fail("proxy_protocol_invalid");
    seen.add(lower);
    if (lower === "connection") for (const token of value.split(",")) {
      const field = token.trim().toLowerCase();
      if (!/^[!#$%&'*+.^_`|~0-9a-z-]+$/.test(field) || SENSITIVE.has(field)) fail("proxy_protocol_invalid");
      connections.add(field);
    }
    if (!response && ["expect", "upgrade"].includes(lower)) fail("proxy_protocol_invalid");
  }
  if (seen.has("content-length") && seen.has("transfer-encoding")) fail("proxy_protocol_invalid");
  const result = [];
  for (let index = 0; index < raw.length; index += 2) {
    const lower = raw[index].toLowerCase();
    if (HOP.has(lower) || connections.has(lower) || lower.startsWith("x-nexus-")
        || !response && ["host", "content-length", "referer", "origin", "forwarded", "via", "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto"].includes(lower)) continue;
    result.push(raw[index], raw[index + 1]);
  }
  return result;
}

function readBody(req, maximum, signal) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let length = 0, settled = false;
    const clean = () => {
      req.off("data", data); req.off("end", end); req.off("error", error); req.off("aborted", abort);
      signal.removeEventListener("abort", abort);
    };
    const finish = cause => {
      if (settled) return;
      settled = true; clean();
      if (cause) { for (const chunk of chunks) chunk.fill(0); reject(cause); }
      else { const body = Buffer.concat(chunks, length); for (const chunk of chunks) chunk.fill(0); resolve(body); }
    };
    const error = () => finish(new ProxyControlError("proxy_protocol_invalid"));
    const abort = () => finish(new ProxyControlError("proxy_unavailable"));
    const data = chunk => {
      if (!(chunk instanceof Uint8Array)) {
        finish(new ProxyControlError("proxy_protocol_invalid")); return;
      }
      if (maximum !== null && length + chunk.length > maximum) {
        finish(bodyTooLargeError(length + chunk.length, maximum)); return;
      }
      chunks.push(Buffer.from(chunk)); length += chunk.length;
    };
    const end = () => req.complete ? finish() : error();
    req.on("data", data); req.once("end", end); req.once("error", error); req.once("aborted", abort);
    signal.addEventListener("abort", abort, { once: true });
    if (signal.aborted) abort();
  });
}

function route(req) {
  if (!["POST", "GET"].includes(req.method) || !["127.0.0.1", "::ffff:127.0.0.1"].includes(req.socket.remoteAddress)) fail("proxy_protocol_invalid");
  const match = /^\/a\/([0-9a-f]{64})\/(claude\/v1\/messages|claude\/api\/oauth\/usage|codex\/v1\/responses(?:\/compact)?|codex\/v1\/models|codex\/(?:v1\/)?wham\/usage|antigravity\/v1internal:[A-Za-z0-9_]+|opencode\/v1\/(?:[a-z0-9-]+\/)?(?:chat\/completions|responses|models)|hermes\/[a-z0-9-]+\/(?:chat\/completions|responses|v1\/messages|messages|v1\/models|models)|pi\/[a-z0-9-]+\/(?:chat\/completions|responses|v1\/messages|messages|v1\/models|models))(\?[^#\s\\]*)?$/.exec(req.url ?? "");
  if (!match) fail("proxy_protocol_invalid");
  const endpoint = match[2];
  const isAntigravity = endpoint.startsWith("antigravity/");
  const isOpencode = endpoint.startsWith("opencode/");
  const isHermes = endpoint.startsWith("hermes/");
  const isPi = endpoint.startsWith("pi/");
  let opencodeProvider = null;
  let opencodeTail = null;
  if (isOpencode) {
    const rest = endpoint.slice("opencode/v1/".length);
    const subMatch = /^(?:([a-z0-9-]+)\/)?(chat\/completions|responses|models)$/.exec(rest);
    if (!subMatch) fail("proxy_protocol_invalid");
    if (subMatch[1] !== undefined) {
      if (!isKnownOpenCodeProvider(subMatch[1])) fail("proxy_protocol_invalid");
      opencodeProvider = subMatch[1];
    }
    opencodeTail = subMatch[2];
  }
  let hermesProvider = null;
  let hermesTail = null;
  let hermesProtocol = null;
  if (isHermes) {
    const rest = endpoint.slice("hermes/".length);
    const subMatch = /^([a-z0-9-]+)\/(chat\/completions|responses|v1\/messages|messages|v1\/models|models)$/.exec(rest);
    if (!subMatch) fail("proxy_protocol_invalid");
    hermesProvider = subMatch[1];
    hermesTail = subMatch[2];
    if (!isKnownHermesProvider(hermesProvider)) fail("proxy_protocol_invalid");
    if (hermesTail === "responses") {
      hermesProtocol = "openai.responses";
    } else if (hermesTail === "v1/messages" || hermesTail === "messages") {
      hermesProtocol = "anthropic.messages";
    } else if (hermesTail === "chat/completions") {
      hermesProtocol = "openai.chat";
    } else {
      hermesProtocol = HERMES_PROVIDER_PROTOCOLS[hermesProvider][0];
    }
    if (!isHermesProviderProtocolAllowed(hermesProvider, hermesProtocol)) fail("proxy_protocol_invalid");
  }
  let piProvider = null;
  let piTail = null;
  let piProtocol = null;
  if (isPi) {
    const rest = endpoint.slice("pi/".length);
    const subMatch = /^([a-z0-9-]+)\/(chat\/completions|responses|v1\/messages|messages|v1\/models|models)$/.exec(rest);
    if (!subMatch) fail("proxy_protocol_invalid");
    piProvider = subMatch[1];
    piTail = subMatch[2];
    if (!isKnownPiProvider(piProvider)) fail("proxy_protocol_invalid");
    if (piTail === "responses") {
      piProtocol = "openai.responses";
    } else if (piTail === "v1/messages" || piTail === "messages") {
      piProtocol = "anthropic.messages";
    } else if (piTail === "chat/completions") {
      piProtocol = "openai.chat";
    } else {
      piProtocol = PI_PROVIDER_PROTOCOLS[piProvider][0];
    }
    if (!isPiProviderProtocolAllowed(piProvider, piProtocol)) fail("proxy_protocol_invalid");
  }
  const isClaudeQuotaGet = endpoint === "claude/api/oauth/usage";
  const isCodexQuotaGet = endpoint === "codex/v1/wham/usage" || endpoint === "codex/wham/usage";
  const isModelsGet = endpoint === "codex/v1/models" || opencodeTail === "models" || hermesTail === "models" || hermesTail === "v1/models" || piTail === "models" || piTail === "v1/models";
  if (isAntigravity) {
    if (req.method !== "POST" && req.method !== "GET") fail("proxy_protocol_invalid");
  } else if ((isModelsGet || isClaudeQuotaGet || isCodexQuotaGet) ? req.method !== "GET" : req.method !== "POST") {
    fail("proxy_protocol_invalid");
  }
  const outgoing = headers(req.rawHeaders);
  const length = req.headers["content-length"];
  if (length !== undefined && !/^(?:0|[1-9]\d*)$/.test(length)) fail("proxy_protocol_invalid");
  const parsedContentLength = length !== undefined ? Number(length) : null;
  if (parsedContentLength !== null && !Number.isSafeInteger(parsedContentLength)) fail("proxy_protocol_invalid");
  if (req.headers["transfer-encoding"] !== undefined && req.headers["transfer-encoding"].toLowerCase() !== "chunked") fail("proxy_protocol_invalid");
  const claude = endpoint.startsWith("claude/");
  const clientMessageId = sanitizeClientMessageId(req.headers["x-nexus-client-message-id"]);
  const traceId = sanitizeTraceId(req.headers["x-nexus-trace-id"]);
  const targetPath = isClaudeQuotaGet ? "/api/oauth/usage"
    : claude ? "/v1/messages"
    : isAntigravity ? "/" + endpoint.slice("antigravity/".length)
    : isOpencode ? "/" + opencodeTail
    : isHermes ? "/" + hermesTail
    : isPi ? "/" + piTail
    : isCodexQuotaGet ? "/wham/usage"
    : endpoint === "codex/v1/models" ? "/models"
    : endpoint === "codex/v1/responses/compact" ? "/responses/compact"
    : "/responses";
  return {
    method: req.method,
    token: match[1],
    protocol: claude ? "anthropic.messages" : isAntigravity ? "google.cloudcode" : isOpencode ? "openai.chat" : isHermes ? hermesProtocol : isPi ? piProtocol : "openai.responses",
    provider: claude ? "anthropic" : isAntigravity ? "google" : isOpencode ? (opencodeProvider ?? "openai") : isHermes ? (hermesProvider ?? "openai") : isPi ? (piProvider ?? "openai") : "openai",
    harness: claude ? "claude" : isAntigravity ? "agy" : isOpencode ? "opencode" : isHermes ? "hermes" : isPi ? "pi" : "codex",
    opencodeProvider,
    hermesProvider,
    piProvider,
    path: targetPath + (match[3] ?? ""),
    applyHooks: isAntigravity
      ? req.method === "POST" && isAntigravityGenerationEndpoint(targetPath)
      : (!isModelsGet && !isClaudeQuotaGet && !isCodexQuotaGet && endpoint !== "codex/v1/responses/compact"),
    // Auxiliary-call bypass: pace & retry ONLY model generation endpoints (matching
    // CLIProxyAPI's Execute/ExecuteStream path). Control, auth, metadata, quota, and models calls
    // (loadCodeAssist, fetchAvailableModels, fetchAdminControls, listExperiments, fetchUserInfo,
    // retrieveUserQuotaSummary, /api/oauth/usage, /wham/usage, /models) pass straight through.
    isGenerationRequest: isAntigravity
      ? req.method === "POST" && isAntigravityGenerationEndpoint(targetPath)
      : (!isModelsGet && !isClaudeQuotaGet && !isCodexQuotaGet),
    observeAntigravityQuota: isAntigravity && isAntigravityQuotaEndpoint(targetPath),
    observeAntigravityModels: isAntigravity && isAntigravityModelsEndpoint(targetPath),
    observeClaudeQuota: isClaudeQuotaGet,
    observeCodexQuota: isCodexQuotaGet,
    observeCodexModels: endpoint === "codex/v1/models",
    headers: outgoing,
    contentLength: parsedContentLength,
    rawContentLength: length ?? null,
    clientMessageId,
    traceId,
  };
}

/** Model endpoint: pass-through streaming by default with passive status/usage/quota telemetry; credential replacement only for attached accounts; optional opt-in `rateLimit`. */
export function createModelServer({ state, upstreams, codexChatgptUpstream = null, opencodeProviderUpstreams = null, hermesProviderUpstreams = null, piProviderUpstreams = null, allowLoopbackHttpForTests = false,
  hookEngine = null, proxyRequestEvaluator = null, quotaObserver = null, metricsCollector = null, trafficObserver = null, onEvent, onLog = null,
  rateLimit = null,
  slotWaitSummaryIntervalMs = 60_000, slotWaitSummaryBatchSize = 25,
  degradedAlertThreshold = 3, degradedAlertWindowMs = 120_000, degradedAlertCooldownMs = 60_000, now = Date.now,
  maximumSockets = null, maximumRequests = null, maximumBodyBytes = null,
  maximumResponseBytes = null, requestTimeoutMs = null, socketTimeoutMs = 15_000,
  upstreamIdleTimeoutMs = 20_000 } = {}) {
  if (typeof state?.admitModelRequest !== "function" || !upstreams || typeof upstreams !== "object"
      || Array.isArray(upstreams) || typeof allowLoopbackHttpForTests !== "boolean"
      || (onEvent !== undefined && typeof onEvent !== "function")
      || (onLog !== null && typeof onLog !== "function")
      || Object.keys(upstreams).some(key => !["anthropic.messages", "openai.responses", "google.cloudcode", "openai.chat"].includes(key))
      || Object.keys(upstreams).length === 0) fail("proxy_protocol_invalid");
  const rateLimitCoordinator =
    rateLimit && typeof rateLimit.acquire === "function" && typeof rateLimit.recordRateLimit === "function"
      ? rateLimit
      : (rateLimit && typeof rateLimit === "object" && rateLimit.enabled === true
        ? createAccountRateLimitCoordinator({ ...rateLimit, now })
        : null);
  const emitStructuredLog = (record) => {
    try {
      if (onLog) {
        onLog(Object.freeze(record));
        return;
      }
      const nexusHome = process.env.NEXUS_HOME?.trim();
      if (nexusHome && isAbsolute(nexusHome)) {
        const tsMs = now();
        const spoolDir = join(nexusHome, "logs");
        const entry = {
          v: 1,
          ts_ms: tsMs,
          ts: new Date(tsMs).toISOString(),
          level: record.outcome === "error" || record.outcome === "timeout" ? "warn" : "info",
          component: "proxy",
          node: process.env.NEXUS_NODE_ID ?? hostname(),
          ...record,
        };
        mkdirSync(spoolDir, { recursive: true, mode: 0o700 });
        const flags = fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_APPEND | (fsConstants.O_NOFOLLOW || 0);
        const fd = openSync(join(spoolDir, "spool-proxy.jsonl"), flags, 0o600);
        try {
          writeSync(fd, `${JSON.stringify(entry)}\n`, null, "utf8");
        } finally {
          closeSync(fd);
        }
        return;
      }
      if (
        (record.retry_count ?? 0) > 0
        || (record.wait_ms ?? 0) > 0
        || record.event === "proxy.slot.wait_summary"
        || record.event === "proxy.request.refused"
        || record.event === "proxy.socket.refused"
        || record.event === "proxy.permit.passthrough_on_error"
        || record.event === "proxy.credential.retry_after_401"
      ) {
        process.stderr.write(`[nexus-proxy] ${JSON.stringify(record)}\n`);
      }
    } catch {
      // Structured logging never disrupts model forwarding.
    }
  };
  const logRefusal = ({
    reason,
    statusCode,
    code,
    agentId = null,
    sessionId = null,
    harness = null,
    provider = null,
    accountRef = null,
    bytes = undefined,
    limit = undefined,
    traceId = null,
    detail = undefined,
  }) => {
    emitStructuredLog({
      event: "proxy.request.refused",
      ...(traceId ? { trace_id: traceId } : {}),
      reason,
      code,
      status: statusCode,
      agent_id: agentId,
      session_id: sessionId,
      account: accountRef,
      harness,
      provider,
      ...(bytes !== undefined && bytes !== null ? { bytes } : {}),
      ...(limit !== undefined && limit !== null ? { limit } : {}),
      ...(detail ? { detail } : {}),
      outcome: "refused",
    });
  };
  const slotWaitSummaries = new Map();
  const flushSlotWaitSummary = (key, bucket, currentNow) => {
    if (!bucket || bucket.waitCount <= 0) return;
    slotWaitSummaries.delete(key);
    emitStructuredLog({
      event: "proxy.slot.wait_summary",
      account: bucket.account,
      provider: bucket.provider,
      wait_count: bucket.waitCount,
      total_wait_ms: bucket.totalWaitMs,
      max_wait_ms: bucket.maxWaitMs,
      window_ms: Math.max(0, currentNow - bucket.windowStartMs),
    });
  };
  const recordSuccessfulSlotWait = (account, provider, slotWaitMs) => {
    if (!Number.isFinite(slotWaitMs) || slotWaitMs <= 0) return;
    const currentNow = now();
    const acct = account ?? "unassigned";
    const prov = provider || "unknown";
    const key = `${prov}:${acct}`;
    let bucket = slotWaitSummaries.get(key);
    if (!bucket) {
      bucket = {
        account: acct,
        provider: prov,
        waitCount: 0,
        totalWaitMs: 0,
        maxWaitMs: 0,
        windowStartMs: currentNow,
      };
      slotWaitSummaries.set(key, bucket);
    }
    bucket.waitCount += 1;
    bucket.totalWaitMs += slotWaitMs;
    bucket.maxWaitMs = Math.max(bucket.maxWaitMs, slotWaitMs);
    if (
      bucket.waitCount >= slotWaitSummaryBatchSize
      || (currentNow - bucket.windowStartMs) >= slotWaitSummaryIntervalMs
    ) {
      flushSlotWaitSummary(key, bucket, currentNow);
    }
  };
  const flushAllSlotWaitSummaries = () => {
    const currentNow = now();
    for (const [key, bucket] of [...slotWaitSummaries.entries()]) {
      flushSlotWaitSummary(key, bucket, currentNow);
    }
  };
  const emitEvent = event => {
    if (!onEvent) return;
    try {
      onEvent(Object.freeze(event));
    } catch (err) {
      // Structured telemetry never disrupts model bytes, but never silently swallows errors either.
      process.stderr.write(
        `[nexus-proxy] telemetry callback error: ${err instanceof Error ? err.message : String(err)}\n`,
      );
    }
  };
  const proxyPositionTracker = createProxyPositionTracker(MAX_PROXY_SEQUENCE_SESSIONS);
  const claudeRootThreadTracker = createClaudeRootThreadTracker(MAX_CLAUDE_ROOT_BINDINGS);
  const degradedErrorTimestamps = [];
  let lastDegradedAlertAt = -Infinity;
  const recordDegradedSignal = (trigger, status = null, correlation = null) => {
    const ts = now();
    const cutoff = ts - degradedAlertWindowMs;
    while (degradedErrorTimestamps.length > 0 && degradedErrorTimestamps[0] < cutoff) {
      degradedErrorTimestamps.shift();
    }
    degradedErrorTimestamps.push(ts);
    if (degradedErrorTimestamps.length > 64) {
      degradedErrorTimestamps.splice(0, degradedErrorTimestamps.length - 64);
    }
    if (degradedErrorTimestamps.length > degradedAlertThreshold && ts - lastDegradedAlertAt >= degradedAlertCooldownMs) {
      lastDegradedAlertAt = ts;
      process.stderr.write(
        `[nexus-proxy] proxy.upstream.degraded: trigger=${trigger} status=${status ?? "none"} count=${degradedErrorTimestamps.length} window_ms=${degradedAlertWindowMs}\n`,
      );
      emitEvent({
        kind: "proxy_error",
        tier: "proxy",
        agentId: correlation?.agentId ?? null,
        sessionId: correlation?.sessionId ?? null,
        clientMessageId: correlation?.clientMessageId ?? null,
        traceId: correlation?.traceId ?? null,
        provider: correlation?.provider ?? null,
        status,
        errorKind: "upstream_degraded",
        trigger,
        count: degradedErrorTimestamps.length,
        windowMs: degradedAlertWindowMs,
        needsAttention: true,
        retryAfterMs: null,
        ts,
      });
    }
  };
  if (maximumSockets !== null) bound(maximumSockets, 1, 4096);
  if (maximumRequests !== null) bound(maximumRequests, 1, 65_536);
  if (maximumBodyBytes !== null) bound(maximumBodyBytes, 1, Number.MAX_SAFE_INTEGER);
  if (maximumResponseBytes !== null) bound(maximumResponseBytes, 1, Number.MAX_SAFE_INTEGER);
  if (requestTimeoutMs !== null) bound(requestTimeoutMs, 1, 600_000);
  bound(socketTimeoutMs, 1, 120_000);
  const destinations = Object.fromEntries(Object.entries(upstreams).map(([key, value]) => [key, upstream(value, allowLoopbackHttpForTests)]));
  const chatgptCodexDestination = codexChatgptUpstream ? upstream(codexChatgptUpstream, allowLoopbackHttpForTests) : null;
  let opencodeProviderDestinations = null;
  if (opencodeProviderUpstreams !== null) {
    if (!opencodeProviderUpstreams || typeof opencodeProviderUpstreams !== "object" || Array.isArray(opencodeProviderUpstreams)
        || Object.keys(opencodeProviderUpstreams).some(key => !isKnownOpenCodeProvider(key))) {
      fail("proxy_protocol_invalid");
    }
    opencodeProviderDestinations = Object.fromEntries(
      Object.entries(opencodeProviderUpstreams).map(([key, value]) => [key, upstream(value, allowLoopbackHttpForTests)]),
    );
  }
  let hermesProviderDestinations = null;
  if (hermesProviderUpstreams !== null) {
    if (!hermesProviderUpstreams || typeof hermesProviderUpstreams !== "object" || Array.isArray(hermesProviderUpstreams)
        || Object.keys(hermesProviderUpstreams).some(key => !isKnownHermesProvider(key))) {
      fail("proxy_protocol_invalid");
    }
    hermesProviderDestinations = Object.fromEntries(
      Object.entries(hermesProviderUpstreams).map(([key, value]) => [key, upstream(value, allowLoopbackHttpForTests)]),
    );
  }
  let piProviderDestinations = null;
  if (piProviderUpstreams !== null) {
    if (!piProviderUpstreams || typeof piProviderUpstreams !== "object" || Array.isArray(piProviderUpstreams)
        || Object.keys(piProviderUpstreams).some(key => !isKnownPiProvider(key))) {
      fail("proxy_protocol_invalid");
    }
    piProviderDestinations = Object.fromEntries(
      Object.entries(piProviderUpstreams).map(([key, value]) => [key, upstream(value, allowLoopbackHttpForTests)]),
    );
  }
  const active = new Set();
  // No background poll. A successful generation can refresh its own account.
  // Keep only deadlines and pending requests, never a reusable credential.
  const quotaDue = new Map();
  const quotaReads = new Map();
  const deferQuota = (account, delay) => {
    quotaDue.delete(account);
    if (quotaDue.size >= 2048) quotaDue.delete(quotaDue.keys().next().value);
    quotaDue.set(account, now() + delay);
  };
  const refreshQuota = (destination, headers, binding, accountRef) => {
    if (closed || !accountRef || accountRef === "unknown-login" || !binding.bindingId ||
        lastAttachedAccountByBinding.get(binding.bindingId) !== accountRef ||
        quotaReads.has(accountRef) || quotaReads.size >= 8) return;
    // Allow the client's startup reading to arrive first.
    if (!quotaDue.has(accountRef)) return deferQuota(accountRef, 600_000);
    if (now() <= quotaDue.get(accountRef)) return;
    if (destination.basePath || (destination.origin !== DEFAULT_ANTIGRAVITY_ORIGIN &&
        destination.origin !== "https://cloudcode-pa.googleapis.com" &&
        !(allowLoopbackHttpForTests && !destination.tls))) return;
    let authorization;
    for (let i = 0; i < headers.length; i += 2) {
      if (headers[i].toLowerCase() !== "authorization") continue;
      if (authorization) return;
      authorization = headers[i + 1];
    }
    if (typeof authorization !== "string" || !/^Bearer [^\s]+$/i.test(authorization)) return;
    const { agentId, sessionId, bindingId } = binding;
    deferQuota(accountRef, 60_000);
    const request = destination.tls ? httpsRequest : httpRequest;
    const read = request(destination.origin + "/v1internal:retrieveUserQuotaSummary", {
      method: "POST", agent: false, signal: AbortSignal.timeout(10_000),
      headers: { authorization, "content-type": "application/json", "content-length": 2 },
    }, response => {
      if (response.statusCode !== 200) return response.destroy();
      const chunks = [];
      let size = 0;
      response.on("error", () => {});
      response.on("data", chunk => {
        size += chunk.length;
        if (size > 65536) return response.destroy();
        chunks.push(chunk);
      });
      response.once("end", () => {
        if (closed || size > 65536 || !response.complete || quotaReads.get(accountRef) !== read ||
            lastAttachedAccountByBinding.get(bindingId) !== accountRef) return;
        try {
          const windows = extractAntigravityQuotaSummary(JSON.parse(Buffer.concat(chunks).toString("utf8")));
          if (!windows.length) return;
          const ts = now();
          deferQuota(accountRef, 600_000);
          (quotaObserver ?? metricsCollector?.quotaObserver)?.observeWindows?.({
            bindingId, harness: "agy", accountRef, windows, nowMs: ts,
          });
          emitEvent({ kind: "quota_observed", lane: "analytics", agentId, sessionId,
            provider: "google", harness: "agy", accountRef, windows, retryAfterSec: null, ts });
        } catch { /* Invalid provider responses never replace an existing reading. */ }
      });
    });
    quotaReads.set(accountRef, read);
    read.once("error", () => {});
    read.once("close", () => {
      if (quotaReads.get(accountRef) === read) quotaReads.delete(accountRef);
    });
    read.end("{}");
  };
  const upstreamAgents = new Map();
  const effectiveUpstreamIdleTimeoutMs = bound(upstreamIdleTimeoutMs, 50, 60_000);
  const UPSTREAM_KEEPALIVE_MS = Math.min(10_000, effectiveUpstreamIdleTimeoutMs);
  const UPSTREAM_MAX_SOCKETS = Infinity;
  const UPSTREAM_MAX_FREE_SOCKETS = 32;
  const getUpstreamAgent = (origin, protocol) => {
    let agent = upstreamAgents.get(origin);
    if (!agent) {
      const opts = {
        keepAlive: true,
        keepAliveMsecs: UPSTREAM_KEEPALIVE_MS,
        maxSockets: UPSTREAM_MAX_SOCKETS,
        maxFreeSockets: UPSTREAM_MAX_FREE_SOCKETS,
        timeout: effectiveUpstreamIdleTimeoutMs,
        scheduling: "lifo",
      };
      agent = protocol === "https:" ? new HttpsAgent({ ...opts, rejectUnauthorized: true }) : new HttpAgent(opts);
      upstreamAgents.set(origin, agent);
    }
    return agent;
  };
  const RETRYABLE_REUSED_SOCKET_CODES = new Set(["ECONNRESET", "EPIPE", "ECONNABORTED", "ERR_SOCKET_CLOSED"]);
  const isRetryableReusedSocketError = (err, reqObj, hasIncoming, headersSent, entryObj) => {
    if (!reqObj?.reusedSocket || hasIncoming || headersSent) return false;
    if (entryObj.timedOut || entryObj.controller.signal.aborted) return false;
    if (err && typeof err.code === "string" && RETRYABLE_REUSED_SOCKET_CODES.has(err.code)) return true;
    return typeof err?.message === "string" && /socket hang up/i.test(err.message);
  };
  const MAX_MODEL_WINDOW_CACHE = 512;
  const MAX_TRACKED_ATTACHED_BINDINGS = 2048;
  const lastAttachedAccountByBinding = new Map();
  const rememberAttachedAccount = (bindingId, accountRef) => {
    if (!bindingId || !accountRef) return;
    if (lastAttachedAccountByBinding.has(bindingId)) {
      lastAttachedAccountByBinding.delete(bindingId);
    } else if (lastAttachedAccountByBinding.size >= MAX_TRACKED_ATTACHED_BINDINGS) {
      const oldest = lastAttachedAccountByBinding.keys().next().value;
      if (oldest !== undefined) lastAttachedAccountByBinding.delete(oldest);
    }
    lastAttachedAccountByBinding.set(bindingId, accountRef);
  };
  const forgetAttachedAccount = (bindingId) => {
    if (bindingId) lastAttachedAccountByBinding.delete(bindingId);
  };
  const modelContextWindows = new Map();
  const rememberModelContextWindow = (bindingId, harness, modelId, contextWindowTokens) => {
    if (!modelId || !Number.isSafeInteger(contextWindowTokens) || contextWindowTokens <= 0) return;
    for (const key of [`b:${bindingId}\0${modelId}`, `h:${harness}\0${modelId}`]) {
      if (modelContextWindows.has(key)) {
        modelContextWindows.delete(key);
      } else if (modelContextWindows.size >= MAX_MODEL_WINDOW_CACHE) {
        const oldest = modelContextWindows.keys().next().value;
        if (oldest !== undefined) modelContextWindows.delete(oldest);
      }
      modelContextWindows.set(key, contextWindowTokens);
    }
  };
  const lookupModelContextWindow = (bindingId, harness, modelId) => {
    if (!modelId) return null;
    return modelContextWindows.get(`b:${bindingId}\0${modelId}`)
      ?? modelContextWindows.get(`h:${harness}\0${modelId}`)
      ?? null;
  };
  let closed = false, closing;
  const isTimeoutError = (err, entryObj) => Boolean(
    entryObj?.timedOut
    || err?.isTimeout === true
    || err?.code === "proxy_timeout"
    || err?.code === "ETIMEDOUT"
    || err?.code === "UND_ERR_HEADERS_TIMEOUT"
    || err?.code === "UND_ERR_BODY_TIMEOUT",
  );
  const generic = (res, code, extraHeaders = null) => {
    if (res.destroyed || res.writableEnded) return;
    if (res.headersSent) { res.destroy(); return; }
    const statusCode = code === "proxy_capacity"
      ? 429
      : code === "proxy_protocol_invalid"
        ? 400
        : code === "proxy_timeout"
          ? 504
          : 503;
    const body = JSON.stringify({ error: { code } });
    res.writeHead(statusCode, {
      "content-type": "application/json",
      "content-length": Buffer.byteLength(body),
      "connection": "close",
      "cache-control": "no-store",
      ...(extraHeaders && typeof extraHeaders === "object" ? extraHeaders : {}),
    });
    res.end(body);
    return statusCode;
  };
  const readBoundedErrorBody = (response, maxBytes, signal) => new Promise((resolve, reject) => {
    const chunks = [];
    let length = 0;
    let settled = false;
    const clean = () => {
      response.off("data", onData);
      response.off("end", onEnd);
      response.off("error", onError);
      signal?.removeEventListener("abort", onAbort);
    };
    const finish = (err, result) => {
      if (settled) return;
      settled = true;
      clean();
      if (err) reject(err);
      else resolve(result);
    };
    const onAbort = () => finish(Object.assign(new Error("aborted"), { name: "AbortError", aborted: true }));
    const onError = (err) => finish(err);
    const onData = (chunk) => {
      const buf = Buffer.from(chunk);
      chunks.push(buf);
      length += buf.length;
      if (length > maxBytes) {
        response.pause();
        finish(null, { overflow: true, prefix: Buffer.concat(chunks, length) });
      }
    };
    const onEnd = () => finish(null, { overflow: false, body: Buffer.concat(chunks, length) });
    response.on("data", onData);
    response.once("end", onEnd);
    response.once("error", onError);
    signal?.addEventListener("abort", onAbort, { once: true });
    if (signal?.aborted) onAbort();
  });

  async function run(req, res, entry) {
    let body, permit, outgoing, incoming, responseCompleted = false, rootThreadGuard = null;
    let selected = null;
    let effectiveTraceId = null;
    let effectiveAccountRef = null;
    let retryCount = 0;
    let totalWaitMs = 0;
    let totalSlotWaitMs = 0;
    let finalStatus = null;
    let finalOutcome = "error";
    let lastProviderError = null;
    let upstreamErrorReported = false;
    let requestStartedAt = now();
    const abortUpstream = () => {
      outgoing?.destroy(new ProxyControlError("proxy_unavailable")); incoming?.destroy();
    };
    try {
      selected = route(req);
      effectiveTraceId = selected.traceId ?? `tr_proxy_${randomBytes(6).toString("hex")}`;
      if (maximumBodyBytes !== null && selected.contentLength !== null && selected.contentLength > maximumBodyBytes) {
        throw bodyTooLargeError(selected.contentLength, maximumBodyBytes);
      }
      const baseDestination = destinations[selected.protocol];
      if (!baseDestination) fail("proxy_route_unenforceable");
      const destination = selected.harness === "codex"
        ? resolveCodexUpstream({
            defaultDestination: baseDestination,
            chatgptDestination: chatgptCodexDestination,
            rawHeaders: req.rawHeaders,
          })
        : selected.harness === "opencode"
          ? resolveOpenCodeUpstream({
              providerId: selected.opencodeProvider,
              defaultDestination: baseDestination,
              providerDestinations: opencodeProviderDestinations,
            })
          : selected.harness === "hermes"
            ? resolveHermesUpstream({
                providerId: selected.hermesProvider,
                protocol: selected.protocol,
                providerDestinations: hermesProviderDestinations,
              })
            : selected.harness === "pi"
              ? resolvePiUpstream({
                  providerId: selected.piProvider,
                  protocol: selected.protocol,
                  providerDestinations: piProviderDestinations,
                })
              : baseDestination;
      if (!destination) fail("proxy_route_unenforceable");
      const needsPayloadDigest = typeof state.requiresPayloadDigest === "function"
        ? state.requiresPayloadDigest(selected.token)
        : (selected.method !== "GET" && selected.contentLength !== null && selected.contentLength <= MAX_REQUEST_POSITION_PARSE_BYTES);
      if (selected.method === "GET") {
        body = Buffer.alloc(0);
      } else if (needsPayloadDigest) {
        body = await readBody(req, maximumBodyBytes, entry.controller.signal);
      }
      const admissionDigest = body !== undefined
        ? createHash("sha256").update(body).digest("hex")
        : STREAMED_PAYLOAD_DIGEST;
      permit = await state.admitModelRequest(selected.token, admissionDigest,
        { expectedHarness: selected.harness, signal: entry.controller.signal });
      const stop = () => entry.controller.abort();
      entry.permitAbort = stop; entry.permitSignal = permit.signal;
      permit.signal.addEventListener("abort", stop, { once: true });
      entry.controller.signal.addEventListener("abort", abortUpstream, { once: true });
      if (entry.controller.signal.aborted || permit.signal.aborted) fail("proxy_unavailable");
      const encoding = typeof req.headers["content-encoding"] === "string" ? req.headers["content-encoding"] : "";
      const decisionInjectedAuthorization = (decision) => {
        if (!decision || typeof decision !== "object") return false;
        for (const src of [decision.headers, decision.headersSet]) {
          if (src && typeof src === "object" && !Array.isArray(src)) {
            for (const [k, v] of Object.entries(src)) {
              if (k.toLowerCase() === "authorization" && typeof v === "string" && v.trim()) {
                return true;
              }
            }
          }
        }
        return false;
      };
      const decisionInjectedCredential = (decision) => {
        if (!decision || typeof decision !== "object") return false;
        for (const src of [decision.headers, decision.headersSet]) {
          if (src && typeof src === "object" && !Array.isArray(src)) {
            for (const [k, v] of Object.entries(src)) {
              const lower = k.toLowerCase();
              if ((lower === "authorization" || lower === "x-api-key") && typeof v === "string" && v.trim()) {
                return true;
              }
            }
          }
        }
        return false;
      };
      const bindingId = typeof permit.binding?.bindingId === "string" && permit.binding.bindingId.trim()
        ? permit.binding.bindingId.trim()
        : null;
      const boundAccountRef = typeof permit.binding?.accountRef === "string" && permit.binding.accountRef.trim()
        ? permit.binding.accountRef.trim()
        : null;
      const priorAttachedAccountRef = bindingId ? (lastAttachedAccountByBinding.get(bindingId) ?? null) : null;
      const effectiveBoundAccountRef = boundAccountRef || priorAttachedAccountRef;
      // Evaluate `proxy.request` extension point chain ONLY for credential resolution.
      // Unattached agents pass through byte-for-byte (even if daemon permit evaluation errors);
      // attached accounts (launch-bound OR live-attached) MUST use that exact account or refuse
      // fail-closed (never fall back to host login or another account).
      let effectiveDestination = destination;
      let pluginDecision = null;
      if (typeof proxyRequestEvaluator === "function" && permit.binding) {
        try {
          pluginDecision = await proxyRequestEvaluator({
            agentId: typeof permit.binding.agentId === "string" ? permit.binding.agentId : "",
            sessionId: typeof permit.binding.sessionId === "string" ? permit.binding.sessionId : "",
            harness: selected.harness,
            provider: selected.provider,
            upstreamHost: new URL(destination.origin).host,
            path: selected.path,
            method: selected.method,
          });
        } catch (evalErr) {
          if (effectiveBoundAccountRef) {
            logRefusal({
              reason: "attached_account_unavailable",
              statusCode: 503,
              code: "proxy_unavailable",
              agentId: permit.binding.agentId ?? null,
              sessionId: permit.binding.sessionId ?? null,
              harness: selected.harness,
              provider: selected.provider,
              accountRef: effectiveBoundAccountRef,
              traceId: effectiveTraceId,
              detail: evalErr instanceof Error ? evalErr.message : String(evalErr),
            });
            throw evalErr;
          }
          emitStructuredLog({
            event: "proxy.permit.passthrough_on_error",
            trace_id: effectiveTraceId,
            agent_id: permit.binding.agentId ?? null,
            session_id: permit.binding.sessionId ?? null,
            harness: selected.harness,
            provider: selected.provider,
            reason: "permit_evaluator_error_unattached",
            detail: evalErr instanceof Error ? evalErr.message : String(evalErr),
            outcome: "passthrough",
          });
          pluginDecision = null;
        }
        if (entry.controller.signal.aborted || permit.signal.aborted) fail("proxy_unavailable");
        const denyPolicy = (reason, accountRef, detail = undefined) => {
          logRefusal({
            reason,
            statusCode: 403,
            code: "proxy_policy_denied",
            agentId: permit.binding.agentId ?? null,
            sessionId: permit.binding.sessionId ?? null,
            harness: selected.harness,
            provider: selected.provider,
            accountRef,
            traceId: effectiveTraceId,
            detail,
          });
          if (!res.destroyed && !res.writableEnded && !res.headersSent) {
            const deniedBody = JSON.stringify({ error: { code: "proxy_policy_denied" } });
            res.writeHead(403, {
              "content-type": "application/json",
              "content-length": Buffer.byteLength(deniedBody),
              "connection": "close",
              "cache-control": "no-store",
            });
            res.end(deniedBody);
            finalStatus = 403;
            finalOutcome = "refused";
            responseCompleted = true;
          }
        };
        if (pluginDecision && pluginDecision.allow === false) {
          const deniedAccount = (typeof pluginDecision.accountRef === "string" && pluginDecision.accountRef.trim())
            ? pluginDecision.accountRef.trim()
            : effectiveBoundAccountRef;
          denyPolicy(effectiveBoundAccountRef ? "attached_account_denied" : "policy_denied", deniedAccount);
          return;
        }
        const returnedAccountRef = pluginDecision && typeof pluginDecision === "object"
          && typeof pluginDecision.accountRef === "string" && pluginDecision.accountRef.trim()
          ? pluginDecision.accountRef.trim()
          : null;
        const explicitUnattachedPassthrough = Boolean(
          pluginDecision
          && typeof pluginDecision === "object"
          && pluginDecision.allow === true
          && pluginDecision.passthrough === true
          && !returnedAccountRef,
        );
        if (effectiveBoundAccountRef) {
          if (!pluginDecision || typeof pluginDecision !== "object") {
            logRefusal({
              reason: "attached_account_unverified",
              statusCode: 503,
              code: "proxy_unavailable",
              agentId: permit.binding.agentId ?? null,
              sessionId: permit.binding.sessionId ?? null,
              harness: selected.harness,
              provider: selected.provider,
              accountRef: effectiveBoundAccountRef,
              traceId: effectiveTraceId,
            });
            fail("proxy_unavailable");
          }
          if (!boundAccountRef && explicitUnattachedPassthrough) {
            // Agent was launched unattached, live-attached later, and has now been explicitly
            // detached by the accounts plugin (`allow: true, passthrough: true, accountRef: null`).
            forgetAttachedAccount(bindingId);
          } else if (pluginDecision.passthrough === true || !returnedAccountRef) {
            denyPolicy("attached_account_missing", effectiveBoundAccountRef);
            return;
          }
        }
        if (returnedAccountRef) {
          rememberAttachedAccount(bindingId, returnedAccountRef);
          if (
            (selected.harness === "claude" || selected.harness === "codex")
            && !decisionInjectedCredential(pluginDecision)
          ) {
            denyPolicy("attached_account_no_credentials", returnedAccountRef);
            return;
          }
        }
      }
      const decisionHasAccountRouting = Boolean(
        pluginDecision
        && typeof pluginDecision === "object"
        && pluginDecision.passthrough !== true
        && (
          (typeof pluginDecision.accountRef === "string" && pluginDecision.accountRef.trim())
          || decisionInjectedCredential(pluginDecision)
          || (typeof pluginDecision.upstreamOverride === "string" && pluginDecision.upstreamOverride.trim())
          || (typeof pluginDecision.projectId === "string" && pluginDecision.projectId.trim())
        ),
      );
      const hasAttachedAccount = Boolean(
        boundAccountRef
        || decisionHasAccountRouting
        || (priorAttachedAccountRef && lastAttachedAccountByBinding.has(bindingId)),
      );
      if (!hasAttachedAccount) {
        // Unattached agent: zero credential/header/body/upstream alterations.
        pluginDecision = null;
      } else if (pluginDecision && typeof pluginDecision.upstreamOverride === "string" && pluginDecision.upstreamOverride.trim()) {
        // Split before URL normalization so dot segments, userinfo, queries
        // and fragments still fail the strict origin and base-path checks.
        const match = /^(https?:\/\/[^/?#]+)(\/[^?#]*)?$/.exec(pluginDecision.upstreamOverride.trim());
        if (!match) fail("proxy_protocol_invalid");
        effectiveDestination = upstream(
          { origin: match[1], basePath: match[2]?.replace(/\/$/, "") ?? destination.basePath },
          allowLoopbackHttpForTests,
        );
      }
      const activeRateLimiter = selected.isGenerationRequest ? rateLimitCoordinator : null;
      const needsBodyRewrite = Boolean(
        hasAttachedAccount
        && selected.protocol === "google.cloudcode"
        && selected.method !== "GET"
        && typeof pluginDecision?.projectId === "string"
        && pluginDecision.projectId.trim(),
      );
      const shouldStreamRequest = Boolean(
        body === undefined
        && selected.method !== "GET"
        && !needsBodyRewrite
        && !activeRateLimiter,
      );
      if (!shouldStreamRequest && body === undefined) {
        body = await readBody(req, maximumBodyBytes, entry.controller.signal);
      }
      let originalInput;
      // Optional hook engine stays observe-only by default (no body mutation in pass-through mode).
      if (!shouldStreamRequest && selected.applyHooks && hookEngine && typeof hookEngine.transformBeforeRequest === "function") {
        const currentBinding = permit.binding ?? null;
        if (currentBinding) {
          const transformed = await hookEngine.transformBeforeRequest({
            protocol: selected.protocol,
            binding: currentBinding,
            bodyBuffer: body,
            contentEncoding: encoding,
          });
          if (transformed?.bodyBuffer && transformed.bodyBuffer !== body) {
            originalInput = inspectModelInput(body, selected, encoding, true);
            body.fill(0);
            body = transformed.bodyBuffer;
          }
        }
      }
      const buildForwardBody = (rawBody, decision) => {
        if (
          !hasAttachedAccount
          || selected.protocol !== "google.cloudcode"
          || selected.method === "GET"
          || !rawBody
          || rawBody.length === 0
          || !decision
          || typeof decision.projectId !== "string"
          || !decision.projectId.trim()
        ) {
          return rawBody;
        }
        const targetProject = decision.projectId.trim();
        const enc = typeof req.headers["content-encoding"] === "string"
          ? req.headers["content-encoding"].trim().toLowerCase()
          : "";
        let decoded = rawBody;
        try {
          if (!enc || enc === "identity") {
            decoded = rawBody;
          } else if (enc === "gzip" || enc === "x-gzip") {
            decoded = gunzipSync(rawBody);
          } else if (enc === "deflate") {
            decoded = inflateSync(rawBody);
          } else if (enc === "br") {
            decoded = brotliDecompressSync(rawBody);
          } else {
            return rawBody;
          }
          const parsed = JSON.parse(decoded.toString("utf8"));
          if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
            return rawBody;
          }
          const hasCloudAiCompanionProject = Object.prototype.hasOwnProperty.call(
            parsed,
            "cloudaicompanionProject",
          );
          const hasProject = Object.prototype.hasOwnProperty.call(parsed, "project");
          const endpointAcceptsProject =
            isAntigravityGenerationEndpoint(selected.path)
            || isAntigravityQuotaEndpoint(selected.path)
            || isAntigravityModelsEndpoint(selected.path);
          let mutated = false;
          if (hasCloudAiCompanionProject) {
            parsed.cloudaicompanionProject = targetProject;
            mutated = true;
          }
          if (hasProject || (endpointAcceptsProject && !hasCloudAiCompanionProject)) {
            parsed.project = targetProject;
            mutated = true;
          }
          if (!mutated) {
            return rawBody;
          }
          const rewritten = Buffer.from(JSON.stringify(parsed), "utf8");
          if (!enc || enc === "identity") return rewritten;
          if (enc === "gzip" || enc === "x-gzip") return gzipSync(rewritten);
          if (enc === "deflate") return deflateSync(rewritten);
          if (enc === "br") return brotliCompressSync(rewritten);
          return rawBody;
        } catch {
          // Non-JSON or decode failure: forward untouched.
        }
        return rawBody;
      };
      const buildForwardHeaders = (dest, decision, bodyLen) => {
        const hdrs = selected.method === "GET"
          ? [...selected.headers, "host", new URL(dest.origin).host]
          : (bodyLen !== null && bodyLen !== undefined
            ? [...selected.headers, "content-length", String(bodyLen), "host", new URL(dest.origin).host]
            : [...selected.headers, "host", new URL(dest.origin).host]);
        if (hasAttachedAccount && decision && typeof decision === "object") {
          const unsetSet = new Set(
            Array.isArray(decision.headersUnset)
              ? decision.headersUnset.map(h => String(h).toLowerCase())
              : [],
          );
          const setMap = new Map();
          for (const src of [decision.headers, decision.headersSet]) {
            if (src && typeof src === "object" && !Array.isArray(src)) {
              for (const [k, v] of Object.entries(src)) {
                if (typeof v === "string") {
                  setMap.set(k.toLowerCase(), [k, v]);
                }
              }
            }
          }
          if (selected.harness === "claude" && setMap.has("anthropic-beta")) {
            const [name, required] = setMap.get("anthropic-beta");
            const values = [];
            for (let i = 0; i < hdrs.length; i += 2) {
              if (hdrs[i].toLowerCase() === "anthropic-beta") values.push(hdrs[i + 1]);
            }
            values.push(required);
            const tokens = values.join(",").split(",").map(s => s.trim()).filter(Boolean);
            setMap.set("anthropic-beta", [name, [...new Set(tokens)].join(",")]);
          }
          if (unsetSet.size > 0 || setMap.size > 0) {
            const filtered = [];
            for (let i = 0; i + 1 < hdrs.length; i += 2) {
              const nameLower = String(hdrs[i]).toLowerCase();
              if (unsetSet.has(nameLower) || setMap.has(nameLower)) continue;
              filtered.push(hdrs[i], hdrs[i + 1]);
            }
            for (const [origName, val] of setMap.values()) {
              filtered.push(origName, val);
            }
            hdrs.length = 0;
            hdrs.push(...filtered);
          }
        }
        return hdrs;
      };
      let activeDecision = pluginDecision;
      let forwardBody = shouldStreamRequest ? null : buildForwardBody(body, activeDecision);
      let forwardHeaders = shouldStreamRequest
        ? buildForwardHeaders(effectiveDestination, activeDecision, selected.rawContentLength)
        : buildForwardHeaders(effectiveDestination, activeDecision, forwardBody.length);
      let effectiveBasePath = effectiveDestination.basePath;
      if (selected.observeClaudeQuota && effectiveBasePath === "/v1") {
        effectiveBasePath = "";
      } else if (selected.observeCodexQuota && effectiveBasePath.endsWith("/codex")) {
        effectiveBasePath = effectiveBasePath.slice(0, -"/codex".length);
      }
      const url = effectiveDestination.origin + effectiveBasePath + selected.path;
      // No await separates final authority claim, harness check and request construction.
      const authority = permit.claim();
      if (authority.binding.harness !== selected.harness) fail("proxy_binding_conflict");
      const correlation = {
        agentId: typeof authority.binding.agentId === "string" ? authority.binding.agentId : null,
        sessionId: typeof authority.binding.sessionId === "string" ? authority.binding.sessionId : null,
        clientMessageId: selected.clientMessageId,
        traceId: selected.traceId,
        provider: selected.provider,
        harness: selected.harness,
      };
      requestStartedAt = now();
      let requestBytes = shouldStreamRequest ? (selected.contentLength ?? 0) : forwardBody.length;
      let requestModel = (!shouldStreamRequest && selected.method === "POST")
        ? extractRequestModelId(body)
        : null;
      let inputSeenEmitted = false;
      let allowClaudeTextPreview = false;
      const emitObservedInputSeen = (bodyForInspect, inspectTruncated = false) => {
        if (inputSeenEmitted || selected.method !== "POST") return;
        inputSeenEmitted = true;
        const inputSeenTs = now();
        if (inspectTruncated) {
          allowClaudeTextPreview = false;
          if (selected.applyHooks && !selected.observeAntigravityQuota) {
            emitEvent({
              kind: "input_seen",
              tier: "proxy",
              ...correlation,
              status: null,
              errorKind: null,
              retryAfterMs: null,
              ts: inputSeenTs,
            });
          }
          return;
        }
        const inspectedPosition = inspectModelInput(bodyForInspect, selected, encoding, selected.applyHooks);
        const claudePreviewInfo = !inspectedPosition.sideRequest && onEvent
          ? inspectClaudePreviewRequest(bodyForInspect, selected, encoding)
          : null;
        if (claudePreviewInfo) {
          rootThreadGuard = claudeRootThreadTracker.begin(
            authority.binding.bindingId,
            claudePreviewInfo,
          );
        }
        allowClaudeTextPreview = Boolean(
          rootThreadGuard?.allowPreview && correlation.sessionId && onEvent,
        );
        const userTextSha256 = !originalInput || originalInput.userTextSha256 === inspectedPosition.userTextSha256
          ? inspectedPosition.userTextSha256 : null;
        const proxyIndex = inspectedPosition.sideRequest
          ? null
          : proxyPositionTracker.assign(
            correlation.sessionId,
            inspectedPosition.index,
            correlation.clientMessageId,
          );
        if (!inspectedPosition.sideRequest) {
          emitEvent({
            kind: "input_seen",
            tier: "proxy",
            ...correlation,
            ...(userTextSha256 ? { userTextSha256 } : {}),
            ...(proxyIndex !== null ? { nativePosition: { index: proxyIndex, tsMs: inputSeenTs } } : {}),
            status: null,
            errorKind: null,
            retryAfterMs: null,
            ts: inputSeenTs,
          });
        }
      };
      if (!shouldStreamRequest) {
        emitObservedInputSeen(body, false);
      }
      effectiveAccountRef = (typeof pluginDecision?.accountRef === "string" && pluginDecision.accountRef.trim())
        ? pluginDecision.accountRef.trim()
        : (typeof authority.binding.accountRef === "string" && authority.binding.accountRef.trim()
          ? authority.binding.accountRef.trim()
          : null);
      const accountKey = effectiveAccountRef
        ? `account:${selected.provider}:${effectiveAccountRef}`
        : `binding:${selected.provider}:${selected.harness}:${authority.binding.bindingId ?? authority.binding.sessionId ?? authority.binding.agentId ?? "default"}`;
      const modelKey = requestModel ?? "*";
      const isCompactCall = selected.path.startsWith("/responses/compact");
      const shouldObserveTraffic = Boolean(
        trafficObserver && typeof trafficObserver.beginAttempt === "function"
        && selected.method === "POST"
        && !selected.observeAntigravityQuota
        && (selected.applyHooks || isCompactCall),
      );
      let trafficAttempt = null;
      if (shouldObserveTraffic && !shouldStreamRequest) {
        try {
          trafficAttempt = trafficObserver.beginAttempt({
            bindingId: authority.binding.bindingId,
            agentId: authority.binding.agentId,
            harness: selected.harness,
            protocol: selected.protocol,
            compactCall: isCompactCall,
            requestBytes,
            bodyBuffer: body,
            submittedAtMs: requestStartedAt,
          });
        } catch {
          trafficAttempt = null;
        }
      }
      const request = effectiveDestination.tls ? httpsRequest : httpRequest;
      const getEffectiveAccountRef = () =>
        (typeof activeDecision?.accountRef === "string" && activeDecision.accountRef.trim()
          ? activeDecision.accountRef.trim()
          : null) ?? authority.binding.accountRef ?? null;
      const effectiveLoginHandle = () =>
        (typeof activeDecision?.loginHandle === "string" && activeDecision.loginHandle.trim()
          ? activeDecision.loginHandle.trim()
          : null);
      effectiveAccountRef = getEffectiveAccountRef();
      let upstreamErrorReported = false;
      let responseBytesSent = false;
      const reportUpstreamError = (status, errorKind, retryAfterMs = null, extra = null) => {
        if (upstreamErrorReported) return;
        upstreamErrorReported = true;
        const loginHandle = effectiveLoginHandle();
        emitEvent({
          kind: "proxy_error",
          tier: "proxy",
          ...correlation,
          accountRef: getEffectiveAccountRef(),
          ...(loginHandle ? { accountLoginHandle: loginHandle } : {}),
          status,
          errorKind,
          retryAfterMs,
          ...(retryCount > 0 ? { retryCount } : {}),
          ...(totalWaitMs > 0 ? { waitMs: totalWaitMs } : {}),
          ...(extra && typeof extra === "object" ? extra : {}),
          ts: now(),
        });
        if (typeof status === "number" && status >= 500 && status <= 599) {
          recordDegradedSignal("upstream_5xx", status, correlation);
        }
      };
      const emitRateLimitWait = (waitMs, statusCode, attemptNum, overrideErrorKind = null) => {
        const waitSec = Math.max(1, Math.ceil(waitMs / 1000));
        const resolvedErrorKind = overrideErrorKind
          ?? (statusCode === 529 || statusCode === 503
            ? "overload"
            : typeof statusCode === "number" && statusCode >= 500
              ? "server_error"
              : statusCode === null || statusCode === undefined
                ? "network"
                : "rate_limit");
        const reason = resolvedErrorKind === "network" || resolvedErrorKind === "timeout"
          ? `${selected.provider} ${resolvedErrorKind === "timeout" ? "request timed out" : "connection error"}, retrying in ${waitSec}s`
          : resolvedErrorKind === "server_error"
            ? `${selected.provider} server error (${statusCode}), retrying in ${waitSec}s`
            : `rate limited, waiting ${waitSec}s`;
        const acctRef = getEffectiveAccountRef();
        emitEvent({
          kind: "rate_limit_wait",
          lane: "delivery",
          tier: "proxy",
          ...correlation,
          traceId: effectiveTraceId,
          accountRef: acctRef,
          model: requestModel,
          status: statusCode ?? null,
          errorKind: resolvedErrorKind,
          retryCount: attemptNum,
          waitMs,
          retryAfterMs: waitMs,
          reason,
          ts: now(),
        });
        emitStructuredLog({
          event: "proxy.rate_limit.wait",
          trace_id: effectiveTraceId,
          account: acctRef ?? "unassigned",
          provider: selected.provider,
          harness: selected.harness,
          retry_count: attemptNum,
          wait_ms: waitMs,
          status: statusCode ?? null,
          error_kind: resolvedErrorKind,
          reason,
        });
      };
      const writeBufferedProviderError = (providerErr, errorExtra = null) => {
        if (res.destroyed || res.writableEnded || res.headersSent) return false;
        const errKind = classifyUpstreamStatus(providerErr.statusCode);
        if (errKind) {
          reportUpstreamError(providerErr.statusCode, errKind, providerErr.retryAfterMs ?? null, errorExtra);
        }
        responseBytesSent = true;
        res.writeHead(providerErr.statusCode, providerErr.headers);
        res.end(providerErr.body);
        finalStatus = providerErr.statusCode;
        finalOutcome = (providerErr.statusCode === 429 || providerErr.statusCode === 529) ? "rate_limited" : "error";
        responseCompleted = true;
        const latencyMs = Math.max(0, now() - requestStartedAt);
        if (trafficAttempt) {
          try {
            trafficAttempt.finish({
              statusCode: providerErr.statusCode,
              bytesIn: providerErr.body.length,
              upstreamTerminated: "complete",
              downstreamDelivered: true,
              finishedAtMs: now(),
            });
          } catch { /* passive */ }
        }
        if (metricsCollector && typeof metricsCollector.recordModelRequest === "function") {
          try {
            metricsCollector.recordModelRequest({
              agentId: authority.binding.agentId,
              bindingId: authority.binding.bindingId,
              harness: selected.harness,
              accountRef: getEffectiveAccountRef(),
              latencyMs,
              bytesOut: requestBytes,
              bytesIn: providerErr.body.length,
              statusCode: providerErr.statusCode,
              error: false,
            });
          } catch { /* passive */ }
        }
        return true;
      };
      const writeLocalSlotContention = (retryAfterMs) => {
        if (res.destroyed || res.writableEnded || res.headersSent) return false;
        const clampedRetryMs = Math.max(1_000, retryAfterMs || 1_000);
        const retrySec = Math.max(1, Math.ceil(clampedRetryMs / 1000));
        const reason = `local account concurrency slot busy; retry in ${retrySec}s`;
        const acctRef = getEffectiveAccountRef();
        const bodyBuf = Buffer.from(JSON.stringify({
          error: {
            type: "rate_limit_error",
            code: "local_slot_contention",
            message: `Local account concurrency slot busy; retry after ${retrySec}s`,
          },
        }));
        emitEvent({
          kind: "rate_limit_wait",
          lane: "delivery",
          tier: "proxy",
          ...correlation,
          traceId: effectiveTraceId,
          accountRef: acctRef,
          model: requestModel,
          status: null,
          errorKind: "local_contention",
          localContention: true,
          retryCount,
          waitMs: totalWaitMs,
          retryAfterMs: clampedRetryMs,
          reason,
          ts: now(),
        });
        emitStructuredLog({
          event: "proxy.slot.contention",
          trace_id: effectiveTraceId,
          account: acctRef ?? "unassigned",
          provider: selected.provider,
          harness: selected.harness,
          retry_count: retryCount,
          wait_ms: totalWaitMs,
          retry_after_ms: clampedRetryMs,
          status: 429,
          error_kind: "local_contention",
          reason,
        });
        responseBytesSent = true;
        res.writeHead(429, [
          "content-type", "application/json",
          "content-length", String(bodyBuf.length),
          "retry-after", String(retrySec),
          "cache-control", "no-store",
        ]);
        res.end(bodyBuf);
        finalStatus = 429;
        finalOutcome = "local_contention";
        responseCompleted = true;
        const latencyMs = Math.max(0, now() - requestStartedAt);
        if (trafficAttempt) {
          try {
            trafficAttempt.finish({
              statusCode: 429,
              bytesIn: bodyBuf.length,
              upstreamTerminated: "not_reached",
              downstreamDelivered: true,
              finishedAtMs: now(),
            });
          } catch { /* passive */ }
        }
        if (metricsCollector && typeof metricsCollector.recordModelRequest === "function") {
          try {
            metricsCollector.recordModelRequest({
              agentId: authority.binding.agentId,
              bindingId: authority.binding.bindingId,
              harness: selected.harness,
              accountRef: acctRef,
              latencyMs,
              bytesOut: requestBytes,
              bytesIn: bodyBuf.length,
              statusCode: 429,
              error: false,
            });
          } catch { /* passive */ }
        }
        return true;
      };
      const canAttemptReactive401Refresh = () => Boolean(
        hasAttachedAccount
        && typeof proxyRequestEvaluator === "function"
        && permit.binding
        && (selected.harness === "claude"
          || selected.harness === "codex"
          || (selected.protocol === "google.cloudcode" && decisionInjectedAuthorization(activeDecision))),
      );
      const isPotentiallyRetryableStatus = (statusCode) => isRetryableUpstreamStatus(statusCode);
      const sendUpstreamAttempt = (useFreshSocket, allowAuth401Retry, replayBodyOverride = null) => new Promise((resolve, reject) => {
        const useBufferedBody = replayBodyOverride !== null || !shouldStreamRequest;
        const activeBody = replayBodyOverride !== null ? replayBodyOverride : forwardBody;
        const attemptHeaders = replayBodyOverride !== null
          ? buildForwardHeaders(effectiveDestination, activeDecision, replayBodyOverride.length)
          : forwardHeaders;
        const attemptAgent = useFreshSocket
          ? false
          : getUpstreamAgent(effectiveDestination.origin, effectiveDestination.origin.startsWith("https://") ? "https:" : "http:");
        let replayChunks = (!useBufferedBody && allowAuth401Retry && canAttemptReactive401Refresh()) ? [] : null;
        let replayBytes = 0;
        let replayOverflow = false;
        let replayComplete = false;
        let replayBuffer = null;
        const clearReplay = () => {
          if (replayChunks) {
            for (const c of replayChunks) c.fill(0);
            replayChunks = null;
          }
          if (replayBuffer) {
            replayBuffer.fill(0);
            replayBuffer = null;
          }
        };
        let cleanupReqStream = null;
        const attemptReq = request(url, { method: selected.method, headers: attemptHeaders,
          agent: attemptAgent,
          maxHeaderSize: HEADER_BYTES, signal: entry.controller.signal, rejectUnauthorized: true }, response => {
          incoming = response;
          if (response.statusCode >= 300 && response.statusCode < 400) {
            clearReplay();
            cleanupReqStream?.();
            incoming.destroy(); reject(new ProxyControlError("proxy_route_unenforceable")); return;
          }
          // On upstream 401 for an attached account, refresh in place ONCE and retry once.
          if (
            response.statusCode === 401
            && allowAuth401Retry
            && canAttemptReactive401Refresh()
            && !res.headersSent
            && (useBufferedBody || (replayComplete && !replayOverflow && replayBuffer !== null))
          ) {
            const retryPayload = useBufferedBody ? null : replayBuffer;
            replayBuffer = null;
            clearReplay();
            cleanupReqStream?.();
            incoming.resume();
            incoming.destroy();
            incoming = null;
            reject(Object.assign(new Error("retry_after_401"), { retryAfter401: true, replayBody: retryPayload }));
            return;
          }
          clearReplay();
          const streamResponseToClient = (responseHeaders, prefixBuffer = null) => {
            if (response.statusCode >= 200 && response.statusCode < 300) {
              activeRateLimiter?.recordSuccess(accountKey, modelKey);
              if (selected.protocol === "google.cloudcode" && selected.isGenerationRequest &&
                  activeDecision?.allow === true && activeDecision.accountRef) {
                try {
                  refreshQuota(effectiveDestination, attemptHeaders, authority.binding, getEffectiveAccountRef());
                } catch { /* Quota refresh must never interrupt a generation. */ }
              }
            }
            const errorKind = classifyUpstreamStatus(response.statusCode);
            if (errorKind) {
              reportUpstreamError(response.statusCode, errorKind, parseRetryAfterMs(response.headers["retry-after"]));
            }
            const effectiveQuotaObserver = quotaObserver ?? metricsCollector?.quotaObserver ?? null;
            if (effectiveQuotaObserver && typeof effectiveQuotaObserver.observe === "function") {
              try {
                const quotaRecord = effectiveQuotaObserver.observe({
                  bindingId: authority.binding.bindingId,
                  harness: selected.harness,
                  accountRef: getEffectiveAccountRef(),
                  rawHeaders: response.rawHeaders,
                });
                if (quotaRecord) {
                  const loginHandle = effectiveLoginHandle();
                  emitEvent({
                    kind: "quota_observed",
                    lane: "analytics",
                    agentId: authority.binding.agentId,
                    sessionId: authority.binding.sessionId,
                    provider: selected.provider,
                    harness: selected.harness,
                    accountRef: getEffectiveAccountRef(),
                    ...(loginHandle ? { accountLoginHandle: loginHandle } : {}),
                    windows: quotaRecord.windows,
                    retryAfterSec: quotaRecord.retryAfterSec,
                    ts: quotaRecord.observedAtMs,
                  });
                }
              } catch (err) {
                // Passive quota observation must never fail model traffic, but errors are logged.
                process.stderr.write(
                  `[nexus-proxy] quota observation error: ${err instanceof Error ? err.message : String(err)}\n`,
                );
              }
            }
            const responseLength = response.headers["content-length"];
            if (responseLength !== undefined && !/^(?:0|[1-9]\d*)$/.test(responseLength)) {
              fail("proxy_protocol_invalid");
            }
            if (maximumResponseBytes !== null && responseLength !== undefined && Number(responseLength) > maximumResponseBytes) {
              logRefusal({
                reason: "response_body_too_large",
                statusCode: 429,
                code: "proxy_capacity",
                agentId: authority.binding.agentId ?? null,
                sessionId: authority.binding.sessionId ?? null,
                harness: selected.harness,
                provider: selected.provider,
                accountRef: getEffectiveAccountRef(),
                bytes: Number(responseLength),
                limit: maximumResponseBytes,
                traceId: effectiveTraceId,
              });
              fail("proxy_capacity");
            }
            responseBytesSent = true;
            res.writeHead(response.statusCode, responseHeaders);
            finalStatus = response.statusCode;
            finalOutcome = response.statusCode >= 200 && response.statusCode < 300
              ? "ok"
              : (response.statusCode === 429 || response.statusCode === 529 ? "rate_limited" : "error");
            let size = 0;
            if (prefixBuffer && prefixBuffer.length > 0) {
              size += prefixBuffer.length;
              if (maximumResponseBytes !== null && size > maximumResponseBytes) fail("proxy_capacity");
              res.write(prefixBuffer);
              response.resume();
            }
            const MAX_PASSIVE_DECODED_BYTES = 4 * 1024 * 1024;
            const contentType = String(response.headers["content-type"] ?? "").toLowerCase();
            const contentEncoding = String(response.headers["content-encoding"] ?? "").toLowerCase().trim();
            const isSse = contentType.includes("text/event-stream") || (contentType === "" && selected.applyHooks);
            const isJson = contentType.includes("application/json");
            let sseLineBuf = "";
            const jsonChunks = [];
            let jsonCaptureBytes = 0;
            let decodedBytes = 0;
            let meteringAborted = false;
            const observedUsage = { inputTokens: 0, outputTokens: 0, cacheReadTokens: 0, cacheWriteTokens: 0, model: null, seen: false };
            const previewTapEnabled = allowClaudeTextPreview
              && isSse
              && response.statusCode >= 200
              && response.statusCode < 300;
            const previewState = previewTapEnabled
              ? {
                  previewId: null,
                  textBlockIndices: new Set(),
                  seq: 0,
                  emittedCodePoints: 0,
                  pendingDelta: "",
                  timer: null,
                  emittedAny: false,
                  finished: false,
                }
              : null;
            const clearPreviewTimer = () => {
              if (previewState?.timer) {
                clearTimeout(previewState.timer);
                previewState.timer = null;
              }
            };
            const flushPreview = (done = false) => {
              if (!previewState || previewState.finished) return;
              clearPreviewTimer();
              if (!previewState.previewId) {
                if (!done) return;
                previewState.finished = true;
                return;
              }
              const delta = previewState.pendingDelta;
              previewState.pendingDelta = "";
              if (delta.length === 0 && !done) return;
              if (delta.length === 0 && done && !previewState.emittedAny) {
                previewState.finished = true;
                return;
              }
              const offset = previewState.emittedCodePoints;
              const deltaCodePoints = countCodePoints(delta);
              const seq = previewState.seq;
              previewState.seq += 1;
              previewState.emittedCodePoints += deltaCodePoints;
              previewState.emittedAny = true;
              if (done) previewState.finished = true;
              emitEvent({
                kind: "text_preview",
                lane: "preview",
                agentId: correlation.agentId,
                sessionId: correlation.sessionId,
                previewId: previewState.previewId,
                seq,
                offset,
                delta,
                done,
                ts: now(),
              });
            };
            const abortPreview = () => {
              if (!previewState || previewState.finished) return;
              clearPreviewTimer();
              previewState.pendingDelta = "";
              previewState.finished = true;
              if (!previewState.emittedAny || !previewState.previewId) return;
              emitEvent({
                kind: "text_preview_clear",
                lane: "preview",
                agentId: correlation.agentId,
                sessionId: correlation.sessionId,
                previewId: previewState.previewId,
                reason: "stream_abort",
                ts: now(),
              });
            };
            const observePreviewSseEvent = evt => {
              if (!previewState || previewState.finished || !evt || typeof evt !== "object") return;
              if (evt.type === "message_start") {
                previewState.previewId = sanitizePreviewId(evt?.message?.id) ?? `prev_${randomUUID()}`;
                previewState.textBlockIndices.clear();
                return;
              }
              if (evt.type === "content_block_start") {
                if (evt?.content_block?.type === "text" && Number.isInteger(evt.index)) {
                  previewState.textBlockIndices.add(evt.index);
                }
                return;
              }
              if (evt.type === "content_block_delta") {
                if (evt?.delta?.type !== "text_delta" || typeof evt?.delta?.text !== "string" || evt.delta.text.length === 0) {
                  return;
                }
                if (previewState.textBlockIndices.size > 0 && !previewState.textBlockIndices.has(evt.index)) {
                  return;
                }
                if (!previewState.previewId) {
                  previewState.previewId = `prev_${randomUUID()}`;
                }
                previewState.pendingDelta += evt.delta.text;
                if (previewState.seq === 0 || Buffer.byteLength(previewState.pendingDelta, "utf8") >= PREVIEW_COALESCE_BYTES) {
                  flushPreview(false);
                } else if (!previewState.timer) {
                  previewState.timer = setTimeout(() => {
                    previewState.timer = null;
                    flushPreview(false);
                  }, PREVIEW_COALESCE_MS);
                  previewState.timer.unref?.();
                }
                return;
              }
              if (evt.type === "content_block_stop") {
                if (Number.isInteger(evt.index) && previewState.textBlockIndices.has(evt.index)) {
                  flushPreview(false);
                }
                return;
              }
              if (evt.type === "message_stop") {
                flushPreview(true);
              }
            };
            const mergeUsage = u => {
              if (!u || typeof u !== "object") return;
              if (typeof u.input_tokens === "number") { observedUsage.inputTokens = Math.max(observedUsage.inputTokens, u.input_tokens); observedUsage.seen = true; }
              if (typeof u.output_tokens === "number") { observedUsage.outputTokens = Math.max(observedUsage.outputTokens, u.output_tokens); observedUsage.seen = true; }
              if (typeof u.cache_read_input_tokens === "number") { observedUsage.cacheReadTokens = Math.max(observedUsage.cacheReadTokens, u.cache_read_input_tokens); observedUsage.seen = true; }
              if (typeof u.cache_creation_input_tokens === "number") { observedUsage.cacheWriteTokens = Math.max(observedUsage.cacheWriteTokens, u.cache_creation_input_tokens); observedUsage.seen = true; }
              if (typeof u.prompt_tokens === "number") { observedUsage.inputTokens = Math.max(observedUsage.inputTokens, u.prompt_tokens); observedUsage.seen = true; }
              if (typeof u.completion_tokens === "number") { observedUsage.outputTokens = Math.max(observedUsage.outputTokens, u.completion_tokens); observedUsage.seen = true; }
            };
            const tapSseLine = line => {
              if (!line.startsWith("data:")) return;
              const raw = line.slice(5).trim();
              if (!raw || raw === "[DONE]" || raw.length > 512 * 1024) return;
              try {
                const evt = JSON.parse(raw);
                if (previewState) {
                  try { observePreviewSseEvent(evt); } catch { /* passive */ }
                }
                if (trafficAttempt) {
                  try { trafficAttempt.observeEvent(evt, Date.now()); } catch { /* passive */ }
                }
                const sseModel = extractResponseModelId(evt);
                if (sseModel) observedUsage.model = sseModel;
                if (evt?.message?.usage) mergeUsage(evt.message.usage);
                if (evt?.usage) mergeUsage(evt.usage);
                if (evt?.response?.usage) mergeUsage(evt.response.usage);
                const codexUsage = extractCodexResponsesUsage(evt);
                if (codexUsage) {
                  observedUsage.inputTokens = Math.max(observedUsage.inputTokens, codexUsage.inputTokens);
                  observedUsage.outputTokens = Math.max(observedUsage.outputTokens, codexUsage.outputTokens);
                  observedUsage.cacheReadTokens = Math.max(observedUsage.cacheReadTokens, codexUsage.cacheReadTokens);
                  observedUsage.cacheWriteTokens = Math.max(observedUsage.cacheWriteTokens, codexUsage.cacheCreationTokens);
                  observedUsage.seen = true;
                }
                const chatUsage = extractOpenAiChatUsage(evt);
                if (chatUsage) {
                  observedUsage.inputTokens = Math.max(observedUsage.inputTokens, chatUsage.inputTokens);
                  observedUsage.outputTokens = Math.max(observedUsage.outputTokens, chatUsage.outputTokens);
                  observedUsage.cacheReadTokens = Math.max(observedUsage.cacheReadTokens, chatUsage.cacheReadTokens);
                  observedUsage.seen = true;
                }
                const agyUsage = extractAntigravityUsage(evt);
                if (agyUsage) {
                  observedUsage.inputTokens = Math.max(observedUsage.inputTokens, agyUsage.inputTokens);
                  observedUsage.outputTokens = Math.max(observedUsage.outputTokens, agyUsage.outputTokens);
                  observedUsage.cacheReadTokens = Math.max(observedUsage.cacheReadTokens, agyUsage.cacheReadTokens);
                  observedUsage.seen = true;
                }
              } catch {
                if (trafficAttempt) {
                  try { trafficAttempt.markIncompleteDecoding(); } catch { /* passive */ }
                }
                /* passive */
              }
            };
            let decoder = null;
            let decoderDone = Promise.resolve();
            const abortMetering = () => {
              if (meteringAborted) return;
              meteringAborted = true;
              if (previewState && !previewState.finished) abortPreview();
              const activeDecoder = decoder;
              decoder = null;
              sseLineBuf = "";
              jsonChunks.length = 0;
              try {
                activeDecoder?.destroy();
              } catch {
                // SAFE-IGNORE: passive decompressor may already be destroyed during metering abort
              }
            };
            const feedDecoded = chunk => {
              if (meteringAborted) return;
              try {
                decodedBytes += chunk.length;
                if (decodedBytes > MAX_PASSIVE_DECODED_BYTES) {
                  abortMetering();
                  return;
                }
                if (isSse) {
                  sseLineBuf += chunk.toString("utf8");
                  if (sseLineBuf.length > 1024 * 1024) sseLineBuf = sseLineBuf.slice(-262_144);
                  let nl;
                  while ((nl = sseLineBuf.indexOf("\n")) !== -1) {
                    tapSseLine(sseLineBuf.slice(0, nl).trimEnd());
                    sseLineBuf = sseLineBuf.slice(nl + 1);
                  }
                } else if (isJson && jsonCaptureBytes + chunk.length <= 524_288) {
                  jsonChunks.push(Buffer.from(chunk));
                  jsonCaptureBytes += chunk.length;
                }
              } catch { abortMetering(); }
            };
            const shouldMeter = Boolean(metricsCollector || trafficAttempt || onEvent);
            if (shouldMeter && (isSse || isJson)) {
              decoder = createPassiveDecompressor(contentEncoding, { maxOutputLength: MAX_PASSIVE_DECODED_BYTES });
              if (decoder) {
                decoder.on("data", feedDecoded);
                decoderDone = new Promise(done => {
                  decoder.once("end", done);
                  decoder.once("error", () => { abortMetering(); done(); });
                  decoder.once("close", done);
                });
              }
            }
            const limiter = new Transform({ transform(chunk, _encoding, callback) {
              size += chunk.length;
              if (maximumResponseBytes !== null && size > maximumResponseBytes) {
                logRefusal({
                  reason: "response_body_too_large",
                  statusCode: 429,
                  code: "proxy_capacity",
                  agentId: authority.binding.agentId ?? null,
                  sessionId: authority.binding.sessionId ?? null,
                  harness: selected.harness,
                  provider: selected.provider,
                  accountRef: getEffectiveAccountRef(),
                  bytes: size,
                  limit: maximumResponseBytes,
                  traceId: effectiveTraceId,
                });
                callback(new ProxyControlError("proxy_capacity"));
                return;
              }
              if (!meteringAborted && shouldMeter && (isSse || isJson)) {
                try {
                  if (trafficAttempt) trafficAttempt.markFirstResponse(Date.now());
                  if (decoder) decoder.write(chunk);
                  else feedDecoded(chunk);
                } catch { abortMetering(); }
              }
              callback(null, chunk);
            } });
            let metricsRecorded = false;
            const finalizeMetrics = async (earlyAbort = false) => {
              if (metricsRecorded || !shouldMeter) return;
              metricsRecorded = true;
              try {
                if (decoder && !meteringAborted) {
                  const activeDecoder = decoder;
                  let drainTimer;
                  try {
                    activeDecoder.end();
                    await Promise.race([
                      decoderDone,
                      new Promise(r => {
                        drainTimer = setTimeout(() => { abortMetering(); r(); }, 250);
                        drainTimer.unref?.();
                      }),
                    ]);
                  } finally {
                    clearTimeout(drainTimer);
                  }
                }
                if (!meteringAborted && isSse && sseLineBuf.trim()) tapSseLine(sseLineBuf.trim());
                if (previewState) {
                  if (earlyAbort) abortPreview();
                  else flushPreview(true);
                }
                if (!meteringAborted && isJson && jsonChunks.length > 0) {
                  try {
                    const parsed = JSON.parse(Buffer.concat(jsonChunks).toString("utf8"));
                    if (trafficAttempt) {
                      try { trafficAttempt.observeEvent(parsed, Date.now()); } catch { /* passive */ }
                    }
                    const respModel = extractResponseModelId(parsed);
                    if (respModel) observedUsage.model = respModel;
                    if (parsed?.usage) mergeUsage(parsed.usage);
                    const codexUsage = extractCodexResponsesUsage(parsed);
                    if (codexUsage) {
                      observedUsage.inputTokens = Math.max(observedUsage.inputTokens, codexUsage.inputTokens);
                      observedUsage.outputTokens = Math.max(observedUsage.outputTokens, codexUsage.outputTokens);
                      observedUsage.cacheReadTokens = Math.max(observedUsage.cacheReadTokens, codexUsage.cacheReadTokens);
                      observedUsage.cacheWriteTokens = Math.max(observedUsage.cacheWriteTokens, codexUsage.cacheCreationTokens);
                      observedUsage.seen = true;
                    }
                    const chatUsage = extractOpenAiChatUsage(parsed);
                    if (chatUsage) {
                      observedUsage.inputTokens = Math.max(observedUsage.inputTokens, chatUsage.inputTokens);
                      observedUsage.outputTokens = Math.max(observedUsage.outputTokens, chatUsage.outputTokens);
                      observedUsage.cacheReadTokens = Math.max(observedUsage.cacheReadTokens, chatUsage.cacheReadTokens);
                      observedUsage.seen = true;
                    }
                    const agyUsage = extractAntigravityUsage(parsed);
                    if (agyUsage) {
                      observedUsage.inputTokens = Math.max(observedUsage.inputTokens, agyUsage.inputTokens);
                      observedUsage.outputTokens = Math.max(observedUsage.outputTokens, agyUsage.outputTokens);
                      observedUsage.cacheReadTokens = Math.max(observedUsage.cacheReadTokens, agyUsage.cacheReadTokens);
                      observedUsage.seen = true;
                    }
                    const emitAllowlistedQuota = (windows) => {
                      if (!Array.isArray(windows) || windows.length === 0) return;
                      let emittedWindows = windows;
                      let retryAfterSec = null;
                      let observedAtMs = Date.now();
                      if (effectiveQuotaObserver && typeof effectiveQuotaObserver.observeWindows === "function") {
                        const quotaRecord = effectiveQuotaObserver.observeWindows({
                          bindingId: authority.binding.bindingId,
                          harness: selected.harness,
                          accountRef: getEffectiveAccountRef(),
                          windows,
                        });
                        if (quotaRecord) {
                          emittedWindows = quotaRecord.windows;
                          retryAfterSec = quotaRecord.retryAfterSec;
                          observedAtMs = quotaRecord.observedAtMs;
                        }
                      }
                      const loginHandle = effectiveLoginHandle();
                      emitEvent({
                        kind: "quota_observed",
                        lane: "analytics",
                        agentId: authority.binding.agentId,
                        sessionId: authority.binding.sessionId,
                        provider: selected.provider,
                        harness: selected.harness,
                        accountRef: getEffectiveAccountRef(),
                        ...(loginHandle ? { accountLoginHandle: loginHandle } : {}),
                        windows: emittedWindows,
                        retryAfterSec,
                        ts: observedAtMs,
                      });
                    };
                    if (selected.observeAntigravityQuota) {
                      const windows = extractAntigravityQuotaSummary(parsed);
                      const account = getEffectiveAccountRef();
                      if (windows.length && account && response.statusCode === 200) {
                        deferQuota(account, 600_000);
                        // A normal client reading supersedes an outstanding refresh.
                        quotaReads.get(account)?.destroy();
                        quotaReads.delete(account);
                      }
                      emitAllowlistedQuota(windows);
                    } else if (selected.observeClaudeQuota) {
                      emitAllowlistedQuota(extractClaudeOAuthUsage(parsed));
                    } else if (selected.observeCodexQuota) {
                      emitAllowlistedQuota(extractCodexWhamUsage(parsed, Date.now()));
                    }
                    if (selected.observeAntigravityModels) {
                      for (const item of extractAntigravityModelContextWindows(parsed)) {
                        rememberModelContextWindow(
                          authority.binding.bindingId,
                          selected.harness,
                          item.modelId,
                          item.contextWindowTokens,
                        );
                      }
                    } else if (selected.observeCodexModels) {
                      for (const item of extractCodexModelContextWindows(parsed)) {
                        rememberModelContextWindow(
                          authority.binding.bindingId,
                          selected.harness,
                          item.modelId,
                          item.contextWindowTokens,
                        );
                      }
                    }
                  } catch { /* passive */ }
                }
                if (trafficAttempt) {
                  try {
                    trafficAttempt.finish({
                      statusCode: response.statusCode,
                      bytesIn: size,
                      upstreamTerminated: earlyAbort ? "aborted" : "complete",
                      downstreamDelivered: !earlyAbort,
                      incompleteDecoding: meteringAborted,
                      finishedAtMs: Date.now(),
                    });
                  } catch { /* passive */ }
                }
                const latencyMs = Math.max(0, now() - requestStartedAt);
                if (metricsCollector && typeof metricsCollector.recordModelRequest === "function") {
                  metricsCollector.recordModelRequest({
                    agentId: authority.binding.agentId,
                    bindingId: authority.binding.bindingId,
                    harness: selected.harness,
                    accountRef: getEffectiveAccountRef(),
                    latencyMs,
                    bytesOut: requestBytes,
                    bytesIn: size,
                    statusCode: response.statusCode,
                    error: earlyAbort && !observedUsage.seen,
                    tokens: observedUsage.seen ? {
                      inputTokens: observedUsage.inputTokens,
                      outputTokens: observedUsage.outputTokens,
                      cacheReadTokens: observedUsage.cacheReadTokens,
                      cacheCreationTokens: observedUsage.cacheWriteTokens,
                    } : undefined,
                  });
                }
                if (observedUsage.seen) {
                  const resolvedModel = observedUsage.model ?? requestModel ?? null;
                  const contextWindowTokens = lookupModelContextWindow(
                    authority.binding.bindingId,
                    selected.harness,
                    resolvedModel,
                  );
                  const loginHandle = effectiveLoginHandle();
                  emitEvent({
                    kind: "usage_observed",
                    lane: "analytics",
                    agentId: authority.binding.agentId,
                    sessionId: authority.binding.sessionId,
                    provider: selected.provider,
                    harness: selected.harness,
                    accountRef: getEffectiveAccountRef(),
                    ...(loginHandle ? { accountLoginHandle: loginHandle } : {}),
                    model: resolvedModel,
                    ...(contextWindowTokens !== null ? { contextWindowTokens } : {}),
                    status: response.statusCode,
                    latencyMs,
                    inputTokens: observedUsage.inputTokens,
                    outputTokens: observedUsage.outputTokens,
                    cacheReadTokens: observedUsage.cacheReadTokens,
                    cacheCreationTokens: observedUsage.cacheWriteTokens,
                    ...(retryCount > 0 ? { retryCount } : {}),
                    ...(totalWaitMs > 0 ? { waitMs: totalWaitMs } : {}),
                    traceId: effectiveTraceId,
                    ts: Date.now(),
                  });
                }
              } catch (err) {
                // Passive metrics must never fail model traffic, but errors are logged.
                process.stderr.write(
                  `[nexus-proxy] usage metrics error: ${err instanceof Error ? err.message : String(err)}\n`,
                );
              }
            };
            let upstreamStreamFailed = false;
            const markUpstreamStreamFailure = () => {
              if (!entry.controller.signal.aborted && !permit.signal.aborted) {
                upstreamStreamFailed = true;
              }
            };
            response.once("aborted", markUpstreamStreamFailure);
            response.once("error", markUpstreamStreamFailure);
            response.once("close", () => {
              if (!response.complete) markUpstreamStreamFailure();
            });
            pipeline(response, limiter, res, { signal: entry.controller.signal }).then(async () => {
              responseCompleted = true;
              await finalizeMetrics(false);
              resolve();
            }, async err => {
              // Once response headers/bytes have reached the harness, never retry;
              // always emit a clear mid-stream proxy_error on upstream abort/timeout so Lens
              // surfaces a failed turn instead of silently stopping.
              if (entry.timedOut) {
                reportUpstreamError(null, "timeout", null, { midStream: true });
              } else if (upstreamStreamFailed || (!entry.controller.signal.aborted && !permit.signal.aborted)) {
                reportUpstreamError(null, "network", null, { midStream: true });
              }
              await finalizeMetrics(true);
              abortMetering();
              reject(err);
            });
          };
          try {
            if (!Number.isSafeInteger(response.statusCode) || response.statusCode < 200 || response.statusCode > 599) fail("proxy_protocol_invalid");
            const responseHeaders = headers(response.rawHeaders, { response: true });
            const respContentLength = response.headers["content-length"];
            const exceedsErrorCap = respContentLength !== undefined && /^\d+$/.test(respContentLength) && Number(respContentLength) > MAX_RETRYABLE_ERROR_BODY_BYTES;
            // Buffer retryable 429/529/503 (and Antigravity TPU) error bodies up to 256 KiB
            // BEFORE sending any bytes downstream so we can honor Retry-After, back off with jitter
            // per account, and transparently retry — or pass through the provider's exact status,
            // Retry-After, and error body when the wait budget runs out (never converting to 503).
            if (activeRateLimiter && !res.headersSent && !exceedsErrorCap && isPotentiallyRetryableStatus(response.statusCode)) {
              readBoundedErrorBody(response, MAX_RETRYABLE_ERROR_BODY_BYTES, entry.controller.signal).then(buffered => {
                if (buffered.overflow) {
                  try {
                    streamResponseToClient(responseHeaders, buffered.prefix);
                  } catch (streamErr) {
                    incoming.destroy();
                    reject(streamErr);
                  }
                  return;
                }
                const errBody = buffered.body;
                const decodedForParse = decodeBodyForReadOnlyInspect(errBody, response.headers["content-encoding"]) ?? errBody;
                const retrySignal = parseProviderRetrySignal({
                  provider: selected.provider,
                  harness: selected.harness,
                  statusCode: response.statusCode,
                  headers: response.headers,
                  bodyBuffer: decodedForParse,
                  nowMs: now(),
                });
                const parsedHeaderRetry = parseRetryAfterMs(response.headers["retry-after"], now());
                const effectiveRetryAfterMs = retrySignal.retryAfterMs ?? parsedHeaderRetry;
                const cooldown = retrySignal.retryable && !retrySignal.terminalQuota
                  ? rateLimitCoordinator.recordRateLimit({
                      accountKey,
                      modelKey,
                      statusCode: response.statusCode,
                      retryAfterMs: retrySignal.retryAfterMs,
                      accountWide: retrySignal.accountWide,
                      tpuMicroRetry: retrySignal.tpuMicroRetry,
                      attempt: retryCount,
                      nowMs: now(),
                    })
                  : { waitMs: 0, untilMs: now(), backoffLevel: 0 };
                lastProviderError = {
                  statusCode: response.statusCode,
                  headers: responseHeaders,
                  body: errBody,
                  retryAfterMs: effectiveRetryAfterMs,
                };
                const effectiveMaxRetries = retrySignal.tpuMicroRetry
                  ? Math.max(rateLimitCoordinator.maxRetries, ANTIGRAVITY_MAX_TPU_RETRIES)
                  : rateLimitCoordinator.maxRetries;
                const remainingBudgetMs = Math.max(0, rateLimitCoordinator.maxWaitMs - totalWaitMs);
                const canRetry = retrySignal.retryable
                  && !retrySignal.terminalQuota
                  && retryCount < effectiveMaxRetries
                  && !entry.controller.signal.aborted
                  && !permit.signal.aborted;
                const fitsBudget = cooldown.waitMs === 0
                  || (remainingBudgetMs > 0 && cooldown.waitMs <= remainingBudgetMs);
                if (canRetry && fitsBudget) {
                  const sleepMs = cooldown.waitMs > 0
                    ? rateLimitCoordinator.jitteredWait(cooldown.waitMs, remainingBudgetMs)
                    : 0;
                  incoming = null;
                  reject(Object.assign(new Error("retry_rate_limit"), {
                    retryRateLimit: true,
                    sleepMs,
                    statusCode: response.statusCode,
                    retryAfterMs: effectiveRetryAfterMs ?? cooldown.waitMs,
                  }));
                  return;
                }
                // Wait budget exhausted, max retries hit, or non-retryable quota: pass the
                // provider's EXACT status, headers (including Retry-After), and body through.
                const retriesExhausted = Boolean(
                  retrySignal.retryable && !retrySignal.terminalQuota,
                );
                writeBufferedProviderError(lastProviderError, {
                  midStream: false,
                  ...(retriesExhausted ? { retriesExhausted: true } : {}),
                });
                resolve();
              }, err => {
                incoming?.destroy();
                reject(err);
              });
              return;
            }
            streamResponseToClient(responseHeaders, null);
          } catch (error) { incoming.destroy(); reject(error); }
        });
        outgoing = attemptReq;
        attemptReq.once("error", err => {
          clearReplay();
          cleanupReqStream?.();
          // Retry transient pre-byte connection errors ONLY when opt-in rateLimit is enabled.
          const canRetryTransientNetwork = Boolean(
            activeRateLimiter
            && !incoming
            && !res.headersSent
            && !responseBytesSent
            && !entry.timedOut
            && !entry.controller.signal.aborted
            && !permit.signal.aborted
            && isTransientNetworkError(err)
            && retryCount < activeRateLimiter.maxRetries,
          );
          if (canRetryTransientNetwork) {
            const remainingBudgetMs = Math.max(0, activeRateLimiter.maxWaitMs - totalWaitMs);
            const baseBackoffMs = typeof activeRateLimiter.transientBackoffMs === "function"
              ? activeRateLimiter.transientBackoffMs(retryCount)
              : 1_000 * (2 ** retryCount);
            if (remainingBudgetMs > 0 && baseBackoffMs <= remainingBudgetMs) {
              const sleepMs = activeRateLimiter.jitteredWait(baseBackoffMs, remainingBudgetMs);
              attemptReq.destroy();
              reject(Object.assign(new Error("retry_transient_network"), {
                retryTransientNetwork: true,
                sleepMs,
                errorKind: isTimeoutError(err, entry) ? "timeout" : "network",
                cause: err,
              }));
              return;
            }
          }
          const networkErrorKind = isTimeoutError(err, entry) ? "timeout" : "network";
          const midStream = Boolean(incoming || res.headersSent || responseBytesSent);
          const retriesExhausted = Boolean(activeRateLimiter && !midStream && isTransientNetworkError(err));
          reportUpstreamError(null, networkErrorKind, null, {
            midStream,
            ...(retriesExhausted ? { retriesExhausted: true } : {}),
          });
          if (trafficAttempt) {
            try {
              trafficAttempt.finish({
                statusCode: null,
                bytesIn: 0,
                upstreamTerminated: "aborted",
                downstreamDelivered: false,
                finishedAtMs: Date.now(),
              });
            } catch { /* passive */ }
          }
          reject(err);
        });
        attemptReq.once("upgrade", (_response, socket) => { clearReplay(); cleanupReqStream?.(); socket.destroy(); reject(new ProxyControlError("proxy_protocol_invalid")); });
        if (useBufferedBody) {
          attemptReq.end(activeBody, () => {
            if (trafficAttempt) {
              try { trafficAttempt.markWritten(Date.now()); } catch { /* passive */ }
            }
          });
        } else {
          // True streaming request forward: pipe req -> attemptReq with zero request body cap
          // and bounded passive observation that stops observing on large bodies without ever
          // interrupting forwarding.
          let streamedBytes = 0;
          const prefixChunks = [];
          let prefixBytes = 0;
          let inspectChunks = [];
          let inspectOverflow = false;
          let reqStreamEnded = false;
          const onDrain = () => {
            if (!reqStreamEnded && !req.destroyed) req.resume();
          };
          const cleanReqListeners = () => {
            req.off("data", onReqData);
            req.off("end", onReqEnd);
            req.off("error", onReqError);
            req.off("aborted", onReqAbort);
            attemptReq.off("drain", onDrain);
          };
          cleanupReqStream = cleanReqListeners;
          const onReqError = () => {
            reqStreamEnded = true;
            cleanReqListeners();
            clearReplay();
            inspectChunks = null;
            attemptReq.destroy();
            reject(new ProxyControlError("proxy_protocol_invalid"));
          };
          const onReqAbort = () => {
            reqStreamEnded = true;
            cleanReqListeners();
            clearReplay();
            inspectChunks = null;
            attemptReq.destroy();
            reject(new ProxyControlError("proxy_unavailable"));
          };
          const onReqData = (chunk) => {
            if (!(chunk instanceof Uint8Array)) {
              onReqError();
              return;
            }
            const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
            streamedBytes += buf.length;
            requestBytes = streamedBytes;
            if (maximumBodyBytes !== null && streamedBytes > maximumBodyBytes) {
              reqStreamEnded = true;
              cleanReqListeners();
              clearReplay();
              inspectChunks = null;
              attemptReq.destroy();
              reject(bodyTooLargeError(streamedBytes, maximumBodyBytes));
              return;
            }
            if (prefixBytes < 2048) {
              const need = Math.min(buf.length, 2048 - prefixBytes);
              prefixChunks.push(Buffer.from(buf.subarray(0, need)));
              prefixBytes += need;
              if (prefixBytes >= 2048 && requestModel === null) {
                requestModel = extractRequestModelId(Buffer.concat(prefixChunks, prefixBytes));
              }
            }
            if (!inspectOverflow && inspectChunks) {
              if (streamedBytes <= MAX_REQUEST_POSITION_PARSE_BYTES) {
                inspectChunks.push(Buffer.from(buf));
              } else {
                inspectOverflow = true;
                inspectChunks = null;
                if (requestModel === null && prefixBytes > 0) {
                  requestModel = extractRequestModelId(Buffer.concat(prefixChunks, prefixBytes));
                }
                emitObservedInputSeen(null, true);
              }
            }
            if (replayChunks && !replayOverflow) {
              if (replayBytes + buf.length <= MAX_401_REPLAY_BYTES) {
                replayChunks.push(Buffer.from(buf));
                replayBytes += buf.length;
              } else {
                replayOverflow = true;
                clearReplay();
              }
            }
            if (!attemptReq.destroyed && !attemptReq.writableEnded) {
              const ok = attemptReq.write(buf);
              if (!ok) req.pause();
            }
          };
          const onReqEnd = () => {
            reqStreamEnded = true;
            cleanReqListeners();
            if (!req.complete) {
              clearReplay();
              inspectChunks = null;
              attemptReq.destroy();
              reject(new ProxyControlError("proxy_protocol_invalid"));
              return;
            }
            let inspectBuf = null;
            if (!inspectOverflow && inspectChunks) {
              inspectBuf = Buffer.concat(inspectChunks, streamedBytes);
              inspectChunks = null;
            }
            if (requestModel === null) {
              if (inspectBuf) {
                requestModel = extractRequestModelId(inspectBuf);
              } else if (prefixBytes > 0) {
                requestModel = extractRequestModelId(Buffer.concat(prefixChunks, prefixBytes));
              }
            }
            emitObservedInputSeen(inspectBuf, inspectOverflow);
            if (shouldObserveTraffic && !trafficAttempt) {
              try {
                trafficAttempt = trafficObserver.beginAttempt({
                  bindingId: authority.binding.bindingId,
                  agentId: authority.binding.agentId,
                  harness: selected.harness,
                  protocol: selected.protocol,
                  compactCall: isCompactCall,
                  requestBytes: streamedBytes,
                  bodyBuffer: inspectBuf ?? Buffer.alloc(0),
                  submittedAtMs: requestStartedAt,
                });
              } catch {
                trafficAttempt = null;
              }
            }
            if (replayChunks && !replayOverflow) {
              replayBuffer = Buffer.concat(replayChunks, replayBytes);
              for (const c of replayChunks) c.fill(0);
              replayChunks = null;
              replayComplete = true;
            }
            if (!attemptReq.destroyed && !attemptReq.writableEnded) {
              attemptReq.end(() => {
                if (trafficAttempt) {
                  try { trafficAttempt.markWritten(Date.now()); } catch { /* passive */ }
                }
              });
            }
          };
          attemptReq.on("drain", onDrain);
          req.on("data", onReqData);
          req.once("end", onReqEnd);
          req.once("error", onReqError);
          req.once("aborted", onReqAbort);
        }
      });
      const runWithReactive401Retry = async (useFreshSocket) => {
        try {
          await sendUpstreamAttempt(useFreshSocket, true);
        } catch (err) {
          if (err && err.retryAfter401 === true) {
            const retryReplayBody = err.replayBody ?? null;
            try {
              let refreshedDecision;
              try {
                refreshedDecision = await proxyRequestEvaluator({
                  agentId: typeof permit.binding.agentId === "string" ? permit.binding.agentId : "",
                  sessionId: typeof permit.binding.sessionId === "string" ? permit.binding.sessionId : "",
                  harness: selected.harness,
                  provider: selected.provider,
                  upstreamHost: new URL(effectiveDestination.origin).host,
                  path: selected.path,
                  method: selected.method,
                  traceId: selected.traceId ?? "",
                  forceRefreshAfter401: true,
                  failedFingerprint: typeof pluginDecision?.credentialFingerprint === "string"
                    ? pluginDecision.credentialFingerprint
                    : "",
                });
              } catch (refreshErr) {
                reportUpstreamError(401, "auth");
                logRefusal({
                  reason: "attached_account_refresh_failed",
                  statusCode: 503,
                  code: "proxy_unavailable",
                  agentId: permit.binding.agentId ?? null,
                  sessionId: permit.binding.sessionId ?? null,
                  harness: selected.harness,
                  provider: selected.provider,
                  accountRef: getEffectiveAccountRef(),
                  traceId: effectiveTraceId,
                  detail: refreshErr instanceof Error ? refreshErr.message : String(refreshErr),
                });
                throw refreshErr;
              }
              if (entry.controller.signal.aborted || permit.signal.aborted) {
                reportUpstreamError(401, "auth");
                fail("proxy_unavailable");
              }
              if (refreshedDecision && refreshedDecision.allow === false) {
                reportUpstreamError(401, "auth");
                logRefusal({
                  reason: "attached_account_refresh_denied",
                  statusCode: 403,
                  code: "proxy_policy_denied",
                  agentId: permit.binding.agentId ?? null,
                  sessionId: permit.binding.sessionId ?? null,
                  harness: selected.harness,
                  provider: selected.provider,
                  accountRef: getEffectiveAccountRef(),
                  traceId: effectiveTraceId,
                });
                fail("proxy_policy_denied");
              }
              const expectedAccountAfter401 = getEffectiveAccountRef();
              const initialInjectedCredential = decisionInjectedCredential(activeDecision);
              if (expectedAccountAfter401) {
                if (!refreshedDecision || typeof refreshedDecision !== "object") {
                  reportUpstreamError(401, "auth");
                  logRefusal({
                    reason: "attached_account_refresh_unverified",
                    statusCode: 503,
                    code: "proxy_unavailable",
                    agentId: permit.binding.agentId ?? null,
                    sessionId: permit.binding.sessionId ?? null,
                    harness: selected.harness,
                    provider: selected.provider,
                    accountRef: expectedAccountAfter401,
                    traceId: effectiveTraceId,
                  });
                  fail("proxy_unavailable");
                }
                const refreshedAcct = typeof refreshedDecision.accountRef === "string" && refreshedDecision.accountRef.trim()
                  ? refreshedDecision.accountRef.trim()
                  : null;
                if (refreshedDecision.passthrough === true || !refreshedAcct || refreshedAcct !== expectedAccountAfter401) {
                  reportUpstreamError(401, "auth");
                  logRefusal({
                    reason: refreshedAcct && refreshedAcct !== expectedAccountAfter401
                      ? "attached_account_mismatch_after_401"
                      : "attached_account_missing_after_401",
                    statusCode: 403,
                    code: "proxy_policy_denied",
                    agentId: permit.binding.agentId ?? null,
                    sessionId: permit.binding.sessionId ?? null,
                    harness: selected.harness,
                    provider: selected.provider,
                    accountRef: expectedAccountAfter401,
                    traceId: effectiveTraceId,
                    ...(refreshedAcct ? { detail: `returned=${refreshedAcct}` } : {}),
                  });
                  fail("proxy_policy_denied");
                }
                if (initialInjectedCredential && !decisionInjectedCredential(refreshedDecision)) {
                  reportUpstreamError(401, "auth");
                  logRefusal({
                    reason: "attached_account_no_credentials_after_401",
                    statusCode: 403,
                    code: "proxy_policy_denied",
                    agentId: permit.binding.agentId ?? null,
                    sessionId: permit.binding.sessionId ?? null,
                    harness: selected.harness,
                    provider: selected.provider,
                    accountRef: expectedAccountAfter401,
                    traceId: effectiveTraceId,
                  });
                  fail("proxy_policy_denied");
                }
              }
              activeDecision = refreshedDecision;
              effectiveAccountRef = getEffectiveAccountRef();
              if (!shouldStreamRequest) {
                forwardBody = buildForwardBody(body, activeDecision);
                forwardHeaders = buildForwardHeaders(effectiveDestination, activeDecision, forwardBody.length);
              }
              emitEvent({
                kind: "credential_retry_after_401",
                event: "proxy.credential.retry_after_401",
                tier: "proxy",
                ...correlation,
                accountRef: getEffectiveAccountRef(),
                ...(effectiveLoginHandle() ? { accountLoginHandle: effectiveLoginHandle() } : {}),
                revision: refreshedDecision?.credentialRevision ?? null,
                refreshFailureKind: refreshedDecision?.refreshFailureKind ?? null,
                ts: Date.now(),
              });
              emitStructuredLog({
                event: "proxy.credential.retry_after_401",
                trace_id: effectiveTraceId,
                agent_id: correlation.agentId,
                session_id: correlation.sessionId,
                account: getEffectiveAccountRef(),
                harness: selected.harness,
                provider: selected.provider,
                revision: refreshedDecision?.credentialRevision ?? null,
                refresh_failure_kind: refreshedDecision?.refreshFailureKind ?? null,
              });
              // Strictly retry ONCE (`allowAuth401Retry = false`).
              await sendUpstreamAttempt(true, false, retryReplayBody);
            } finally {
              retryReplayBody?.fill(0);
            }
          } else {
            throw err;
          }
        }
      };
      const executeSingleAttempt = async (useFreshSocket) => {
        await runWithReactive401Retry(useFreshSocket);
      };

      // Per-account concurrency/pacing gate + CLIProxyAPI-aligned rate-limit wait/retry loop.
      // Auxiliary/control/metadata/quota/models calls have `activeRateLimiter === null` and pass
      // straight through with zero pacing delay or concurrency queuing.
      while (true) {
        let releaseSlot = null;
        if (activeRateLimiter) {
          const remainingBudgetMs = Math.max(0, activeRateLimiter.maxWaitMs - totalWaitMs);
          const slot = await activeRateLimiter.acquire({
            accountKey,
            modelKey,
            provider: selected.provider,
            signal: entry.controller.signal,
            remainingBudgetMs,
            onCooldownWait: ({ waitMs, statusCode }) => {
              emitRateLimitWait(waitMs, statusCode, retryCount);
            },
          });
          totalWaitMs += slot.waitedMs;
          if (slot.acquired && (slot.slotWaitedMs ?? 0) > 0) {
            totalSlotWaitMs += slot.slotWaitedMs;
            recordSuccessfulSlotWait(effectiveAccountRef, selected.provider, slot.slotWaitedMs);
          }
          if (!slot.acquired) {
            if (lastProviderError && writeBufferedProviderError(lastProviderError)) {
              break;
            }
            if (slot.capacityExhausted && writeLocalSlotContention(slot.retryAfterMs)) {
              break;
            }
            const status = slot.statusCode || 429;
            const retrySec = Math.max(1, Math.ceil((slot.retryAfterMs || 1_000) / 1000));
            const fallbackBody = Buffer.from(JSON.stringify({
              error: {
                type: "rate_limit_error",
                code: "rate_limit_exceeded",
                message: `Provider rate limited; retry after ${retrySec}s`,
              },
            }));
            writeBufferedProviderError({
              statusCode: status,
              headers: [
                "content-type", "application/json",
                "content-length", String(fallbackBody.length),
                "retry-after", String(retrySec),
                "cache-control", "no-store",
              ],
              body: fallbackBody,
              retryAfterMs: slot.retryAfterMs || retrySec * 1_000,
            });
            break;
          }
          releaseSlot = slot.release;
        }
        try {
          await executeSingleAttempt(retryCount > 0);
          break;
        } catch (err) {
          if (releaseSlot) {
            releaseSlot();
            releaseSlot = null;
          }
          if (err && (err.retryRateLimit === true || err.retryTransientNetwork === true)) {
            retryCount += 1;
            const sleepMs = Math.max(0, err.sleepMs || 0);
            const waitStatus = err.retryTransientNetwork ? null : err.statusCode;
            const waitErrKind = err.retryTransientNetwork ? (err.errorKind ?? "network") : null;
            if (sleepMs > 0) {
              emitRateLimitWait(sleepMs, waitStatus, retryCount, waitErrKind);
              const sleepStart = now();
              try {
                await rateLimitCoordinator.sleep(sleepMs, entry.controller.signal);
              } finally {
                totalWaitMs += Math.max(0, now() - sleepStart);
              }
            } else {
              emitStructuredLog({
                event: "proxy.rate_limit.wait",
                trace_id: effectiveTraceId,
                account: effectiveAccountRef ?? "unassigned",
                provider: selected.provider,
                harness: selected.harness,
                retry_count: retryCount,
                wait_ms: 0,
                status: waitStatus ?? null,
                error_kind: waitErrKind ?? "rate_limit",
                reason: err.retryTransientNetwork
                  ? `${selected.provider} connection error, immediate retry (0s)`
                  : "rate limited, immediate retry (0s)",
              });
            }
            continue;
          }
          throw err;
        } finally {
          if (releaseSlot) {
            releaseSlot();
            releaseSlot = null;
          }
        }
      }
    } catch (error) {
      if (error?.code === "proxy_body_too_large") {
        logRefusal({
          reason: "request_body_too_large",
          statusCode: 413,
          code: "proxy_body_too_large",
          agentId: permit?.binding?.agentId ?? null,
          sessionId: permit?.binding?.sessionId ?? null,
          harness: selected?.harness ?? null,
          provider: selected?.provider ?? null,
          accountRef: effectiveAccountRef,
          bytes: error.bytes ?? null,
          limit: error.limit ?? maximumBodyBytes,
          traceId: effectiveTraceId,
        });
        if (!res.destroyed && !res.writableEnded && !res.headersSent) {
          const tooLargeBody = JSON.stringify({
            error: {
              code: "proxy_body_too_large",
              message: error.message || "Request body exceeds configured proxy limit",
            },
          });
          res.writeHead(413, {
            "content-type": "application/json",
            "content-length": Buffer.byteLength(tooLargeBody),
            "connection": "close",
            "cache-control": "no-store",
          });
          res.end(tooLargeBody);
        } else if (!res.destroyed && !res.writableEnded) {
          res.destroy();
        }
        finalStatus = 413;
        finalOutcome = "refused";
      } else if (
        lastProviderError
        && isTimeoutError(error, entry)
        && !permit?.signal?.aborted
        && !res.headersSent
        && !res.destroyed
        && !res.writableEnded
      ) {
        const errKind = classifyUpstreamStatus(lastProviderError.statusCode);
        if (errKind && selected && !upstreamErrorReported) {
          upstreamErrorReported = true;
          emitEvent({
            kind: "proxy_error",
            tier: "proxy",
            agentId: permit?.binding?.agentId ?? null,
            sessionId: permit?.binding?.sessionId ?? null,
            clientMessageId: selected.clientMessageId,
            traceId: effectiveTraceId,
            provider: selected.provider,
            harness: selected.harness,
            ...(effectiveAccountRef ? { accountRef: effectiveAccountRef } : {}),
            status: lastProviderError.statusCode,
            errorKind: errKind,
            retryAfterMs: lastProviderError.retryAfterMs ?? null,
            ...(retryCount > 0 ? { retryCount } : {}),
            ...(totalWaitMs > 0 ? { waitMs: totalWaitMs } : {}),
            ts: now(),
          });
        }
        res.writeHead(lastProviderError.statusCode, lastProviderError.headers);
        res.end(lastProviderError.body);
        finalStatus = lastProviderError.statusCode;
        finalOutcome = (lastProviderError.statusCode === 429 || lastProviderError.statusCode === 529) ? "rate_limited" : "error";
        responseCompleted = true;
      } else if (isTimeoutError(error, entry)) {
        finalStatus = generic(res, "proxy_timeout") ?? 504;
        finalOutcome = "timeout";
      } else if (entry.controller.signal.aborted && !entry.timedOut && !permit?.signal?.aborted && (res.destroyed || res.writableEnded)) {
        finalOutcome = "aborted";
      } else {
        const code = codeOf(error);
        if (code === "proxy_route_expired") {
          recordDegradedSignal("proxy_route_expired", 503, null);
        }
        finalStatus = generic(res, code) ?? null;
        finalOutcome = "error";
      }
    }
    finally {
      rootThreadGuard?.release();
      entry.controller.signal.removeEventListener("abort", abortUpstream);
      entry.permitSignal?.removeEventListener("abort", entry.permitAbort);
      if (!responseCompleted) {
        outgoing?.destroy();
        incoming?.destroy();
      }
      if (selected) {
        emitStructuredLog({
          event: "proxy.model.request",
          trace_id: effectiveTraceId,
          account: effectiveAccountRef ?? "unassigned",
          provider: selected.provider,
          harness: selected.harness,
          retry_count: retryCount,
          wait_ms: totalWaitMs,
          ...(totalSlotWaitMs > 0 ? { slot_wait_ms: totalSlotWaitMs } : {}),
          status: finalStatus,
          outcome: finalOutcome,
          latency_ms: Math.max(0, now() - requestStartedAt),
        });
      }
      permit?.release(); body?.fill(0);
    }
  }

  const server = createServer({
    maxHeaderSize: HEADER_BYTES,
    requestTimeout: requestTimeoutMs ?? 0,
    headersTimeout: requestTimeoutMs !== null ? Math.min(socketTimeoutMs, requestTimeoutMs) : socketTimeoutMs,
    keepAliveTimeout: Math.min(60_000, socketTimeoutMs),
    connectionsCheckingInterval: 1000,
  }, (req, res) => {
    if (closed || (maximumRequests !== null && active.size >= maximumRequests)) {
      if (!closed) {
        logRefusal({
          reason: "max_concurrent_requests",
          statusCode: 429,
          code: "proxy_capacity",
          bytes: active.size,
          limit: maximumRequests,
        });
      }
      generic(res, closed ? "proxy_unavailable" : "proxy_capacity"); return;
    }
    const entry = { controller: new AbortController(), promise: null, permitSignal: null, permitAbort: null, timedOut: false };
    const abort = () => entry.controller.abort();
    const close = () => { if (!res.writableEnded) abort(); };
    req.once("aborted", abort); req.once("error", abort); res.once("close", close); res.once("error", abort);
    const timer = requestTimeoutMs !== null
      ? setTimeout(() => { entry.timedOut = true; abort(); }, requestTimeoutMs)
      : null;
    timer?.unref?.();
    active.add(entry);
    entry.promise = run(req, res, entry).finally(() => {
      if (timer) clearTimeout(timer);
      active.delete(entry);
      req.off("aborted", abort); req.off("error", abort); res.off("close", close); res.off("error", abort);
      if (!req.destroyed && !req.complete) req.once("error", () => {});
    });
  });
  server.maxRequestsPerSocket = 0;
  const rejectExpectation = (_req, res) => generic(res, "proxy_protocol_invalid");
  server.on("checkContinue", rejectExpectation); server.on("checkExpectation", rejectExpectation);
  server.on("upgrade", (_req, socket) => socket.destroy());
  server.on("clientError", (_error, socket) => socket.destroy());
  const socketGuard = installHttpSocketLimits(server, {
    maximumSockets,
    timeoutMs: socketTimeoutMs,
    onSocketRefused: (info) => {
      emitStructuredLog({
        event: "proxy.socket.refused",
        reason: info.reason,
        active_sockets: info.activeSockets,
        limit: info.maximumSockets,
        outcome: "refused",
      });
    },
  });
  const closeModel = () => {
    if (!closing) {
      closed = true;
      for (const read of quotaReads.values()) read.destroy();
      quotaReads.clear();
      quotaDue.clear();
      flushAllSlotWaitSummaries();
      for (const entry of active) entry.controller.abort();
      server.closeIdleConnections?.();
      socketGuard.close();
      closing = Promise.allSettled([...active].map(entry => entry.promise)).then(() => {
        flushAllSlotWaitSummaries();
        lastAttachedAccountByBinding.clear();
        for (const agent of upstreamAgents.values()) agent.destroy();
        upstreamAgents.clear();
      });
    }
    return closing;
  };
  server.once("close", () => { void closeModel(); });
  return Object.assign(server, { closeModel });
}
