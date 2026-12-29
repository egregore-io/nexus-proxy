import {
  createBrotliDecompress,
  createGunzip,
  createInflate,
  createZstdDecompress,
} from "node:zlib";

export const DEFAULT_CHATGPT_CODEX_ORIGIN = "https://chatgpt.com";
export const DEFAULT_CHATGPT_CODEX_BASE_PATH = "/backend-api/codex";

/**
 * Inspect incoming Codex headers (without modifying or persisting credentials)
 * to determine whether the native Codex CLI is using ChatGPT subscription OAuth
 * (`ChatGPT-Account-ID` header or non-`sk-` bearer) versus an OpenAI API key.
 */
export function isChatGptCodexAuth(rawHeaders) {
  let hasAccountId = false;
  let bearer = null;
  for (let i = 0; i < rawHeaders.length; i += 2) {
    const lower = String(rawHeaders[i]).toLowerCase();
    const value = String(rawHeaders[i + 1] ?? "").trim();
    if (lower === "chatgpt-account-id" && value.length > 0) {
      hasAccountId = true;
    } else if (lower === "authorization") {
      const m = /^bearer\s+(.+)$/i.exec(value);
      if (m) bearer = m[1].trim();
    }
  }
  if (hasAccountId) return true;
  if (bearer && !bearer.startsWith("sk-")) return true;
  return false;
}

/**
 * Resolve the upstream destination for a Codex request, following CLIProxyAPI's
 * Codex executor split: ChatGPT-subscription logins forward to
 * `https://chatgpt.com/backend-api/codex` (when `chatgptUpstream` is configured),
 * while OpenAI API-key traffic forwards to the configured `openai.responses`
 * upstream (e.g. `https://api.openai.com/v1`).
 */
export function resolveCodexUpstream({
  defaultDestination,
  chatgptDestination = null,
  rawHeaders,
}) {
  if (chatgptDestination && isChatGptCodexAuth(rawHeaders)) {
    return chatgptDestination;
  }
  return defaultDestination;
}

/**
 * Create a passive Node zlib decompressor for Codex / Anthropic upstream responses,
 * including `zstd` (used by ChatGPT's Codex backend and handled by CLIProxyAPI).
 */
export function createPassiveDecompressor(contentEncoding, options = {}) {
  const enc = String(contentEncoding ?? "").toLowerCase().trim();
  const zlibOpts = Number.isSafeInteger(options?.maxOutputLength) && options.maxOutputLength > 0
    ? { maxOutputLength: options.maxOutputLength }
    : undefined;
  if (enc === "gzip") return createGunzip(zlibOpts);
  if (enc === "br") return createBrotliDecompress(zlibOpts);
  if (enc === "deflate") return createInflate(zlibOpts);
  if (enc === "zstd" && typeof createZstdDecompress === "function") {
    return createZstdDecompress(zlibOpts);
  }
  return null;
}

/**
 * Extract normalized token usage from an OpenAI Responses API payload or SSE event
 * (`response.completed`, `response.incomplete`, or non-streaming JSON response).
 */
export function extractCodexResponsesUsage(evt) {
  const u = evt?.response?.usage ?? evt?.usage ?? null;
  if (!u || typeof u !== "object") return null;
  const inputTokens = typeof u.input_tokens === "number" ? u.input_tokens
    : typeof u.prompt_tokens === "number" ? u.prompt_tokens : 0;
  const outputTokens = typeof u.output_tokens === "number" ? u.output_tokens
    : typeof u.completion_tokens === "number" ? u.completion_tokens : 0;
  const cacheReadTokens = typeof u.input_tokens_details?.cached_tokens === "number"
    ? u.input_tokens_details.cached_tokens
    : typeof u.cache_read_input_tokens === "number" ? u.cache_read_input_tokens : 0;
  const cacheCreationTokens = typeof u.cache_creation_input_tokens === "number"
    ? u.cache_creation_input_tokens : 0;
  if (inputTokens === 0 && outputTokens === 0 && cacheReadTokens === 0 && cacheCreationTokens === 0) {
    return null;
  }
  return {
    inputTokens,
    outputTokens,
    cacheReadTokens,
    cacheCreationTokens,
  };
}

const MAX_CODEX_MODELS = 128;
const MAX_CODEX_CONTEXT_WINDOW = 100_000_000;
const CODEX_MODEL_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:@/+=-]{0,127}$/;

function finiteNum(value) {
  if (typeof value === "number" && Number.isFinite(value)) return value;
  if (typeof value === "string" && value.trim() !== "") {
    const n = Number(value);
    if (Number.isFinite(n)) return n;
  }
  return null;
}

function parseCodexWindow(slot, fallbackLabel, nowMs) {
  if (!slot || typeof slot !== "object") return null;
  const usedRaw = finiteNum(slot.used_percent ?? slot.usedPercent);
  const remRaw = finiteNum(slot.remaining_percent ?? slot.remainingPercent);
  const usedPercent = usedRaw !== null
    ? Math.max(0, Math.min(100, usedRaw))
    : remRaw !== null
      ? Math.max(0, Math.min(100, 100 - remRaw))
      : null;
  const windowSeconds = finiteNum(slot.limit_window_seconds ?? slot.limitWindowSeconds);
  const resetAtRaw = finiteNum(slot.reset_at ?? slot.resets_at ?? slot.resetAt ?? slot.resetsAt);
  const resetAfterSec = finiteNum(slot.reset_after_seconds ?? slot.resetAfterSeconds);
  let resetsAtUnixSec = null;
  if (resetAtRaw !== null && resetAtRaw > 0) {
    resetsAtUnixSec = resetAtRaw > 1_000_000_000_000 ? Math.floor(resetAtRaw / 1000) : Math.floor(resetAtRaw);
  } else if (resetAfterSec !== null && resetAfterSec >= 0) {
    resetsAtUnixSec = Math.floor(nowMs / 1000 + resetAfterSec);
  }
  if (usedPercent === null && resetsAtUnixSec === null) return null;
  const out = {
    window: fallbackLabel,
    usedPercent,
    resetsAtUnixSec,
    status: slot.limit_reached === true || slot.reached === true ? "exhausted" : null,
  };
  if (windowSeconds !== null && windowSeconds > 0) {
    out.windowSeconds = Math.floor(windowSeconds);
  }
  return Object.freeze(out);
}

/**
 * Passively extract normalized rate-limit windows from a Codex `GET /wham/usage`
 * or `/api/codex/usage` response body without storing credentials or account PII.
 */
export function extractCodexWhamUsage(payload, nowMs = Date.now()) {
  if (!payload || typeof payload !== "object") return [];
  const windows = [];
  const rl = payload.rate_limit ?? payload.rateLimit ?? payload.rate_limits ?? payload.rateLimits ?? null;
  if (rl && typeof rl === "object") {
    const primary = parseCodexWindow(rl.primary_window ?? rl.primaryWindow ?? rl.primary, "primary", nowMs);
    if (primary) windows.push(primary);
    const secondary = parseCodexWindow(rl.secondary_window ?? rl.secondaryWindow ?? rl.secondary, "secondary", nowMs);
    if (secondary) windows.push(secondary);
  }
  const extra = payload.additional_rate_limits ?? payload.additionalRateLimits;
  if (Array.isArray(extra)) {
    for (const item of extra.slice(0, 8)) {
      if (!item || typeof item !== "object") continue;
      const prefix = typeof item.limit_name === "string" && item.limit_name.trim()
        ? item.limit_name.trim().slice(0, 40)
        : typeof item.metered_feature === "string" && item.metered_feature.trim()
          ? item.metered_feature.trim().slice(0, 40)
          : "additional";
      const sub = item.rate_limit ?? item.rateLimit ?? item;
      const p = parseCodexWindow(sub.primary_window ?? sub.primaryWindow ?? sub.primary, `${prefix}/primary`, nowMs);
      if (p && windows.length < 16) windows.push(p);
      const s = parseCodexWindow(sub.secondary_window ?? sub.secondaryWindow ?? sub.secondary, `${prefix}/secondary`, nowMs);
      if (s && windows.length < 16) windows.push(s);
    }
  }
  return windows;
}

/**
 * Passively extract `{ modelId, contextWindowTokens }` entries from a Codex
 * `GET /models` response without storing prose descriptions.
 */
export function extractCodexModelContextWindows(payload) {
  if (!payload || typeof payload !== "object") return [];
  const list = Array.isArray(payload.models)
    ? payload.models
    : Array.isArray(payload.data)
      ? payload.data
      : [];
  const out = [];
  const seen = new Set();
  for (const item of list) {
    if (out.length >= MAX_CODEX_MODELS || !item || typeof item !== "object") continue;
    const rawId = item.slug ?? item.id ?? item.model ?? null;
    if (typeof rawId !== "string") continue;
    const modelId = rawId.trim();
    if (!modelId || !CODEX_MODEL_ID_RE.test(modelId) || seen.has(modelId)) continue;
    const rawLimit = finiteNum(
      item.context_window
      ?? item.contextWindow
      ?? item.input_token_limit
      ?? item.inputTokenLimit
      ?? item.max_context_tokens,
    );
    if (rawLimit === null || !Number.isSafeInteger(rawLimit) || rawLimit <= 0 || rawLimit > MAX_CODEX_CONTEXT_WINDOW) {
      continue;
    }
    seen.add(modelId);
    out.push(Object.freeze({ modelId, contextWindowTokens: rawLimit }));
  }
  return out;
}
