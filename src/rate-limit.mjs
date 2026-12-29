/**
 * CLIProxyAPI-aligned rate-limit retry, exponential backoff with jitter,
 * provider-specific Retry-After parsing, and per-account concurrency/pacing
 * coordinator.
 *
 * Mirrored from CLIProxyAPI upstream `main` commit
 * `bdfbde680ea9ab11d8d8565cf4dc451234caea05`:
 * - `sdk/cliproxy/auth/conductor_refresh.go:73-76` (`quotaBackoffBase`, `quotaBackoffMax`, `transientErrorCooldown`)
 * - `sdk/cliproxy/auth/conductor_cooldown.go:6098-6128` (`quotaCooldownAfterFailure`, `nextQuotaCooldown`)
 * - `sdk/cliproxy/auth/conductor_selection.go:2289-2320` (`cooldownWaitJitterCap`, `jitteredCooldownWait`, `waitForCooldown`)
 * - `internal/config/credential_concurrency.go:10-20` (`defaultBusyRetryMin = 250ms`)
 * - `config.example.yaml:274,285` (`request-retry: 3`, `max-retry-interval: 30`)
 * - `internal/runtime/executor/helps/antigravity_rpc_error.go` (`AntigravityMaxTPURetries`, `AntigravityInitialTPURetryBackoff`, `AntigravityRetryDelayCeiling`, TPU/hard-quota markers)
 * - `internal/runtime/executor/helps/json_retry_helpers.go` (`ParseRetryDelayWithHeaders`, `MaxRetryDelayWithHeaders`)
 * - `internal/runtime/executor/helps/claude_ratelimit.go` (`ParseClaudeRateLimitResetForError`, `ClaudeHeadersIndicateUnifiedRateLimitRejection`)
 * - `internal/runtime/executor/codex_executor_terminal.go:634-669` (`parseCodexRetryAfter`, `isCodexAccountQuotaError`)
 * - `internal/runtime/executor/openai_compat_executor.go:1557-1600` (`parseRetryAfterHeader`, `openAICompatRetryAfter`)
 */

import { randomInt as cryptoRandomInt } from "node:crypto";

export const CLIPROXYAPI_UPSTREAM_COMMIT = "bdfbde680ea9ab11d8d8565cf4dc451234caea05";

// Exact CLIProxyAPI retry/backoff defaults (`config.example.yaml`, `conductor_refresh.go`, `conductor_selection.go`)
export const DEFAULT_REQUEST_RETRY = 3;
export const DEFAULT_MAX_RETRY_INTERVAL_MS = 30_000;
export const QUOTA_BACKOFF_BASE_MS = 1_000;
export const QUOTA_BACKOFF_MAX_MS = 30 * 60 * 1_000;
export const COOLDOWN_WAIT_JITTER_CAP_MS = 2_000;
export const MAX_RETRY_AFTER_MS = 3_600_000;

// Exact CLIProxyAPI Antigravity TPU micro-retry & ceiling constants (`helps/antigravity_rpc_error.go:19-28`)
export const ANTIGRAVITY_MAX_TPU_RETRIES = 3;
export const ANTIGRAVITY_INITIAL_TPU_BACKOFF_MS = 100;
export const ANTIGRAVITY_RETRY_DELAY_CEILING_MS = 240_000;

// Exact CLIProxyAPI Claude max rate-limit window (7d + 1h clock-skew allowance, `helps/claude_ratelimit.go:22`)
const MAX_CLAUDE_RATE_LIMIT_WINDOW_MS = (7 * 24 + 1) * 60 * 60 * 1_000;

// Exact CLIProxyAPI OpenAI-compat TPM fallback (`openai_compat_executor.go`)
export const OPENAI_TPM_FALLBACK_RETRY_AFTER_MS = 60_000;

// Per-account concurrency & pacing defaults (`internal/config/credential_concurrency.go:16`: defaultBusyRetryMin = 250ms)
export const DEFAULT_ACCOUNT_MAX_CONCURRENCY = 6;
export const DEFAULT_PROVIDER_MAX_CONCURRENCY = Object.freeze({
  anthropic: 6,
  openai: 6,
  google: 4,
});
export const MAX_ACCOUNT_CONCURRENCY_CEILING = 256;
export const DEFAULT_ACCOUNT_MIN_SPACING_MS = 250;

export function sanitizePositiveConcurrency(raw) {
  if (typeof raw === "number") {
    if (!Number.isInteger(raw) || raw < 1 || raw > MAX_ACCOUNT_CONCURRENCY_CEILING) return null;
    return raw;
  }
  if (typeof raw === "string") {
    const trimmed = raw.trim();
    if (!/^[1-9]\d*$/.test(trimmed)) return null;
    const parsed = Number(trimmed);
    if (!Number.isSafeInteger(parsed) || parsed < 1 || parsed > MAX_ACCOUNT_CONCURRENCY_CEILING) return null;
    return parsed;
  }
  return null;
}

function normalizeProviderKey(provider) {
  if (typeof provider !== "string") return "";
  const lower = provider.trim().toLowerCase();
  if (lower.startsWith("google")) return "google";
  if (lower.startsWith("anthropic") || lower === "claude") return "anthropic";
  if (lower.startsWith("openai") || lower === "codex") return "openai";
  return lower;
}

function inferProviderFromAccountKey(accountKey) {
  if (typeof accountKey !== "string") return "";
  const parts = accountKey.split(":");
  if (parts.length >= 2 && parts[0] === "account") {
    return normalizeProviderKey(parts[1]);
  }
  return "";
}

function parseOptionalBoolean(raw) {
  if (typeof raw === "boolean") return raw;
  if (typeof raw === "string") {
    const lower = raw.trim().toLowerCase();
    if (lower === "1" || lower === "true" || lower === "yes" || lower === "on") return true;
    if (lower === "0" || lower === "false" || lower === "no" || lower === "off") return false;
  }
  return null;
}

/**
 * Resolve effective per-account rate-limit settings from config file, environment overrides,
 * and programmatic options.
 *
 * Pass-through is the default: `enabled` is `false` unless explicitly opted in via
 * `rateLimit.enabled: true` or `NEXUS_PROXY_RATE_LIMIT_ENABLED=1`.
 * When enabled, invalid, negative, or zero concurrency values fall back to per-provider defaults
 * (never to unlimited).
 *
 * Precedence: programmatic `overrides` > `env` (`NEXUS_PROXY_RATE_LIMIT_ENABLED`,
 * `NEXUS_PROXY_MAX_CONCURRENCY`, `NEXUS_PROXY_MAX_CONCURRENCY_<PROVIDER>`) >
 * `configRateLimit` > built-in defaults (`enabled: false`).
 */
export function resolveRateLimitConfig({ configRateLimit = null, env = process.env, overrides = null } = {}) {
  const byProvider = { ...DEFAULT_PROVIDER_MAX_CONCURRENCY };
  let fallback = DEFAULT_ACCOUNT_MAX_CONCURRENCY;
  let explicitFallback = false;
  let enabled = false;

  const applyLayer = (layer) => {
    if (!layer || typeof layer !== "object" || Array.isArray(layer)) return;
    const layerEnabled = parseOptionalBoolean(layer.enabled);
    if (layerEnabled !== null) {
      enabled = layerEnabled;
    }
    const globalCap = sanitizePositiveConcurrency(layer.maxConcurrencyPerAccount);
    if (globalCap !== null) {
      fallback = globalCap;
      explicitFallback = true;
      for (const k of Object.keys(byProvider)) {
        byProvider[k] = globalCap;
      }
    }
    const perProv = layer.maxConcurrencyByProvider;
    if (perProv && typeof perProv === "object" && !Array.isArray(perProv)) {
      for (const [rawKey, rawVal] of Object.entries(perProv)) {
        const key = normalizeProviderKey(rawKey);
        const cap = sanitizePositiveConcurrency(rawVal);
        if (key && cap !== null) {
          byProvider[key] = cap;
        }
      }
    }
  };

  applyLayer(configRateLimit);

  if (env && typeof env === "object") {
    const envEnabled = parseOptionalBoolean(env.NEXUS_PROXY_RATE_LIMIT_ENABLED);
    if (envEnabled !== null) {
      enabled = envEnabled;
    }
    const envGlobal = sanitizePositiveConcurrency(env.NEXUS_PROXY_MAX_CONCURRENCY);
    if (envGlobal !== null) {
      fallback = envGlobal;
      explicitFallback = true;
      for (const k of Object.keys(byProvider)) {
        byProvider[k] = envGlobal;
      }
    }
    const envProviderMap = [
      ["anthropic", env.NEXUS_PROXY_MAX_CONCURRENCY_ANTHROPIC],
      ["openai", env.NEXUS_PROXY_MAX_CONCURRENCY_OPENAI],
      ["google", env.NEXUS_PROXY_MAX_CONCURRENCY_GOOGLE],
    ];
    for (const [prov, rawVal] of envProviderMap) {
      const cap = sanitizePositiveConcurrency(rawVal);
      if (cap !== null) {
        byProvider[prov] = cap;
      }
    }
  }

  applyLayer(overrides);

  return Object.freeze({
    ...(overrides && typeof overrides === "object" ? overrides : {}),
    enabled,
    maxConcurrencyPerAccount: fallback,
    maxConcurrencyByProvider: Object.freeze(byProvider),
    explicitMaxConcurrencyPerAccount: explicitFallback,
  });
}

// Bound error-body buffering during retryable 429/5xx responses so upstream bodies never cause OOM.
export const MAX_RETRYABLE_ERROR_BODY_BYTES = 256 * 1024;

const TRANSIENT_NETWORK_ERROR_CODES = new Set([
  "ECONNRESET",
  "ECONNREFUSED",
  "ECONNABORTED",
  "EPIPE",
  "ETIMEDOUT",
  "EAI_AGAIN",
  "ENETUNREACH",
  "EHOSTUNREACH",
  "ERR_SOCKET_CLOSED",
  "ERR_HTTP2_GOAWAY_SESSION",
  "ERR_HTTP2_STREAM_CANCEL",
  "UND_ERR_CONNECT_TIMEOUT",
  "UND_ERR_SOCKET",
]);

const NON_RETRYABLE_TLS_CODE_PREFIXES = [
  "CERT_",
  "UNABLE_TO_VERIFY_",
  "DEPTH_ZERO_SELF_SIGNED",
  "SELF_SIGNED_CERT",
  "ERR_TLS_CERT_",
];

const TRANSIENT_NETWORK_MESSAGE_RE =
  /socket hang up|client network socket disconnected before secure tls|connection reset|econnreset/i;

/** Return true for transient upstream HTTP statuses that may be retried before any response bytes reach the harness. */
export function isRetryableUpstreamStatus(statusCode) {
  return (
    statusCode === 429
    || statusCode === 529
    || statusCode === 500
    || statusCode === 502
    || statusCode === 503
    || statusCode === 504
  );
}

/** Return true for transient pre-byte connection/transport errors (never TLS cert failures or aborts). */
export function isTransientNetworkError(err) {
  if (!err || typeof err !== "object") return false;
  if (err.name === "AbortError" || err.aborted === true) return false;
  if (err.name === "ProxyControlError") return false;
  const code = typeof err.code === "string" ? err.code.trim() : "";
  if (code) {
    for (const prefix of NON_RETRYABLE_TLS_CODE_PREFIXES) {
      if (code.startsWith(prefix)) return false;
    }
    if (TRANSIENT_NETWORK_ERROR_CODES.has(code)) return true;
  }
  const msg = typeof err.message === "string" ? err.message : "";
  return TRANSIENT_NETWORK_MESSAGE_RE.test(msg);
}

// All 15 Hub 2.36.0 transient TPU/Uniserve markers (`helps/antigravity_rpc_error.go:32-48`).
const ANTIGRAVITY_TPU_RETRYABLE_MARKERS = Object.freeze([
  "prefill_queue_overloaded",
  "overloaded prefill queue",
  "prefill_queue_preempted",
  "overloaded local recovery queue",
  "overloaded_too_many_retries_per_request",
  "overloaded_too_many_retries_per_stub",
  "thread is cancelled before we get prefill results",
  "pony address resolution failed",
  "decode_preempted",
  "preempted out of decode queue",
  "tpu device returned error",
  "tpu_execute_error",
  "throttled_task_limit",
  "incomplete envelope: unexpected eof",
  "model unreachable due to incomplete envelope: unexpected eof",
]);

// Hub 2.36.0 hard-quota/billing markers (`helps/antigravity_rpc_error.go:65-80`).
const ANTIGRAVITY_HARD_QUOTA_MARKERS = Object.freeze([
  "per day",
  "billing account",
  "individual quota reached",
  "generate_content_tokens_per_model_per_user",
  "https://one.google.com/ai",
  "https://aistudio.google.com/docs/billing#project-spend-caps",
  "https://aistudio.google.com/docs/billing#tier-spend-caps",
  "https://aistudio.google.com/docs/billing#prepay",
  "https://ai.google.dev/gemini-api/docs/billing#project-spend-caps",
  "https://ai.google.dev/gemini-api/docs/billing#tier-spend-caps",
  "https://ai.google.dev/gemini-api/docs/billing#prepay",
  "https://ai.studio/spend",
  "https://ai.studio/billing",
  "https://ai.studio/projects",
]);

const ANTIGRAVITY_TERMINAL_POLICY_REASONS = new Set([
  "TOS_VIOLATION",
  "BILLING_DISABLED",
  "ACCOUNT_SUSPENDED",
  "SERVICE_SUSPENDED",
  "USER_SUSPENDED",
  "ACCOUNT_DISABLED",
  "USER_DISABLED",
  "PROJECT_DISABLED",
  "VALIDATION_REQUIRED",
  "AI_POLICY_REQUIRED",
  "UNSUPPORTED_CLIENT",
  "INELIGIBLE_ACCOUNT",
  "ACCOUNT_NOT_ELIGIBLE_FOR_FREE_TIER",
  "CONSUMER_INVALID",
  "SERVICE_DISABLED",
]);

const CLAUDE_EXPLICIT_PER_MINUTE_MESSAGES = new Set([
  "this request would exceed the requests per minute rate limit. please try again later.",
  "this request would exceed the input tokens per minute rate limit. please try again later.",
  "this request would exceed the output tokens per minute rate limit. please try again later.",
]);

const CLAUDE_QUOTA_STATUS_HEADERS = Object.freeze([
  "anthropic-ratelimit-unified-status",
  "anthropic-ratelimit-unified-5h-status",
  "anthropic-ratelimit-unified-7d-status",
  "anthropic-ratelimit-unified-7d_oi-status",
  "anthropic-ratelimit-unified-overage-status",
]);

const GOOGLE_MESSAGE_RETRY_DURATION_RE =
  /\b(?:after|retry\s+in|resets?\s+in)\s+(\d+(?:\.\d+)?(?:h|ms|m|s)(?:\d+(?:\.\d+)?(?:ms|m|s))*)\b/gi;
const PARTIAL_JSON_RETRY_DELAY_RE =
  /"(?:retryDelay|retry_delay|quotaResetDelay|quota_reset_delay)"\s*:\s*"([^"\\]+)"/g;
const DAILY_GOOGLE_HOST_RE =
  /[a-z0-9.-]*daily[a-z0-9.-]*\.googleapis\.com|\bdaily-cloudcode-pa\b/gi;
const STANDALONE_DAILY_RE = /(?:^|[^a-z0-9_./-])daily(?:$|[^a-z0-9_-])/i;

function getHeaderCaseInsensitive(headers, targetName) {
  if (!headers || typeof headers !== "object") return null;
  const lower = targetName.toLowerCase();
  if (Object.hasOwn(headers, lower)) {
    const v = headers[lower];
    return Array.isArray(v) ? (v[0] ?? null) : (typeof v === "string" ? v : null);
  }
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === lower) {
      return Array.isArray(v) ? (v[0] ?? null) : (typeof v === "string" ? v : null);
    }
  }
  return null;
}

/**
 * Parse a Go-style duration string (e.g. "0s", "500ms", "1.5s", "1m30s", "2h5m")
 * into whole milliseconds. Returns `null` on invalid or negative input.
 */
export function parseGoDurationMs(raw) {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim().toLowerCase();
  if (!trimmed) return null;
  if (trimmed === "0") return 0;
  let pos = 0;
  let totalMs = 0;
  const tokenRe = /(\d+(?:\.\d+)?)(ns|us|µs|μs|ms|s|m|h)/y;
  while (pos < trimmed.length) {
    tokenRe.lastIndex = pos;
    const m = tokenRe.exec(trimmed);
    if (!m) return null;
    const value = Number(m[1]);
    if (!Number.isFinite(value) || value < 0) return null;
    const unit = m[2];
    if (unit === "h") totalMs += value * 3_600_000;
    else if (unit === "m") totalMs += value * 60_000;
    else if (unit === "s") totalMs += value * 1_000;
    else if (unit === "ms") totalMs += value;
    else if (unit === "us" || unit === "µs" || unit === "μs") totalMs += value / 1_000;
    else if (unit === "ns") totalMs += value / 1_000_000;
    pos = tokenRe.lastIndex;
  }
  if (!Number.isFinite(totalMs) || totalMs < 0) return null;
  return Math.min(Math.round(totalMs), MAX_RETRY_AFTER_MS);
}

/**
 * Parse an HTTP `Retry-After` header in delay-seconds (preserving explicit 0 as `0`)
 * or HTTP-date / RFC3339 format. Mirrors CLIProxyAPI `parseRetryAfterHeader`.
 */
export function parseRetryAfterHeaderMs(headersOrValue, nowMs = Date.now()) {
  const raw = typeof headersOrValue === "string" || Array.isArray(headersOrValue)
    ? (Array.isArray(headersOrValue) ? headersOrValue[0] : headersOrValue)
    : getHeaderCaseInsensitive(headersOrValue, "retry-after");
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  if (/^\d+(?:\.\d+)?$/.test(trimmed)) {
    const seconds = Number(trimmed);
    if (!Number.isFinite(seconds) || seconds < 0) return null;
    return Math.min(Math.round(seconds * 1000), MAX_RETRY_AFTER_MS);
  }
  const parsed = Date.parse(trimmed);
  if (Number.isNaN(parsed)) return null;
  return Math.max(0, Math.min(parsed - nowMs, MAX_RETRY_AFTER_MS));
}

function parseUnixOrTimestampMs(raw) {
  if (typeof raw !== "string" && typeof raw !== "number") return null;
  const trimmed = String(raw).trim();
  if (!trimmed) return null;
  if (/^\d+(?:\.\d+)?$/.test(trimmed)) {
    const sec = Number(trimmed);
    if (!Number.isFinite(sec) || sec <= 0) return null;
    return Math.round(sec * 1000);
  }
  const parsed = Date.parse(trimmed);
  return Number.isNaN(parsed) ? null : parsed;
}

function tryParseJsonBody(bodyBuffer) {
  if (!bodyBuffer || bodyBuffer.length === 0) return null;
  try {
    const text = Buffer.isBuffer(bodyBuffer) ? bodyBuffer.toString("utf8") : String(bodyBuffer);
    const trimmed = text.trim();
    if (!trimmed || (trimmed[0] !== "{" && trimmed[0] !== "[")) return null;
    return JSON.parse(trimmed);
  } catch {
    return null;
  }
}

function unwrapGoogleRpcErrorObject(parsed) {
  if (!parsed || typeof parsed !== "object") return null;
  if (Array.isArray(parsed)) {
    for (const item of parsed) {
      if (item && typeof item === "object" && (item.error || item.response?.error)) {
        return item;
      }
    }
    return parsed[0] && typeof parsed[0] === "object" ? parsed[0] : null;
  }
  return parsed;
}

function matchesAntigravityHardQuotaText(text) {
  if (typeof text !== "string" || !text) return false;
  const cleaned = text.replace(DAILY_GOOGLE_HOST_RE, " ");
  if (STANDALONE_DAILY_RE.test(cleaned)) return true;
  const lower = cleaned.toLowerCase();
  return ANTIGRAVITY_HARD_QUOTA_MARKERS.some((marker) => lower.includes(marker));
}

function parseGoogleBodyRetryInfo(bodyBuffer, headers, nowMs) {
  const rawText = bodyBuffer && bodyBuffer.length > 0
    ? (Buffer.isBuffer(bodyBuffer) ? bodyBuffer.toString("utf8") : String(bodyBuffer))
    : "";
  const lowerRaw = rawText.toLowerCase();
  const tpuMicroRetry = ANTIGRAVITY_TPU_RETRYABLE_MARKERS.some((m) => lowerRaw.includes(m));
  let terminalQuota = false;
  let retryAfterMs = null;
  let source = null;

  const observeDelay = (ms, src) => {
    if (typeof ms !== "number" || !Number.isFinite(ms) || ms < 0) return;
    if (retryAfterMs === null || ms > retryAfterMs) {
      retryAfterMs = Math.min(ms, MAX_RETRY_AFTER_MS);
      source = src;
    }
  };

  const observeMessageDurations = (msg, src) => {
    if (typeof msg !== "string" || !msg) return;
    GOOGLE_MESSAGE_RETRY_DURATION_RE.lastIndex = 0;
    let m;
    while ((m = GOOGLE_MESSAGE_RETRY_DURATION_RE.exec(msg)) !== null) {
      const parsed = parseGoDurationMs(m[1]);
      if (parsed !== null) observeDelay(parsed, src);
    }
  };

  const parsed = tryParseJsonBody(bodyBuffer);
  const unwrapped = unwrapGoogleRpcErrorObject(parsed);
  if (unwrapped && typeof unwrapped === "object") {
    const errObj = unwrapped.error && typeof unwrapped.error === "object"
      ? unwrapped.error
      : unwrapped.response?.error && typeof unwrapped.response.error === "object"
        ? unwrapped.response.error
        : unwrapped;
    if (typeof errObj.message === "string") {
      if (matchesAntigravityHardQuotaText(errObj.message)) terminalQuota = true;
      observeMessageDurations(errObj.message, "google.message");
    }
    const details = Array.isArray(errObj.details) ? errObj.details : [];
    for (const detail of details) {
      if (!detail || typeof detail !== "object") continue;
      const type = typeof detail["@type"] === "string" ? detail["@type"].trim() : "";
      if (type === "type.googleapis.com/google.rpc.RetryInfo") {
        const val = detail.retryDelay ?? detail.retry_delay;
        const ms = parseGoDurationMs(typeof val === "string" ? val : "");
        if (ms !== null) observeDelay(ms, "google.retryDelay");
      } else if (type === "type.googleapis.com/google.rpc.ErrorInfo") {
        const reason = typeof detail.reason === "string" ? detail.reason.trim().toUpperCase() : "";
        if (ANTIGRAVITY_TERMINAL_POLICY_REASONS.has(reason)) terminalQuota = true;
        if (matchesAntigravityHardQuotaText(reason)) terminalQuota = true;
        const meta = detail.metadata && typeof detail.metadata === "object" ? detail.metadata : null;
        if (meta) {
          for (const field of ["quota_metric", "quotaMetric", "quota_limit", "quotaLimit", "description"]) {
            if (typeof meta[field] === "string" && matchesAntigravityHardQuotaText(meta[field])) {
              terminalQuota = true;
            }
          }
          const qrd = meta.quotaResetDelay ?? meta.quota_reset_delay;
          const ms = parseGoDurationMs(typeof qrd === "string" ? qrd : "");
          if (ms !== null) observeDelay(ms, "google.quotaResetDelay");
        }
      } else if (type === "type.googleapis.com/google.rpc.QuotaFailure") {
        const violations = Array.isArray(detail.violations) ? detail.violations : [];
        for (const v of violations) {
          if (!v || typeof v !== "object") continue;
          for (const field of ["quotaId", "quota_id", "quotaMetric", "quota_metric", "subject", "description"]) {
            if (typeof v[field] === "string" && matchesAntigravityHardQuotaText(v[field])) {
              terminalQuota = true;
            }
          }
        }
      } else if (type === "type.googleapis.com/google.rpc.LocalizedMessage") {
        if (typeof detail.message === "string") {
          if (matchesAntigravityHardQuotaText(detail.message)) terminalQuota = true;
          observeMessageDurations(detail.message, "google.localizedMessage");
        }
      }
    }
  } else if (rawText) {
    if (matchesAntigravityHardQuotaText(rawText)) terminalQuota = true;
    PARTIAL_JSON_RETRY_DELAY_RE.lastIndex = 0;
    let m;
    while ((m = PARTIAL_JSON_RETRY_DELAY_RE.exec(rawText)) !== null) {
      const ms = parseGoDurationMs(m[1]);
      if (ms !== null) observeDelay(ms, "google.partialRetryDelay");
    }
    observeMessageDurations(rawText, "google.message");
  }

  const headerRetry = parseRetryAfterHeaderMs(headers, nowMs);
  if (headerRetry !== null) {
    observeDelay(headerRetry, "retry-after");
  }

  return { terminalQuota, tpuMicroRetry, retryAfterMs, source };
}

function isClaudeWindowAllowed(status) {
  return status === "allowed" || status === "allowed_warning";
}

function isClaudeOverageOnlyRejection(headers, unifiedStatus, status5h, status7d, status7dOI) {
  if (status5h === "rejected" || status7d === "rejected") return false;
  const overageStatus = (getHeaderCaseInsensitive(headers, "anthropic-ratelimit-unified-overage-status") ?? "").trim().toLowerCase();
  const overageDisabledReason = (getHeaderCaseInsensitive(headers, "anthropic-ratelimit-unified-overage-disabled-reason") ?? "").trim();
  const repClaim = (getHeaderCaseInsensitive(headers, "anthropic-ratelimit-unified-representative-claim") ?? "").trim().toLowerCase();
  const isOverageRejected = status7dOI === "rejected" || overageStatus === "rejected" || overageDisabledReason !== "" || repClaim.includes("overage");
  if (!isOverageRejected) return false;
  if (isClaudeWindowAllowed(status5h) && isClaudeWindowAllowed(status7d)) return true;
  if (unifiedStatus === "rejected" && status5h === "" && status7d === "" && repClaim.includes("overage")) {
    return true;
  }
  return false;
}

function parseClaudeRetryInfo(headers, bodyBuffer, nowMs) {
  const unifiedStatus = (getHeaderCaseInsensitive(headers, "anthropic-ratelimit-unified-status") ?? "").trim().toLowerCase();
  const status5h = (getHeaderCaseInsensitive(headers, "anthropic-ratelimit-unified-5h-status") ?? "").trim().toLowerCase();
  const status7d = (getHeaderCaseInsensitive(headers, "anthropic-ratelimit-unified-7d-status") ?? "").trim().toLowerCase();
  const status7dOI = (getHeaderCaseInsensitive(headers, "anthropic-ratelimit-unified-7d_oi-status") ?? "").trim().toLowerCase();
  const overageOnly = isClaudeOverageOnlyRejection(headers, unifiedStatus, status5h, status7d, status7dOI);

  const accountWide = status5h === "rejected" || status7d === "rejected" || (unifiedStatus === "rejected" && !overageOnly);

  // Mirror CLIProxyAPI `ParseClaudeRateLimitResetForError`: explicit per-minute rate limit
  // with no quota-status headers honors `Retry-After` directly without letting an unclassified
  // unified reset stretch the cooldown.
  const parsed = tryParseJsonBody(bodyBuffer);
  const errType = typeof parsed?.error?.type === "string" ? parsed.error.type.trim().toLowerCase() : "";
  const errMsg = typeof parsed?.error?.message === "string" ? parsed.error.message.trim().toLowerCase() : "";
  const hasQuotaStatus = CLAUDE_QUOTA_STATUS_HEADERS.some((h) => (getHeaderCaseInsensitive(headers, h) ?? "").trim() !== "");
  const headerRetry = parseRetryAfterHeaderMs(headers, nowMs);

  if (errType === "rate_limit_error" && CLAUDE_EXPLICIT_PER_MINUTE_MESSAGES.has(errMsg) && !hasQuotaStatus && headerRetry !== null) {
    return { accountWide: false, retryAfterMs: headerRetry, source: "retry-after" };
  }

  let latestMs = null;
  let source = null;
  const observeDelta = (ms, src) => {
    if (typeof ms !== "number" || !Number.isFinite(ms) || ms < 0) return;
    if (ms > MAX_CLAUDE_RATE_LIMIT_WINDOW_MS) return;
    if (latestMs === null || ms > latestMs) {
      latestMs = Math.min(ms, MAX_RETRY_AFTER_MS);
      source = src;
    }
  };

  if (!overageOnly && headerRetry !== null) {
    observeDelta(headerRetry, "retry-after");
  }
  if (status5h === "rejected") {
    const resetAt = parseUnixOrTimestampMs(getHeaderCaseInsensitive(headers, "anthropic-ratelimit-unified-5h-reset"));
    if (resetAt !== null && resetAt > nowMs) observeDelta(resetAt - nowMs, "anthropic.5h-reset");
  }
  if (status7d === "rejected") {
    const resetAt = parseUnixOrTimestampMs(getHeaderCaseInsensitive(headers, "anthropic-ratelimit-unified-7d-reset"));
    if (resetAt !== null && resetAt > nowMs) observeDelta(resetAt - nowMs, "anthropic.7d-reset");
  }
  if (status7dOI === "rejected" && !overageOnly) {
    const resetAt = parseUnixOrTimestampMs(getHeaderCaseInsensitive(headers, "anthropic-ratelimit-unified-7d_oi-reset"));
    if (resetAt !== null && resetAt > nowMs) observeDelta(resetAt - nowMs, "anthropic.7d_oi-reset");
  }
  const unifiedRejected = !overageOnly && (
    unifiedStatus === "rejected" || status5h === "rejected" || status7d === "rejected" || status7dOI === "rejected" ||
    (unifiedStatus === "" && !isClaudeWindowAllowed(status5h) && !isClaudeWindowAllowed(status7d))
  );
  if (unifiedRejected) {
    const unifiedRaw = getHeaderCaseInsensitive(headers, "anthropic-ratelimit-unified-reset");
    const overageRaw = getHeaderCaseInsensitive(headers, "anthropic-ratelimit-unified-overage-reset");
    const repClaim = (getHeaderCaseInsensitive(headers, "anthropic-ratelimit-unified-representative-claim") ?? "").trim().toLowerCase();
    const unifiedAt = parseUnixOrTimestampMs(unifiedRaw);
    const overageAt = parseUnixOrTimestampMs(overageRaw);
    const isBillingBoundary = repClaim.includes("overage") && unifiedAt !== null && overageAt !== null && unifiedAt === overageAt;
    if (!isBillingBoundary && unifiedAt !== null && unifiedAt > nowMs) {
      observeDelta(unifiedAt - nowMs, "anthropic.unified-reset");
    }
  }

  return { accountWide, retryAfterMs: latestMs, source };
}

function parseCodexOrOpenAiRetryInfo(headers, bodyBuffer, statusCode, nowMs) {
  let accountWide = false;
  let retryAfterMs = null;
  let source = null;

  const parsed = tryParseJsonBody(bodyBuffer);
  if (statusCode === 429 && parsed && typeof parsed === "object") {
    const candidates = [parsed.error, parsed, parsed.body?.error, parsed.response?.error];
    for (const q of candidates) {
      if (!q || typeof q !== "object") continue;
      const type = typeof q.type === "string" ? q.type.trim().toLowerCase() : "";
      const code = typeof q.code === "string" ? q.code.trim().toLowerCase() : "";
      if (code === "subscription_sharing_usage_limit_exceeded" || code === "insufficient_quota") {
        accountWide = true;
      }
      if (type === "usage_limit_reached" || code === "subscription_sharing_usage_limit_exceeded") {
        if (typeof q.resets_at === "number" && Number.isFinite(q.resets_at) && q.resets_at > 0) {
          const delta = Math.round(q.resets_at * 1000) - nowMs;
          if (delta > 0) {
            retryAfterMs = Math.min(delta, MAX_RETRY_AFTER_MS);
            source = "codex.resets_at";
            break;
          }
        }
        if (typeof q.resets_in_seconds === "number" && Number.isFinite(q.resets_in_seconds) && q.resets_in_seconds > 0) {
          retryAfterMs = Math.min(Math.round(q.resets_in_seconds * 1000), MAX_RETRY_AFTER_MS);
          source = "codex.resets_in_seconds";
          break;
        }
      }
    }
  }

  if (retryAfterMs === null) {
    const headerRetry = parseRetryAfterHeaderMs(headers, nowMs);
    if (headerRetry !== null) {
      retryAfterMs = headerRetry;
      source = "retry-after";
    }
  }

  if (retryAfterMs === null && statusCode === 429) {
    for (const hdr of ["x-ratelimit-reset-requests", "x-ratelimit-reset-tokens"]) {
      const val = getHeaderCaseInsensitive(headers, hdr);
      const ms = parseGoDurationMs(val ?? "");
      if (ms !== null && (retryAfterMs === null || ms > retryAfterMs)) {
        retryAfterMs = ms;
        source = hdr;
      }
    }
  }

  if (retryAfterMs === null && statusCode === 429 && parsed && typeof parsed === "object") {
    const code = typeof parsed.error?.code === "string" ? parsed.error.code.trim().toLowerCase() : "";
    const msg = typeof parsed.error?.message === "string" ? parsed.error.message.trim().toLowerCase() : "";
    if (code.includes("tpmratelimitexceeded") || (msg.includes("tokens per minute") && msg.includes("limit") && msg.includes("exceeded"))) {
      retryAfterMs = OPENAI_TPM_FALLBACK_RETRY_AFTER_MS;
      source = "openai.tpm-fallback";
    }
  }

  return { accountWide, retryAfterMs, source };
}

/**
 * Classify an upstream HTTP status + headers + error body for CLIProxyAPI-aligned
 * transparent rate-limit / overload retry handling.
 */
export function parseProviderRetrySignal({
  provider = "",
  harness = "",
  statusCode,
  headers = {},
  bodyBuffer = null,
  nowMs = Date.now(),
}) {
  const isGoogle = provider === "google" || harness === "agy";
  const isAnthropic = provider === "anthropic" || harness === "claude";

  if (isGoogle) {
    const g = parseGoogleBodyRetryInfo(bodyBuffer, headers, nowMs);
    if (g.terminalQuota) {
      return {
        retryable: false,
        terminalQuota: true,
        accountWide: false,
        tpuMicroRetry: false,
        retryAfterMs: g.retryAfterMs,
        source: g.source,
      };
    }
    const statusRetryable = isRetryableUpstreamStatus(statusCode);
    if (!statusRetryable) {
      return {
        retryable: false,
        terminalQuota: false,
        accountWide: false,
        tpuMicroRetry: false,
        retryAfterMs: g.retryAfterMs,
        source: g.source,
      };
    }
    // Mirror CLIProxyAPI `isAntigravityRetryDelayCeilingExceeded`: delays above 240s are not retried inline.
    if (g.retryAfterMs !== null && g.retryAfterMs > ANTIGRAVITY_RETRY_DELAY_CEILING_MS) {
      return {
        retryable: false,
        terminalQuota: false,
        accountWide: false,
        tpuMicroRetry: false,
        retryAfterMs: g.retryAfterMs,
        source: g.source,
      };
    }
    return {
      retryable: true,
      terminalQuota: false,
      accountWide: false,
      tpuMicroRetry: g.tpuMicroRetry,
      retryAfterMs: g.retryAfterMs,
      source: g.source,
    };
  }

  const isRetryableStatus = isRetryableUpstreamStatus(statusCode);
  if (!isRetryableStatus) {
    return {
      retryable: false,
      terminalQuota: false,
      accountWide: false,
      tpuMicroRetry: false,
      retryAfterMs: parseRetryAfterHeaderMs(headers, nowMs),
      source: null,
    };
  }

  if (isAnthropic) {
    const c = parseClaudeRetryInfo(headers, bodyBuffer, nowMs);
    return {
      retryable: true,
      terminalQuota: false,
      accountWide: c.accountWide,
      tpuMicroRetry: false,
      retryAfterMs: c.retryAfterMs,
      source: c.source,
    };
  }

  const o = parseCodexOrOpenAiRetryInfo(headers, bodyBuffer, statusCode, nowMs);
  return {
    retryable: true,
    terminalQuota: false,
    accountWide: o.accountWide,
    tpuMicroRetry: false,
    retryAfterMs: o.retryAfterMs,
    source: o.source,
  };
}

/**
 * Exact CLIProxyAPI `nextQuotaCooldown` (`sdk/cliproxy/auth/conductor_cooldown.go:6113-6128`):
 * exponential ladder `1s, 2s, 4s, 8s, ...` capped at `30m`.
 */
export function nextQuotaCooldownMs(prevLevel) {
  const safeLevel = Number.isInteger(prevLevel) && prevLevel > 0 ? Math.min(prevLevel, 20) : 0;
  const raw = QUOTA_BACKOFF_BASE_MS * (2 ** safeLevel);
  const cooldownMs = Math.max(QUOTA_BACKOFF_BASE_MS, Math.min(raw, QUOTA_BACKOFF_MAX_MS));
  if (cooldownMs >= QUOTA_BACKOFF_MAX_MS) {
    return { cooldownMs: QUOTA_BACKOFF_MAX_MS, nextLevel: safeLevel };
  }
  return { cooldownMs, nextLevel: safeLevel + 1 };
}

/**
 * Exact CLIProxyAPI `AntigravityTPURetryBackoff` (`helps/antigravity_rpc_error.go:159-168`):
 * `100ms, 200ms, 400ms`, honoring a smaller non-negative upstream retryAfter hint.
 */
export function antigravityTpuRetryBackoffMs(attempt, retryAfterMs = null) {
  const safeAttempt = Number.isInteger(attempt) && attempt > 0 ? Math.min(attempt, 10) : 0;
  const backoff = ANTIGRAVITY_INITIAL_TPU_BACKOFF_MS * (2 ** safeAttempt);
  if (typeof retryAfterMs === "number" && Number.isFinite(retryAfterMs) && retryAfterMs >= 0 && retryAfterMs < backoff) {
    return Math.round(retryAfterMs);
  }
  return backoff;
}

/**
 * Exact CLIProxyAPI `jitteredCooldownWait` (`sdk/cliproxy/auth/conductor_selection.go:2296-2310`):
 * Adds random jitter in `[0, min(wait/4, 2s, maxWait - wait))` so concurrent requests
 * waiting on the same recovery deadline do not wake in lockstep, without ever pushing
 * the wait past `maxWaitMs`.
 */
export function jitteredCooldownWaitMs(waitMs, maxWaitMs, randomIntFn = (maxExclusive) => cryptoRandomInt(0, maxExclusive)) {
  if (!Number.isFinite(waitMs) || waitMs <= 0) return 0;
  let jitterRange = Math.floor(waitMs / 4);
  if (jitterRange > COOLDOWN_WAIT_JITTER_CAP_MS) {
    jitterRange = COOLDOWN_WAIT_JITTER_CAP_MS;
  }
  if (Number.isFinite(maxWaitMs) && maxWaitMs > 0 && jitterRange > maxWaitMs - waitMs) {
    jitterRange = Math.floor(maxWaitMs - waitMs);
  }
  if (jitterRange <= 0) return Math.round(waitMs);
  const jitter = Math.max(0, Math.min(jitterRange - 1, Math.floor(randomIntFn(jitterRange))));
  return Math.round(waitMs + jitter);
}

/** Abortable timer helper with guaranteed listener & timer cleanup. */
export function sleepAbortable(ms, signal) {
  if (ms <= 0) return Promise.resolve();
  if (signal?.aborted) {
    return Promise.reject(Object.assign(new Error("aborted"), { name: "AbortError", aborted: true }));
  }
  return new Promise((resolve, reject) => {
    const onAbort = () => {
      clearTimeout(timer);
      reject(Object.assign(new Error("aborted"), { name: "AbortError", aborted: true }));
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    timer.unref?.();
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

const MAX_TRACKED_ACCOUNTS = 512;
const MAX_MODELS_PER_ACCOUNT = 32;

/**
 * Shared per-account concurrency, pacing, and cooldown coordinator.
 *
 * - Concurrency & start spacing (`minSpacingMs`) are enforced per `accountKey`,
 *   preventing multiple agents sharing one account (e.g. several `agy` agents
 *   sharing one Antigravity account) from stampeding upstream simultaneously.
 * - Cooldowns are tracked per `(accountKey, modelKey)` with account-wide
 *   escalation when the provider reports a shared account quota rejection.
 * - Concurrent failures landing inside an already-open cooldown window reuse
 *   that window without escalating `backoffLevel` (CLIProxyAPI `quotaCooldownAfterFailure`).
 */
export function createAccountRateLimitCoordinator({
  maxConcurrencyPerAccount = undefined,
  maxConcurrencyByProvider = undefined,
  minSpacingMs = DEFAULT_ACCOUNT_MIN_SPACING_MS,
  maxRetries = DEFAULT_REQUEST_RETRY,
  maxWaitMs = DEFAULT_MAX_RETRY_INTERVAL_MS,
  transientBackoffBaseMs = QUOTA_BACKOFF_BASE_MS,
  now = Date.now,
  randomIntFn = (maxExclusive) => cryptoRandomInt(0, maxExclusive),
  sleepFn = sleepAbortable,
} = {}) {
  const sanitizedGlobal = sanitizePositiveConcurrency(maxConcurrencyPerAccount);
  const resolvedFallbackConcurrency = sanitizedGlobal ?? DEFAULT_ACCOUNT_MAX_CONCURRENCY;
  const resolvedByProvider = { ...DEFAULT_PROVIDER_MAX_CONCURRENCY };
  if (sanitizedGlobal !== null) {
    for (const k of Object.keys(resolvedByProvider)) {
      resolvedByProvider[k] = sanitizedGlobal;
    }
  }
  if (maxConcurrencyByProvider && typeof maxConcurrencyByProvider === "object" && !Array.isArray(maxConcurrencyByProvider)) {
    for (const [rawKey, rawVal] of Object.entries(maxConcurrencyByProvider)) {
      const key = normalizeProviderKey(rawKey);
      const cap = sanitizePositiveConcurrency(rawVal);
      if (key && cap !== null) {
        resolvedByProvider[key] = cap;
      }
    }
  }
  const maxConcurrencyForProvider = (provider) => {
    const key = normalizeProviderKey(provider);
    if (key && Object.hasOwn(resolvedByProvider, key)) {
      return resolvedByProvider[key];
    }
    return resolvedFallbackConcurrency;
  };
  const safeTransientBaseMs = Number.isFinite(transientBackoffBaseMs) && transientBackoffBaseMs > 0
    ? transientBackoffBaseMs
    : QUOTA_BACKOFF_BASE_MS;
  const transientBackoffMs = (attempt = 0) => {
    const safeAttempt = Number.isInteger(attempt) && attempt > 0 ? Math.min(attempt, 20) : 0;
    return Math.min(safeTransientBaseMs * (2 ** safeAttempt), QUOTA_BACKOFF_MAX_MS);
  };
  const accounts = new Map();

  const getOrCreateAccount = (accountKey) => {
    let state = accounts.get(accountKey);
    if (!state) {
      state = {
        activeCount: 0,
        maxConcurrency: maxConcurrencyForProvider(inferProviderFromAccountKey(accountKey)),
        lastDispatchAtMs: 0,
        accountCooldown: { untilMs: 0, backoffLevel: 0, statusCode: 429 },
        modelCooldowns: new Map(),
        waiters: [],
      };
    } else {
      accounts.delete(accountKey);
    }
    accounts.set(accountKey, state);
    while (accounts.size > MAX_TRACKED_ACCOUNTS) {
      const oldestKey = accounts.keys().next().value;
      if (oldestKey === undefined || oldestKey === accountKey) break;
      const oldest = accounts.get(oldestKey);
      if (oldest && oldest.activeCount === 0 && oldest.waiters.length === 0) {
        accounts.delete(oldestKey);
      } else {
        break;
      }
    }
    return state;
  };

  const getOrCreateModelCooldown = (accountState, modelKey) => {
    const key = modelKey || "*";
    let mc = accountState.modelCooldowns.get(key);
    if (!mc) {
      mc = { untilMs: 0, backoffLevel: 0, statusCode: 429 };
    } else {
      accountState.modelCooldowns.delete(key);
    }
    accountState.modelCooldowns.set(key, mc);
    while (accountState.modelCooldowns.size > MAX_MODELS_PER_ACCOUNT) {
      const oldest = accountState.modelCooldowns.keys().next().value;
      if (oldest === undefined) break;
      accountState.modelCooldowns.delete(oldest);
    }
    return mc;
  };

  const getActiveCooldown = (accountKey, modelKey, nowMs = now()) => {
    const state = accounts.get(accountKey);
    if (!state) return null;
    const acct = state.accountCooldown;
    const model = state.modelCooldowns.get(modelKey || "*");
    let best = null;
    if (acct && acct.untilMs > nowMs) {
      best = { untilMs: acct.untilMs, statusCode: acct.statusCode, scope: "account" };
    }
    if (model && model.untilMs > nowMs && (!best || model.untilMs > best.untilMs)) {
      best = { untilMs: model.untilMs, statusCode: model.statusCode, scope: "model" };
    }
    return best;
  };

  const recordRateLimit = ({
    accountKey,
    modelKey = "*",
    statusCode = 429,
    retryAfterMs = null,
    accountWide = false,
    tpuMicroRetry = false,
    attempt = 0,
    nowMs = now(),
  }) => {
    const state = getOrCreateAccount(accountKey);
    if (tpuMicroRetry) {
      const waitMs = antigravityTpuRetryBackoffMs(attempt, retryAfterMs);
      return { waitMs, untilMs: nowMs + waitMs, backoffLevel: 0 };
    }
    // Single-request 500/502/504 without an account-wide quota flag back off per-request
    // (honoring Retry-After if present) without blocking unrelated sibling sessions.
    if (!accountWide && (statusCode === 500 || statusCode === 502 || statusCode === 504)) {
      if (retryAfterMs === 0) {
        return { waitMs: 0, untilMs: nowMs, backoffLevel: 0 };
      }
      const waitMs = typeof retryAfterMs === "number" && Number.isFinite(retryAfterMs) && retryAfterMs > 0
        ? retryAfterMs
        : transientBackoffMs(attempt);
      return { waitMs, untilMs: nowMs + waitMs, backoffLevel: 0 };
    }
    const target = accountWide ? state.accountCooldown : getOrCreateModelCooldown(state, modelKey);
    target.statusCode = statusCode;

    if (retryAfterMs === 0) {
      // Explicit zero retry hint (e.g. Retry-After: 0 or retryDelay: "0s") means immediate retry.
      return { waitMs: 0, untilMs: nowMs, backoffLevel: target.backoffLevel };
    }

    if (typeof retryAfterMs === "number" && Number.isFinite(retryAfterMs) && retryAfterMs > 0) {
      const nextUntil = Math.max(target.untilMs, nowMs + retryAfterMs);
      target.untilMs = nextUntil;
      return { waitMs: Math.max(0, nextUntil - nowMs), untilMs: nextUntil, backoffLevel: target.backoffLevel };
    }

    // Mirror CLIProxyAPI `quotaCooldownAfterFailure`: failures landing while a previous
    // cooldown window is still open reuse that window instead of escalating `backoffLevel`.
    if (target.untilMs > nowMs) {
      return {
        waitMs: target.untilMs - nowMs,
        untilMs: target.untilMs,
        backoffLevel: target.backoffLevel,
      };
    }

    const { cooldownMs, nextLevel } = nextQuotaCooldownMs(target.backoffLevel);
    target.backoffLevel = nextLevel;
    target.untilMs = nowMs + cooldownMs;
    return { waitMs: cooldownMs, untilMs: target.untilMs, backoffLevel: target.backoffLevel };
  };

  const recordSuccess = (accountKey, modelKey = "*") => {
    const state = accounts.get(accountKey);
    if (!state) return;
    state.accountCooldown.backoffLevel = 0;
    state.accountCooldown.untilMs = 0;
    const mc = state.modelCooldowns.get(modelKey || "*");
    if (mc) {
      mc.backoffLevel = 0;
      mc.untilMs = 0;
    }
  };

  const waitForSlotAvailable = (accountState, timeoutMs, signal) => {
    if (signal?.aborted) {
      return Promise.reject(Object.assign(new Error("aborted"), { name: "AbortError", aborted: true }));
    }
    return new Promise((resolve, reject) => {
      const waiter = {
        settled: false,
        wake() {
          if (this.settled) return;
          this.settled = true;
          cleanup();
          resolve(true);
        },
        fail(err) {
          if (this.settled) return;
          this.settled = true;
          cleanup();
          reject(err);
        },
      };
      const removeWaiter = () => {
        const idx = accountState.waiters.indexOf(waiter);
        if (idx !== -1) accountState.waiters.splice(idx, 1);
      };
      const onAbort = () => {
        removeWaiter();
        waiter.fail(Object.assign(new Error("aborted"), { name: "AbortError", aborted: true }));
      };
      let timer = null;
      const cleanup = () => {
        if (timer) { clearTimeout(timer); timer = null; }
        signal?.removeEventListener("abort", onAbort);
      };
      if (Number.isFinite(timeoutMs) && timeoutMs >= 0) {
        timer = setTimeout(() => {
          removeWaiter();
          if (!waiter.settled) {
            waiter.settled = true;
            cleanup();
            resolve(false);
          }
        }, timeoutMs);
        timer.unref?.();
      }
      signal?.addEventListener("abort", onAbort, { once: true });
      accountState.waiters.push(waiter);
    });
  };

  const wakeNextWaiter = (accountState) => {
    const cap = accountState.maxConcurrency || resolvedFallbackConcurrency;
    while (accountState.waiters.length > 0 && accountState.activeCount < cap) {
      const next = accountState.waiters.shift();
      if (next && !next.settled) {
        next.wake();
        break;
      }
    }
  };

  const makeRelease = (accountState) => {
    let released = false;
    return () => {
      if (released) return;
      released = true;
      accountState.activeCount = Math.max(0, accountState.activeCount - 1);
      wakeNextWaiter(accountState);
    };
  };

  const acquire = async ({
    accountKey,
    modelKey = "*",
    provider = null,
    signal = null,
    remainingBudgetMs = maxWaitMs,
    onCooldownWait = null,
  }) => {
    const state = getOrCreateAccount(accountKey);
    const effectiveLimit = maxConcurrencyForProvider(provider ?? inferProviderFromAccountKey(accountKey));
    state.maxConcurrency = effectiveLimit;
    let waitedMs = 0;
    let slotWaitedMs = 0;
    let acquiredSlot = false;

    try {
      while (true) {
        if (signal?.aborted) {
          throw Object.assign(new Error("aborted"), { name: "AbortError", aborted: true });
        }
        const budgetLeft = Math.max(0, remainingBudgetMs - waitedMs);

        // 1. Respect active shared account/model cooldown before consuming a slot.
        const activeCooldown = getActiveCooldown(accountKey, modelKey, now());
        if (activeCooldown) {
          const remainingCooldownMs = Math.max(0, activeCooldown.untilMs - now());
          if (remainingCooldownMs > 0) {
            if (budgetLeft <= 0 || remainingCooldownMs > budgetLeft) {
              return {
                acquired: false,
                blockedByCooldown: true,
                statusCode: activeCooldown.statusCode || 429,
                retryAfterMs: remainingCooldownMs,
                waitedMs,
              };
            }
            const sleepMs = jitteredCooldownWaitMs(remainingCooldownMs, budgetLeft, randomIntFn);
            if (typeof onCooldownWait === "function" && remainingCooldownMs >= 50) {
              onCooldownWait({
                waitMs: sleepMs,
                statusCode: activeCooldown.statusCode || 429,
                sharedCooldown: true,
              });
            }
            // Avoid head-of-line blocking other models on the same account while we sleep on cooldown.
            wakeNextWaiter(state);
            const sleepStart = now();
            await sleepFn(sleepMs, signal);
            waitedMs += Math.max(0, now() - sleepStart);
            continue;
          }
        }

        // 2. Enforce per-account concurrency limit (FIFO queue, abort-safe).
        if (state.activeCount >= effectiveLimit) {
          if (budgetLeft <= 0) {
            return {
              acquired: false,
              capacityExhausted: true,
              statusCode: 429,
              retryAfterMs: 1_000,
              waitedMs,
              slotWaitedMs,
            };
          }
          const waitStart = now();
          const woke = await waitForSlotAvailable(state, budgetLeft, signal);
          const slotDelta = Math.max(0, now() - waitStart);
          waitedMs += slotDelta;
          slotWaitedMs += slotDelta;
          if (!woke) {
            return {
              acquired: false,
              capacityExhausted: true,
              statusCode: 429,
              retryAfterMs: 1_000,
              waitedMs,
              slotWaitedMs,
            };
          }
          continue;
        }

        // 3. Reserve concurrency slot and enforce per-account start spacing (pacing).
        state.activeCount += 1;
        const release = makeRelease(state);
        try {
          if (minSpacingMs > 0) {
            const currentNow = now();
            const earliest = state.lastDispatchAtMs + minSpacingMs;
            if (state.lastDispatchAtMs > 0 && earliest > currentNow) {
              const paceDelayMs = earliest - currentNow;
              if (paceDelayMs > Math.max(0, remainingBudgetMs - waitedMs)) {
                release();
                return {
                  acquired: false,
                  capacityExhausted: true,
                  statusCode: 429,
                  retryAfterMs: Math.max(1_000, paceDelayMs),
                  waitedMs,
                };
              }
              state.lastDispatchAtMs = earliest;
              const paceStart = now();
              await sleepFn(paceDelayMs, signal);
              waitedMs += Math.max(0, now() - paceStart);
            } else {
              state.lastDispatchAtMs = currentNow;
            }
          }
          acquiredSlot = true;
          return {
            acquired: true,
            waitedMs,
            slotWaitedMs,
            release,
          };
        } catch (err) {
          release();
          throw err;
        }
      }
    } finally {
      // If a woken waiter exits without acquiring a slot (aborted, cooldown > budget, or budget <= 0),
      // hand off immediately to the next queued waiter so sibling models are never stranded.
      if (!acquiredSlot) {
        wakeNextWaiter(state);
      }
    }
  };

  return Object.freeze({
    maxRetries,
    maxWaitMs,
    maxConcurrencyPerAccount: resolvedFallbackConcurrency,
    maxConcurrencyByProvider: Object.freeze({ ...resolvedByProvider }),
    maxConcurrencyForProvider,
    minSpacingMs,
    getActiveCooldown,
    recordRateLimit,
    recordSuccess,
    transientBackoffMs,
    acquire,
    jitteredWait: (waitMs, budgetMs) => jitteredCooldownWaitMs(waitMs, budgetMs, randomIntFn),
    sleep: (ms, signal) => sleepFn(ms, signal),
  });
}
