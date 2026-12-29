/**
 * CLIProxyAPI-style passive quota & rate-limit header observer.
 * Extracts vendor rate-limit metadata from proxied upstream responses without
 * ever reading, logging, or storing auth tokens. Idle accounts keep their
 * last-known reading; unseen accounts remain `null` (unknown, never fabricated 0).
 */

function parseHeaderMap(rawHeaders) {
  const map = new Map();
  if (!Array.isArray(rawHeaders)) return map;
  for (let i = 0; i + 1 < rawHeaders.length; i += 2) {
    const name = String(rawHeaders[i]).toLowerCase();
    // Never touch auth/cookie headers.
    if (name === "authorization" || name === "x-api-key" || name === "cookie" || name === "set-cookie") {
      continue;
    }
    map.set(name, String(rawHeaders[i + 1]).trim());
  }
  return map;
}

function parseFiniteNumber(value) {
  if (value === undefined || value === "") return null;
  const n = Number(value);
  return Number.isFinite(n) ? n : null;
}

export function extractQuotaSignals(harness, rawHeaders, nowMs = Date.now()) {
  const h = parseHeaderMap(rawHeaders);
  const windows = [];

  if (harness === "claude" || harness === "hermes" || harness === "pi") {
    for (const [label, prefix] of [
      ["5h", "anthropic-ratelimit-unified-5h"],
      ["7d", "anthropic-ratelimit-unified-7d"],
    ]) {
      const utilization = parseFiniteNumber(h.get(`${prefix}-utilization`));
      const resetAt = parseFiniteNumber(h.get(`${prefix}-reset`));
      const status = h.get(`${prefix}-status`) ?? null;
      if (utilization !== null || resetAt !== null || status !== null) {
        windows.push({
          window: label,
          usedPercent: utilization !== null ? Math.max(0, Math.min(100, utilization * 100)) : null,
          resetsAtUnixSec: resetAt,
          status,
        });
      }
    }
  }
  if (harness === "codex" || harness === "openai" || harness === "opencode" || harness === "hermes" || harness === "pi") {
    for (const [label, prefix] of [
      ["primary", "x-codex-primary"],
      ["secondary", "x-codex-secondary"],
    ]) {
      const usedPercent = parseFiniteNumber(h.get(`${prefix}-used-percent`));
      const resetAt = parseFiniteNumber(h.get(`${prefix}-reset-at`));
      if (usedPercent !== null || resetAt !== null) {
        windows.push({
          window: label,
          usedPercent: usedPercent !== null ? Math.max(0, Math.min(100, usedPercent)) : null,
          resetsAtUnixSec: resetAt,
          status: null,
        });
      }
    }
    const remReq = parseFiniteNumber(h.get("x-ratelimit-remaining-requests"));
    const remTok = parseFiniteNumber(h.get("x-ratelimit-remaining-tokens"));
    if (remReq !== null || remTok !== null) {
      windows.push({
        window: "ratelimit",
        usedPercent: null,
        resetsAtUnixSec: null,
        status: null,
        remainingRequests: remReq,
        remainingTokens: remTok,
      });
    }
  }

  const retryAfterSec = parseFiniteNumber(h.get("retry-after"));
  if (windows.length === 0 && retryAfterSec === null) {
    return null;
  }
  return Object.freeze({
    harness,
    observedAtMs: nowMs,
    retryAfterSec,
    windows: Object.freeze(windows.map((w) => Object.freeze(w))),
  });
}

function parseIsoToUnixSec(value) {
  if (typeof value !== "string" || !value.trim()) return null;
  const ms = Date.parse(value);
  return Number.isFinite(ms) ? Math.floor(ms / 1000) : null;
}

/**
 * Passively extract normalized rate-limit windows from a Claude `GET /api/oauth/usage`
 * response body (`five_hour`, `seven_day`, `seven_day_opus`, `seven_day_sonnet`,
 * `seven_day_oauth_apps`, `model_scoped[]`, `extra_usage`) without storing credentials or PII.
 */
export function extractClaudeOAuthUsage(payload) {
  if (!payload || typeof payload !== "object") return [];
  const root =
    payload.rate_limits && typeof payload.rate_limits === "object"
      ? payload.rate_limits
      : payload;
  const windows = [];
  const pushWindow = (label, slot, windowSeconds = null) => {
    if (!slot || typeof slot !== "object" || windows.length >= 16) return;
    const util = parseFiniteNumber(slot.utilization);
    const resetAt = parseIsoToUnixSec(slot.resets_at ?? slot.resetsAt);
    if (util === null && resetAt === null) return;
    const clamped = util === null ? null : Math.max(0, Math.min(100, util));
    const entry = {
      window: label,
      usedPercent: clamped,
      resetsAtUnixSec: resetAt,
      status: clamped !== null && clamped >= 100 ? "exhausted" : null,
    };
    if (windowSeconds !== null) entry.windowSeconds = windowSeconds;
    windows.push(Object.freeze(entry));
  };

  pushWindow("5h", root.five_hour, 5 * 3600);
  pushWindow("7d", root.seven_day, 7 * 86_400);
  pushWindow("7d_opus", root.seven_day_opus, 7 * 86_400);
  pushWindow("7d_sonnet", root.seven_day_sonnet, 7 * 86_400);
  pushWindow("7d_oauth_apps", root.seven_day_oauth_apps, 7 * 86_400);

  if (Array.isArray(root.model_scoped)) {
    for (const item of root.model_scoped.slice(0, 8)) {
      if (!item || typeof item !== "object") continue;
      const name = typeof item.display_name === "string" && item.display_name.trim()
        ? `7d_${item.display_name.trim().slice(0, 32)}`
        : "7d_model";
      pushWindow(name, item, 7 * 86_400);
    }
  }

  const extra = root.extra_usage ?? payload.extra_usage;
  if (extra && typeof extra === "object" && extra.is_enabled === true && windows.length < 16) {
    const util = parseFiniteNumber(extra.utilization);
    if (util !== null) {
      windows.push(
        Object.freeze({
          window: "extra_usage",
          usedPercent: Math.max(0, Math.min(100, util)),
          resetsAtUnixSec: null,
          status: util >= 100 ? "exhausted" : null,
        }),
      );
    }
  }

  return windows;
}

export function createQuotaObserver({ maxEntries = 256, onObservation } = {}) {
  const latest = new Map();
  return Object.freeze({
    observe({ bindingId, harness, accountRef = null, rawHeaders, nowMs = Date.now() }) {
      const signal = extractQuotaSignals(harness, rawHeaders, nowMs);
      if (!signal) return null;
      const key = accountRef ? `account:${harness}:${accountRef}` : `binding:${harness}:${bindingId}`;
      const record = Object.freeze({
        key,
        bindingId,
        harness,
        accountRef,
        ...signal,
      });
      if (!latest.has(key) && latest.size >= maxEntries) {
        const oldestKey = latest.keys().next().value;
        if (oldestKey !== undefined) latest.delete(oldestKey);
      }
      latest.set(key, record);
      onObservation?.(record);
      return record;
    },
    observeWindows({ bindingId, harness, accountRef = null, windows, retryAfterSec = null, nowMs = Date.now() }) {
      if (!Array.isArray(windows) || windows.length === 0) return null;
      const key = accountRef ? `account:${harness}:${accountRef}` : `binding:${harness}:${bindingId}`;
      const record = Object.freeze({
        key,
        bindingId,
        harness,
        accountRef,
        observedAtMs: nowMs,
        retryAfterSec,
        windows: Object.freeze(windows.map((w) => Object.freeze({ ...w }))),
      });
      if (!latest.has(key) && latest.size >= maxEntries) {
        const oldestKey = latest.keys().next().value;
        if (oldestKey !== undefined) latest.delete(oldestKey);
      }
      latest.set(key, record);
      onObservation?.(record);
      return record;
    },
    get(key) {
      return latest.get(key) ?? null;
    },
    snapshot() {
      return [...latest.values()];
    },
  });
}

/**
 * Extract token usage counts passively from a Claude Messages or OpenAI Responses
 * JSON object (or SSE JSON event payload). Returns null if no usage object is present.
 */
export function extractTokenUsage(payload) {
  if (!payload || typeof payload !== "object") return null;
  const u =
    payload.usage ??
    payload.message?.usage ??
    payload.response?.usage ??
    null;
  if (!u || typeof u !== "object") return null;
  const inputTokens = parseFiniteNumber(u.input_tokens ?? u.prompt_tokens) ?? 0;
  const outputTokens = parseFiniteNumber(u.output_tokens ?? u.completion_tokens) ?? 0;
  const cacheReadTokens = parseFiniteNumber(u.cache_read_input_tokens ?? u.input_tokens_details?.cached_tokens) ?? 0;
  const cacheCreationTokens = parseFiniteNumber(u.cache_creation_input_tokens) ?? 0;
  if (inputTokens === 0 && outputTokens === 0 && cacheReadTokens === 0 && cacheCreationTokens === 0) {
    return null;
  }
  return Object.freeze({ inputTokens, outputTokens, cacheReadTokens, cacheCreationTokens });
}

/**
 * Per-agent and per-account passive metrics collector:
 * tracks request counts, error counts, latency, byte totals, token totals,
 * and latest passive quota signals without ever storing auth tokens or bodies.
 */
export function createMetricsCollector({ quotaObserver = createQuotaObserver() } = {}) {
  const byAgent = new Map();
  const byAccount = new Map();

  const bump = (map, key, sample) => {
    let acc = map.get(key);
    if (!acc) {
      acc = {
        key,
        requestsTotal: 0,
        errorsTotal: 0,
        latencyMsTotal: 0,
        latencyMsLast: 0,
        bytesInTotal: 0,
        bytesOutTotal: 0,
        inputTokensTotal: 0,
        outputTokensTotal: 0,
        cacheReadTokensTotal: 0,
        cacheCreationTokensTotal: 0,
        lastObservedAtMs: 0,
      };
      map.set(key, acc);
    }
    acc.requestsTotal += 1;
    if (sample.error) acc.errorsTotal += 1;
    acc.latencyMsTotal += sample.latencyMs ?? 0;
    acc.latencyMsLast = sample.latencyMs ?? 0;
    acc.bytesInTotal += sample.bytesIn ?? 0;
    acc.bytesOutTotal += sample.bytesOut ?? 0;
    if (sample.tokens) {
      acc.inputTokensTotal += sample.tokens.inputTokens;
      acc.outputTokensTotal += sample.tokens.outputTokens;
      acc.cacheReadTokensTotal += sample.tokens.cacheReadTokens;
      acc.cacheCreationTokensTotal += sample.tokens.cacheCreationTokens;
    }
    acc.lastObservedAtMs = sample.nowMs ?? Date.now();
  };

  return Object.freeze({
    recordModelRequest({
      agentId,
      bindingId,
      harness,
      accountRef = null,
      latencyMs = 0,
      bytesIn = 0,
      bytesOut = 0,
      statusCode = 200,
      error = false,
      rawHeaders = [],
      tokens = null,
      nowMs = Date.now(),
    }) {
      const sample = { latencyMs, bytesIn, bytesOut, error: error || statusCode >= 400, tokens, nowMs };
      if (agentId) bump(byAgent, `${harness}:${agentId}`, sample);
      if (accountRef) bump(byAccount, `${harness}:${accountRef}`, sample);
      const quota = rawHeaders.length > 0
        ? quotaObserver.observe({ bindingId, harness, accountRef, rawHeaders, nowMs })
        : null;
      return Object.freeze({ quota });
    },
    getAgentMetrics(harness, agentId) {
      const rec = byAgent.get(`${harness}:${agentId}`);
      return rec ? Object.freeze({ ...rec }) : null;
    },
    getAccountMetrics(harness, accountRef) {
      const rec = byAccount.get(`${harness}:${accountRef}`);
      return rec ? Object.freeze({ ...rec }) : null;
    },
    quotaObserver,
  });
}
