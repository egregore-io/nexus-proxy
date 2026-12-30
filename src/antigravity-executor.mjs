/**
 * CLIProxyAPI-style Antigravity (`agy`) CloudCode executor helpers.
 *
 * Antigravity's native CLI (`agy`) honors `CLOUD_CODE_URL` to redirect its
 * `/v1internal:*` CloudCode Assist traffic to a loopback endpoint while keeping
 * the user's native Google OAuth login untouched (never reading, minting, or
 * persisting OAuth tokens in the proxy).
 */

export const DEFAULT_ANTIGRAVITY_ORIGIN = "https://daily-cloudcode-pa.googleapis.com";
export const DEFAULT_ANTIGRAVITY_BASE_PATH = "";

const GENERATION_ENDPOINTS = new Set([
  "/v1internal:streamGenerateContent",
  "/v1internal:generateContent",
]);

const QUOTA_ENDPOINTS = new Set([
  "/v1internal:retrieveUserQuotaSummary",
  "/v1internal:retrieveUserQuota",
]);

const MODELS_ENDPOINTS = new Set([
  "/v1internal:fetchAvailableModels",
]);

const MAX_OBSERVED_MODELS = 128;
const MAX_CONTEXT_WINDOW_TOKENS = 100_000_000;
const MODEL_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:@/+=-]{0,127}$/;

/**
 * Return true when a CloudCode `/v1internal:*` path carries a Gemini/Antigravity
 * generation request body suitable for `model.beforeRequest` hooks and turn-boundary
 * context injection. Auxiliary endpoints (`loadCodeAssist`, `fetchAvailableModels`,
 * `countTokens`, `retrieveUserQuotaSummary`, `fetchUserInfo`, etc.) pass through
 * cleanly without hook mutation.
 */
export function isAntigravityGenerationEndpoint(targetPath) {
  const pathOnly = String(targetPath ?? "").split("?", 1)[0];
  return GENERATION_ENDPOINTS.has(pathOnly);
}

/**
 * Return true when a CloudCode `/v1internal:*` path returns a passive user quota
 * summary payload (`retrieveUserQuotaSummary` / `retrieveUserQuota`).
 */
export function isAntigravityQuotaEndpoint(targetPath) {
  const pathOnly = String(targetPath ?? "").split("?", 1)[0];
  return QUOTA_ENDPOINTS.has(pathOnly);
}

/**
 * Return true when a CloudCode `/v1internal:*` path returns the server's
 * available model catalog (`fetchAvailableModels`), which carries each model's
 * authoritative `maxTokens` / context window limit.
 */
export function isAntigravityModelsEndpoint(targetPath) {
  const pathOnly = String(targetPath ?? "").split("?", 1)[0];
  return MODELS_ENDPOINTS.has(pathOnly);
}

function positiveBoundedInt(value) {
  const n = finiteNumber(value);
  if (n === null || !Number.isSafeInteger(n) || n <= 0 || n > MAX_CONTEXT_WINDOW_TOKENS) {
    return null;
  }
  return n;
}

function cleanModelId(raw) {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (!trimmed || !MODEL_ID_RE.test(trimmed)) return null;
  return trimmed;
}

/**
 * Passively extract `{ modelId, contextWindowTokens }` entries from an
 * Antigravity `fetchAvailableModels` response without storing any prose,
 * descriptions, or credentials.
 */
export function extractAntigravityModelContextWindows(payload) {
  if (!payload || typeof payload !== "object") return [];
  const root =
    payload.response && typeof payload.response === "object"
      ? payload.response
      : payload.data && typeof payload.data === "object"
        ? payload.data
        : payload;
  const out = [];
  const seen = new Set();
  const push = (rawId, obj) => {
    if (out.length >= MAX_OBSERVED_MODELS || !obj || typeof obj !== "object") return;
    const modelId = cleanModelId(
      rawId ?? obj.modelId ?? obj.model_id ?? obj.canonicalModelId ?? obj.canonical_model_id ?? obj.id ?? obj.name,
    );
    if (!modelId || seen.has(modelId)) return;
    const limit = positiveBoundedInt(
      obj.maxTokens
      ?? obj.max_tokens
      ?? obj.inputTokenLimit
      ?? obj.input_token_limit
      ?? obj.contextWindow
      ?? obj.context_window
      ?? obj.contextWindowSize
      ?? obj.context_window_size,
    );
    if (limit === null) return;
    seen.add(modelId);
    out.push(Object.freeze({ modelId, contextWindowTokens: limit }));
  };

  for (const field of [root.models, root.availableModels, root.available_models]) {
    if (Array.isArray(field)) {
      for (const item of field) push(null, item);
    } else if (field && typeof field === "object") {
      for (const [key, item] of Object.entries(field)) {
        push(key, item);
        if (item && typeof item === "object") {
          for (const alias of [item.modelId, item.model_id, item.canonicalModelId, item.canonical_model_id]) {
            push(alias, item);
          }
        }
      }
    }
  }
  return out;
}

function finiteNumber(value) {
  if (typeof value === "number" && Number.isFinite(value)) return value;
  if (typeof value === "string" && value.trim() !== "") {
    const n = Number(value);
    if (Number.isFinite(n)) return n;
  }
  return null;
}

/**
 * Extract normalized token usage from an Antigravity / Gemini CloudCode JSON
 * response or SSE `data:` event (`response.usageMetadata` or `usageMetadata`),
 * matching CLIProxyAPI's `ParseAntigravityUsage` / `ParseAntigravityStreamUsage`.
 */
export function extractAntigravityUsage(evt) {
  if (!evt || typeof evt !== "object") return null;
  const u =
    evt.response?.usageMetadata ??
    evt.response?.usage_metadata ??
    evt.usageMetadata ??
    evt.usage_metadata ??
    null;
  if (!u || typeof u !== "object") return null;

  const inputTokens = finiteNumber(u.promptTokenCount ?? u.prompt_token_count) ?? 0;
  const candidateTokens = finiteNumber(u.candidatesTokenCount ?? u.candidates_token_count) ?? 0;
  const thoughtTokens = finiteNumber(u.thoughtsTokenCount ?? u.thoughts_token_count) ?? 0;
  const outputTokens = candidateTokens + thoughtTokens;
  const cacheReadTokens = finiteNumber(u.cachedContentTokenCount ?? u.cached_content_token_count) ?? 0;

  if (inputTokens === 0 && outputTokens === 0 && cacheReadTokens === 0) {
    return null;
  }
  return {
    inputTokens,
    outputTokens,
    cacheReadTokens,
    cacheCreationTokens: 0,
  };
}

function parseIsoUnixSec(value) {
  if (typeof value !== "string" || !value.trim()) return null;
  const ms = Date.parse(value);
  return Number.isFinite(ms) ? Math.floor(ms / 1000) : null;
}

// Keep the period in the 64-character window identity accepted by Nexus.
// Groups can share a period, so a bare "weekly" cannot identify a pool.
function quotaWindowLabel(group, bucket) {
  const label = (...values) => {
    for (const value of values) {
      if (typeof value !== "string" || value.length > 256 || /\p{C}/u.test(value)) continue;
      const text = value.trim().replace(/\s+/gu, " ");
      if (text) return text;
    }
    return null;
  };
  const pool = label(group?.name, group?.displayName, group?.display_name,
    bucket.groupName, bucket.group_name, bucket.pool, group?.groupId, group?.group_id);
  const period = label(bucket.window);
  const model = cleanModelId(bucket.modelId ?? bucket.model_id);
  const scope = pool ?? model;
  if (!scope || !period || scope === period) {
    return Array.from(period ?? scope ?? "antigravity").slice(0, 64).join("");
  }
  const suffix = Array.from(period).slice(0, 32);
  const prefix = Array.from(scope).slice(0, 64 - 3 - suffix.length).join("").trimEnd();
  return `${prefix} · ${suffix.join("")}`;
}

/**
 * Passively extract quota windows from an Antigravity `retrieveUserQuotaSummary`
 * or `retrieveUserQuota` JSON response (`groups[].buckets[]` or `buckets[]`).
 * Never issues vendor polls; only observes responses already flowing through the proxy.
 */
export function extractAntigravityQuotaSummary(payload) {
  if (!payload || typeof payload !== "object") return [];
  const buckets = [];
  if (Array.isArray(payload.groups)) {
    for (const group of payload.groups) {
      if (Array.isArray(group?.buckets)) {
        for (const b of group.buckets) buckets.push({ group, bucket: b });
      }
    }
  }
  if (Array.isArray(payload.buckets)) {
    for (const b of payload.buckets) buckets.push({ group: null, bucket: b });
  }

  const windows = [];
  for (const { group, bucket } of buckets) {
    if (!bucket || typeof bucket !== "object") continue;
    const remFrac = finiteNumber(bucket.remainingFraction ?? bucket.remaining_fraction);
    const resetAt = parseIsoUnixSec(bucket.resetTime ?? bucket.reset_time);
    const remAmount = finiteNumber(bucket.remainingAmount ?? bucket.remaining_amount);
    if (remFrac === null && resetAt === null && remAmount === null) continue;
    const clampedFrac = remFrac === null ? null : Math.max(0, Math.min(1, remFrac));
    windows.push(
      Object.freeze({
        window: quotaWindowLabel(group, bucket),
        usedPercent: clampedFrac === null ? null : Math.round((1 - clampedFrac) * 10000) / 100,
        resetsAtUnixSec: resetAt,
        status: null,
        ...(remAmount !== null ? { remainingAmount: remAmount } : {}),
      })
    );
  }
  return windows;
}
