/**
 * OpenCode (`opencode`) OpenAI-compatible executor helpers.
 *
 * OpenCode honors `provider.<id>.options.baseURL` in `OPENCODE_CONFIG_CONTENT`
 * to redirect OpenAI Responses (`/responses`) and Chat Completions
 * (`/chat/completions`) traffic to a loopback endpoint while keeping native
 * `~/.local/share/opencode/auth.json` and API keys untouched.
 *
 * Multi-provider routing uses a closed, fixed per-provider-id upstream map
 * (never caller-steerable) so each OpenCode provider reaches its own upstream
 * host (`openai`, `opencode`, `opencode-go`, `zai-coding-plan`, `zai`).
 */

export const DEFAULT_OPENAI_CHAT_ORIGIN = "https://api.openai.com";
export const DEFAULT_OPENAI_CHAT_BASE_PATH = "/v1";

export const OPENCODE_PROVIDER_IDS = Object.freeze([
  "openai",
  "opencode",
  "opencode-go",
  "zai-coding-plan",
  "zai",
]);

const OPENCODE_PROVIDER_SET = new Set(OPENCODE_PROVIDER_IDS);

export const DEFAULT_OPENCODE_PROVIDER_UPSTREAMS = Object.freeze({
  openai: Object.freeze({ origin: "https://api.openai.com", basePath: "/v1" }),
  opencode: Object.freeze({ origin: "https://opencode.ai", basePath: "/zen/v1" }),
  "opencode-go": Object.freeze({ origin: "https://opencode.ai", basePath: "/zen/go/v1" }),
  "zai-coding-plan": Object.freeze({ origin: "https://api.z.ai", basePath: "/api/coding/paas/v4" }),
  zai: Object.freeze({ origin: "https://api.z.ai", basePath: "/api/paas/v4" }),
});

export function isKnownOpenCodeProvider(providerId) {
  return typeof providerId === "string" && OPENCODE_PROVIDER_SET.has(providerId);
}

/**
 * Resolve the fixed upstream destination for an OpenCode request.
 * Never accepts arbitrary caller-supplied URLs — only closed provider IDs
 * configured in `providerDestinations`.
 */
export function resolveOpenCodeUpstream({
  providerId = null,
  defaultDestination,
  providerDestinations = null,
}) {
  if (!providerId) {
    return defaultDestination;
  }
  if (!isKnownOpenCodeProvider(providerId)) {
    return null;
  }
  if (providerDestinations && Object.hasOwn(providerDestinations, providerId)) {
    return providerDestinations[providerId];
  }
  return null;
}

function finiteNumber(value) {
  if (typeof value === "number" && Number.isFinite(value)) return value;
  return null;
}

/**
 * Extract normalized token usage from an OpenAI Chat Completions JSON response
 * or streaming SSE final chunk (`usage.prompt_tokens`, `usage.completion_tokens`,
 * `usage.prompt_tokens_details.cached_tokens`).
 */
export function extractOpenAiChatUsage(evt) {
  const u = evt?.usage ?? null;
  if (!u || typeof u !== "object") return null;
  const inputTokens = finiteNumber(u.prompt_tokens) ?? 0;
  const outputTokens = finiteNumber(u.completion_tokens) ?? 0;
  const cacheReadTokens = finiteNumber(u.prompt_tokens_details?.cached_tokens) ?? 0;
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
