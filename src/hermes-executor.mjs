/**
 * Hermes (`hermes`) multi-provider executor helpers.
 *
 * Hermes supports multiple inference providers across three wire protocols:
 *   - `openai.chat` (`/chat/completions`, `/models`)
 *   - `openai.responses` (`/responses`)
 *   - `anthropic.messages` (`/v1/messages`, `/messages`)
 *
 * Hermes honors per-provider `*_BASE_URL` env vars (plus launch-local
 * `profile/config.yaml` `model.base_url`) while keeping native `~/.hermes/`
 * credentials (`auth.json`, `.env`, credential pools) untouched.
 *
 * Multi-provider routing uses a closed, fixed per-provider-id upstream map
 * (never caller-steerable) so each Hermes provider reaches its own upstream
 * host and only via protocols valid for that provider.
 */

export const HERMES_PROVIDER_IDS = Object.freeze([
  "openrouter",
  "openai",
  "openai-codex",
  "anthropic",
  "zai",
  "kimi-coding",
  "deepseek",
  "minimax",
  "xai",
  "opencode-zen",
  "opencode-go",
]);

const HERMES_PROVIDER_SET = new Set(HERMES_PROVIDER_IDS);

export const DEFAULT_HERMES_PROVIDER_UPSTREAMS = Object.freeze({
  openrouter: Object.freeze({ origin: "https://openrouter.ai", basePath: "/api/v1" }),
  openai: Object.freeze({ origin: "https://api.openai.com", basePath: "/v1" }),
  "openai-codex": Object.freeze({ origin: "https://chatgpt.com", basePath: "/backend-api/codex" }),
  anthropic: Object.freeze({ origin: "https://api.anthropic.com", basePath: "" }),
  zai: Object.freeze({ origin: "https://api.z.ai", basePath: "/api/paas/v4" }),
  "kimi-coding": Object.freeze({ origin: "https://api.moonshot.ai", basePath: "/v1" }),
  deepseek: Object.freeze({ origin: "https://api.deepseek.com", basePath: "/v1" }),
  minimax: Object.freeze({ origin: "https://api.minimax.io", basePath: "/anthropic" }),
  xai: Object.freeze({ origin: "https://api.x.ai", basePath: "/v1" }),
  "opencode-zen": Object.freeze({ origin: "https://opencode.ai", basePath: "/zen/v1" }),
  "opencode-go": Object.freeze({ origin: "https://opencode.ai", basePath: "/zen/go/v1" }),
});

export const HERMES_PROVIDER_PROTOCOLS = Object.freeze({
  openrouter: Object.freeze(["openai.chat"]),
  openai: Object.freeze(["openai.chat", "openai.responses"]),
  "openai-codex": Object.freeze(["openai.responses"]),
  anthropic: Object.freeze(["anthropic.messages"]),
  zai: Object.freeze(["openai.chat"]),
  "kimi-coding": Object.freeze(["openai.chat"]),
  deepseek: Object.freeze(["openai.chat"]),
  minimax: Object.freeze(["anthropic.messages"]),
  xai: Object.freeze(["openai.responses", "openai.chat"]),
  "opencode-zen": Object.freeze(["openai.chat", "anthropic.messages"]),
  "opencode-go": Object.freeze(["openai.chat", "anthropic.messages"]),
});

export function isKnownHermesProvider(providerId) {
  return typeof providerId === "string" && HERMES_PROVIDER_SET.has(providerId);
}

export function isHermesProviderProtocolAllowed(providerId, protocol) {
  if (!isKnownHermesProvider(providerId)) return false;
  return HERMES_PROVIDER_PROTOCOLS[providerId].includes(protocol);
}

/**
 * Resolve the fixed upstream destination for a Hermes request.
 * Never accepts arbitrary caller-supplied URLs — only closed provider IDs
 * configured in `providerDestinations`.
 */
export function resolveHermesUpstream({
  providerId,
  protocol,
  providerDestinations = null,
}) {
  if (!isHermesProviderProtocolAllowed(providerId, protocol)) {
    return null;
  }
  if (providerDestinations && Object.hasOwn(providerDestinations, providerId)) {
    const dest = providerDestinations[providerId];
    if (
      dest &&
      protocol === "anthropic.messages" &&
      (providerId === "opencode-zen" || providerId === "opencode-go") &&
      typeof dest.basePath === "string" &&
      dest.basePath.endsWith("/v1")
    ) {
      return { ...dest, basePath: dest.basePath.slice(0, -3) };
    }
    return dest;
  }
  return null;
}
