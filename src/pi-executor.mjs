/**
 * Pi (`pi` / `@mariozechner/pi-coding-agent`) multi-provider executor helpers.
 *
 * Pi supports multiple built-in inference providers across three wire protocols:
 *   - `anthropic.messages` (`/v1/messages`, `/messages`)
 *   - `openai.chat` (`/chat/completions`, `/models`)
 *   - `openai.responses` (`/responses`)
 *
 * Pi honors per-provider `baseUrl` overrides in `$PI_CODING_AGENT_DIR/models.json`
 * (plus standard `ANTHROPIC_BASE_URL` / `OPENAI_BASE_URL` / `OPENROUTER_BASE_URL`
 * env vars) while keeping native `~/.pi/agent/auth.json` untouched.
 *
 * Multi-provider routing uses a closed, fixed per-provider-id upstream map
 * (never caller-steerable) so each Pi provider reaches its own upstream host
 * and only via protocols valid for that provider.
 */

export const PI_PROVIDER_IDS = Object.freeze([
  "anthropic",
  "openai",
  "openai-codex",
  "openrouter",
  "zai",
  "deepseek",
  "xai",
  "minimax",
  "opencode",
  "opencode-go",
]);

const PI_PROVIDER_SET = new Set(PI_PROVIDER_IDS);

export const DEFAULT_PI_PROVIDER_UPSTREAMS = Object.freeze({
  anthropic: Object.freeze({ origin: "https://api.anthropic.com", basePath: "" }),
  openai: Object.freeze({ origin: "https://api.openai.com", basePath: "/v1" }),
  "openai-codex": Object.freeze({ origin: "https://chatgpt.com", basePath: "/backend-api/codex" }),
  openrouter: Object.freeze({ origin: "https://openrouter.ai", basePath: "/api/v1" }),
  zai: Object.freeze({ origin: "https://api.z.ai", basePath: "/api/paas/v4" }),
  deepseek: Object.freeze({ origin: "https://api.deepseek.com", basePath: "/v1" }),
  xai: Object.freeze({ origin: "https://api.x.ai", basePath: "/v1" }),
  minimax: Object.freeze({ origin: "https://api.minimax.io", basePath: "/anthropic" }),
  opencode: Object.freeze({ origin: "https://opencode.ai", basePath: "/zen/v1" }),
  "opencode-go": Object.freeze({ origin: "https://opencode.ai", basePath: "/zen/go/v1" }),
});

export const PI_PROVIDER_PROTOCOLS = Object.freeze({
  anthropic: Object.freeze(["anthropic.messages"]),
  openai: Object.freeze(["openai.chat", "openai.responses"]),
  "openai-codex": Object.freeze(["openai.responses"]),
  openrouter: Object.freeze(["openai.chat"]),
  zai: Object.freeze(["openai.chat"]),
  deepseek: Object.freeze(["openai.chat"]),
  xai: Object.freeze(["openai.responses", "openai.chat"]),
  minimax: Object.freeze(["anthropic.messages"]),
  opencode: Object.freeze(["openai.chat", "anthropic.messages"]),
  "opencode-go": Object.freeze(["openai.chat", "anthropic.messages"]),
});

export function isKnownPiProvider(providerId) {
  return typeof providerId === "string" && PI_PROVIDER_SET.has(providerId);
}

export function isPiProviderProtocolAllowed(providerId, protocol) {
  if (!isKnownPiProvider(providerId)) return false;
  return PI_PROVIDER_PROTOCOLS[providerId].includes(protocol);
}

/**
 * Resolve the fixed upstream destination for a Pi request.
 * Never accepts arbitrary caller-supplied URLs — only closed provider IDs
 * configured in `providerDestinations`.
 */
export function resolvePiUpstream({
  providerId,
  protocol,
  providerDestinations = null,
}) {
  if (!isPiProviderProtocolAllowed(providerId, protocol)) {
    return null;
  }
  if (providerDestinations && Object.hasOwn(providerDestinations, providerId)) {
    const dest = providerDestinations[providerId];
    if (
      dest &&
      protocol === "anthropic.messages" &&
      (providerId === "opencode" || providerId === "opencode-go") &&
      typeof dest.basePath === "string" &&
      dest.basePath.endsWith("/v1")
    ) {
      return { ...dest, basePath: dest.basePath.slice(0, -3) };
    }
    return dest;
  }
  return null;
}
