export type HermesProviderId =
  | "openrouter"
  | "openai"
  | "openai-codex"
  | "anthropic"
  | "zai"
  | "kimi-coding"
  | "deepseek"
  | "minimax"
  | "xai"
  | "opencode-zen"
  | "opencode-go";

export const HERMES_PROVIDER_IDS: readonly HermesProviderId[];
export const DEFAULT_HERMES_PROVIDER_UPSTREAMS: Readonly<
  Record<HermesProviderId, { readonly origin: string; readonly basePath: string }>
>;
export const HERMES_PROVIDER_PROTOCOLS: Readonly<
  Record<HermesProviderId, readonly ("openai.chat" | "openai.responses" | "anthropic.messages")[]>
>;

export function isKnownHermesProvider(providerId: string): providerId is HermesProviderId;
export function isHermesProviderProtocolAllowed(providerId: string, protocol: string): boolean;
export function resolveHermesUpstream(input: {
  providerId: string;
  protocol: string;
  providerDestinations?: Record<string, { origin: string; basePath: string; tls: boolean }> | null;
}): { origin: string; basePath: string; tls: boolean } | null;
