export type PiProviderId =
  | "anthropic"
  | "openai"
  | "openai-codex"
  | "openrouter"
  | "zai"
  | "deepseek"
  | "xai"
  | "minimax"
  | "opencode"
  | "opencode-go";

export const PI_PROVIDER_IDS: readonly PiProviderId[];
export const DEFAULT_PI_PROVIDER_UPSTREAMS: Readonly<
  Record<PiProviderId, { readonly origin: string; readonly basePath: string }>
>;
export const PI_PROVIDER_PROTOCOLS: Readonly<
  Record<PiProviderId, readonly ("openai.chat" | "openai.responses" | "anthropic.messages")[]>
>;

export function isKnownPiProvider(providerId: string): providerId is PiProviderId;
export function isPiProviderProtocolAllowed(providerId: string, protocol: string): boolean;
export function resolvePiUpstream(input: {
  providerId: string;
  protocol: string;
  providerDestinations?: Record<string, { origin: string; basePath: string; tls: boolean }> | null;
}): { origin: string; basePath: string; tls: boolean } | null;
