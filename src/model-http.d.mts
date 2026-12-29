import type { Server } from "node:http";
import type { DispatchPermit } from "./control-state.mjs";
import type { Harness } from "./protocol.mjs";
export interface ModelAdmissionState {
  requiresPayloadDigest?(routeToken: string): boolean;
  admitModelRequest(routeToken: string, payloadDigest: string, options: { expectedHarness: Harness; signal: AbortSignal }): Promise<DispatchPermit>;
}
export interface ModelUpstream { origin: string; basePath: string; }
export type ProxyErrorKind = "rate_limit" | "local_contention" | "auth" | "overload" | "server_error" | "timeout" | "network";
export interface ProxyDeliveryEvent {
  readonly kind: "input_seen" | "proxy_error" | "rate_limit_wait";
  readonly lane?: "recording" | "delivery" | "analytics";
  readonly tier: "proxy";
  readonly agentId: string | null;
  readonly sessionId: string | null;
  readonly clientMessageId: string | null;
  readonly traceId?: string | null;
  /** Local IPC only, optional on input_seen. Never log this value. */
  readonly userTextSha256?: string;
  readonly provider: string;
  readonly harness?: Harness;
  readonly accountRef?: string | null;
  readonly model?: string | null;
  readonly nativePosition?: { readonly index: number; readonly tsMs: number };
  readonly status: number | null;
  readonly errorKind: ProxyErrorKind | null;
  readonly localContention?: boolean;
  readonly retryAfterMs: number | null;
  readonly retryCount?: number;
  readonly waitMs?: number;
  readonly midStream?: boolean;
  readonly retriesExhausted?: boolean;
  readonly reason?: string;
  readonly ts: number;
}
export function classifyUpstreamStatus(statusCode: number): ProxyErrorKind | null;
export function parseRetryAfterMs(rawHeader: string | readonly string[] | undefined, nowMs?: number): number | null;
export function sanitizeModelId(raw: unknown): string | null;
export function extractResponseModelId(evt: unknown): string | null;
export interface ProxyRequestPositionInspection {
  readonly sideRequest: boolean;
  readonly index: number | null;
}
export function inspectRequestInputPosition(
  bodyBuffer: Buffer | null | undefined,
  selectedOrProtocol?: string | { readonly protocol?: string; readonly requestPath?: string; readonly pathname?: string; readonly path?: string },
  contentEncoding?: string,
): ProxyRequestPositionInspection;
export function extractRequestInputPosition(
  bodyBuffer: Buffer | null | undefined,
  protocol?: string,
  contentEncoding?: string,
): number | null;
export function createProxyPositionTracker(maxSessions?: number): {
  assign(
    sessionId: string | null | undefined,
    observedIndex: number | null | undefined,
    clientMessageId?: string | null,
  ): number | null;
};
export function extractRequestModelId(bodyBuffer: Buffer | null | undefined): string | null;
export interface ModelHttpOptions {
  state: ModelAdmissionState;
  upstreams: Partial<Record<"anthropic.messages" | "openai.responses" | "google.cloudcode" | "openai.chat", ModelUpstream>>;
  /** Hermetic fixtures only; production process configuration must not expose this. */
  allowLoopbackHttpForTests?: boolean;
  /** Optional body-free structured event sink for delivery sighting, rate-limit wait, and upstream error reporting. */
  onEvent?: (event: ProxyDeliveryEvent) => void;
  /** Optional structured per-request log sink (account, provider, retry_count, wait_ms, trace_id). */
  onLog?: (record: Record<string, unknown>) => void;
  /** Optional rate-limit coordinator or options (OFF by default; pass `{ enabled: true, ... }` or a coordinator instance to enable). */
  rateLimit?: unknown;
  maximumSockets?: number | null;
  maximumRequests?: number | null;
  maximumBodyBytes?: number | null;
  maximumResponseBytes?: number | null;
  requestTimeoutMs?: number | null;
  socketTimeoutMs?: number;
}
/** Returns an unbound IPv4-loopback-only model HTTP server. Streams pass-through by default. */
export function createModelServer(options: ModelHttpOptions): Server & { closeModel(): Promise<void> };
