export interface QuotaWindowSignal {
  readonly window: string;
  readonly usedPercent: number | null;
  readonly resetsAtUnixSec: number | null;
  readonly status: string | null;
  readonly remainingRequests?: number | null;
  readonly remainingTokens?: number | null;
  readonly windowSeconds?: number;
}

export interface QuotaSignal {
  readonly harness: string;
  readonly observedAtMs: number;
  readonly retryAfterSec: number | null;
  readonly windows: readonly QuotaWindowSignal[];
}

export interface QuotaObservationRecord extends QuotaSignal {
  readonly key: string;
  readonly bindingId: string;
  readonly accountRef: string | null;
}

export interface QuotaObserver {
  observe(params: {
    readonly bindingId: string;
    readonly harness: string;
    readonly accountRef?: string | null;
    readonly rawHeaders: readonly string[];
    readonly nowMs?: number;
  }): QuotaObservationRecord | null;
  get(key: string): QuotaObservationRecord | null;
  snapshot(): readonly QuotaObservationRecord[];
}

export function extractQuotaSignals(
  harness: string,
  rawHeaders: readonly string[],
  nowMs?: number,
): QuotaSignal | null;
export function extractClaudeOAuthUsage(payload: unknown): QuotaWindowSignal[];
export function createQuotaObserver(options?: {
  readonly maxEntries?: number;
  readonly onObservation?: (record: QuotaObservationRecord) => void;
}): QuotaObserver;

export interface TokenUsageCounts {
  readonly inputTokens: number;
  readonly outputTokens: number;
  readonly cacheReadTokens: number;
  readonly cacheCreationTokens: number;
}

export interface ModelMetricsSummary {
  readonly key: string;
  readonly requestsTotal: number;
  readonly errorsTotal: number;
  readonly latencyMsTotal: number;
  readonly latencyMsLast: number;
  readonly bytesInTotal: number;
  readonly bytesOutTotal: number;
  readonly inputTokensTotal: number;
  readonly outputTokensTotal: number;
  readonly cacheReadTokensTotal: number;
  readonly cacheCreationTokensTotal: number;
  readonly lastObservedAtMs: number;
}

export interface MetricsCollector {
  recordModelRequest(params: {
    readonly agentId: string;
    readonly bindingId: string;
    readonly harness: string;
    readonly accountRef?: string | null;
    readonly latencyMs?: number;
    readonly bytesIn?: number;
    readonly bytesOut?: number;
    readonly statusCode?: number;
    readonly error?: boolean;
    readonly rawHeaders?: readonly string[];
    readonly tokens?: TokenUsageCounts | null;
    readonly nowMs?: number;
  }): { readonly quota: QuotaObservationRecord | null };
  getAgentMetrics(harness: string, agentId: string): ModelMetricsSummary | null;
  getAccountMetrics(harness: string, accountRef: string): ModelMetricsSummary | null;
  readonly quotaObserver: QuotaObserver;
}

export function extractTokenUsage(payload: unknown): TokenUsageCounts | null;
export function createMetricsCollector(options?: { readonly quotaObserver?: QuotaObserver }): MetricsCollector;
