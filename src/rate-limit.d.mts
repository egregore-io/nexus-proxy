export const CLIPROXYAPI_UPSTREAM_COMMIT: string;
export const DEFAULT_REQUEST_RETRY: number;
export const DEFAULT_MAX_RETRY_INTERVAL_MS: number;
export const QUOTA_BACKOFF_BASE_MS: number;
export const QUOTA_BACKOFF_MAX_MS: number;
export const COOLDOWN_WAIT_JITTER_CAP_MS: number;
export const MAX_RETRY_AFTER_MS: number;
export const ANTIGRAVITY_MAX_TPU_RETRIES: number;
export const ANTIGRAVITY_INITIAL_TPU_BACKOFF_MS: number;
export const ANTIGRAVITY_RETRY_DELAY_CEILING_MS: number;
export const OPENAI_TPM_FALLBACK_RETRY_AFTER_MS: number;
export const DEFAULT_ACCOUNT_MAX_CONCURRENCY: number;
export const DEFAULT_PROVIDER_MAX_CONCURRENCY: Readonly<Record<string, number>>;
export const MAX_ACCOUNT_CONCURRENCY_CEILING: number;
export const DEFAULT_ACCOUNT_MIN_SPACING_MS: number;
export const MAX_RETRYABLE_ERROR_BODY_BYTES: number;

export function sanitizePositiveConcurrency(raw: unknown): number | null;
export function resolveRateLimitConfig(input?: {
  configRateLimit?: {
    enabled?: boolean;
    maxConcurrencyPerAccount?: number;
    maxConcurrencyByProvider?: Readonly<Record<string, number>>;
  } | null;
  env?: Readonly<Record<string, string | undefined>>;
  overrides?: AccountRateLimitCoordinatorOptions | null;
}): AccountRateLimitCoordinatorOptions & { readonly enabled: boolean };

export interface ProviderRetrySignal {
  readonly retryable: boolean;
  readonly terminalQuota: boolean;
  readonly accountWide: boolean;
  readonly tpuMicroRetry: boolean;
  readonly retryAfterMs: number | null;
  readonly source: string | null;
}

export function parseGoDurationMs(raw: unknown): number | null;
export function parseRetryAfterHeaderMs(
  headersOrValue: Record<string, string | string[] | undefined> | string | string[] | undefined,
  nowMs?: number,
): number | null;
export function parseProviderRetrySignal(input: {
  provider?: string;
  harness?: string;
  statusCode: number;
  headers?: Record<string, string | string[] | undefined>;
  bodyBuffer?: Buffer | string | null;
  nowMs?: number;
}): ProviderRetrySignal;
export function nextQuotaCooldownMs(prevLevel: number): { cooldownMs: number; nextLevel: number };
export function antigravityTpuRetryBackoffMs(attempt: number, retryAfterMs?: number | null): number;
export function jitteredCooldownWaitMs(
  waitMs: number,
  maxWaitMs: number,
  randomIntFn?: (maxExclusive: number) => number,
): number;
export function sleepAbortable(ms: number, signal?: AbortSignal | null): Promise<void>;

export interface AccountRateLimitCoordinatorOptions {
  enabled?: boolean;
  maxConcurrencyPerAccount?: number;
  maxConcurrencyByProvider?: Readonly<Record<string, number>>;
  minSpacingMs?: number;
  maxRetries?: number;
  maxWaitMs?: number;
  now?: () => number;
  randomIntFn?: (maxExclusive: number) => number;
  sleepFn?: (ms: number, signal?: AbortSignal | null) => Promise<void>;
}

export interface AccountRateLimitCoordinator {
  readonly maxRetries: number;
  readonly maxWaitMs: number;
  readonly maxConcurrencyPerAccount: number;
  readonly maxConcurrencyByProvider: Readonly<Record<string, number>>;
  maxConcurrencyForProvider(provider?: string | null): number;
  readonly minSpacingMs: number;
  getActiveCooldown(accountKey: string, modelKey?: string, nowMs?: number): {
    untilMs: number;
    statusCode: number;
    scope: "account" | "model";
  } | null;
  recordRateLimit(input: {
    accountKey: string;
    modelKey?: string;
    statusCode?: number;
    retryAfterMs?: number | null;
    accountWide?: boolean;
    tpuMicroRetry?: boolean;
    attempt?: number;
    nowMs?: number;
  }): { waitMs: number; untilMs: number; backoffLevel: number };
  recordSuccess(accountKey: string, modelKey?: string): void;
  acquire(input: {
    accountKey: string;
    modelKey?: string;
    provider?: string | null;
    signal?: AbortSignal | null;
    remainingBudgetMs?: number;
    onCooldownWait?: (info: { waitMs: number; statusCode: number; sharedCooldown: boolean }) => void;
  }): Promise<
    | { acquired: true; waitedMs: number; slotWaitedMs: number; release: () => void }
    | { acquired: false; blockedByCooldown?: boolean; capacityExhausted?: boolean; statusCode: number; retryAfterMs: number; waitedMs: number; slotWaitedMs?: number }
  >;
  jitteredWait(waitMs: number, budgetMs: number): number;
  sleep(ms: number, signal?: AbortSignal | null): Promise<void>;
}

export function createAccountRateLimitCoordinator(
  options?: AccountRateLimitCoordinatorOptions,
): AccountRateLimitCoordinator;
