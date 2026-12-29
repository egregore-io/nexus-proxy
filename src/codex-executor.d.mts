import type { Transform } from "node:stream";
import type { TokenUsageCounts } from "./quota-signals.mjs";

export const DEFAULT_CHATGPT_CODEX_ORIGIN: "https://chatgpt.com";
export const DEFAULT_CHATGPT_CODEX_BASE_PATH: "/backend-api/codex";

export interface CodexUpstreamDestination {
  readonly origin: string;
  readonly basePath: string;
  readonly tls: boolean;
}

export function isChatGptCodexAuth(rawHeaders: readonly string[]): boolean;

export function resolveCodexUpstream(params: {
  readonly defaultDestination: CodexUpstreamDestination;
  readonly chatgptDestination?: CodexUpstreamDestination | null;
  readonly rawHeaders: readonly string[];
}): CodexUpstreamDestination;

export function createPassiveDecompressor(
  contentEncoding: string | undefined,
  options?: { readonly maxOutputLength?: number },
): Transform | null;

export function extractCodexResponsesUsage(payload: unknown): TokenUsageCounts | null;

export interface CodexQuotaWindow {
  readonly window: string;
  readonly usedPercent: number | null;
  readonly resetsAtUnixSec: number | null;
  readonly status: string | null;
  readonly windowSeconds?: number;
}

export function extractCodexWhamUsage(payload: unknown, nowMs?: number): CodexQuotaWindow[];

export function extractCodexModelContextWindows(
  payload: unknown,
): ReadonlyArray<{ readonly modelId: string; readonly contextWindowTokens: number }>;
