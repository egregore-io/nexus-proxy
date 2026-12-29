export declare const DEFAULT_ANTIGRAVITY_ORIGIN: "https://daily-cloudcode-pa.googleapis.com";
export declare const DEFAULT_ANTIGRAVITY_BASE_PATH: "";

export declare function isAntigravityGenerationEndpoint(targetPath: string): boolean;
export declare function isAntigravityQuotaEndpoint(targetPath: string): boolean;
export declare function isAntigravityModelsEndpoint(targetPath: string): boolean;

export interface ObservedModelContextWindow {
  readonly modelId: string;
  readonly contextWindowTokens: number;
}

export declare function extractAntigravityModelContextWindows(payload: unknown): ObservedModelContextWindow[];

export interface AntigravityTokenUsage {
  inputTokens: number;
  outputTokens: number;
  cacheReadTokens: number;
  cacheCreationTokens: number;
}

export declare function extractAntigravityUsage(evt: unknown): AntigravityTokenUsage | null;

export interface AntigravityQuotaWindow {
  readonly window: string;
  readonly usedPercent: number | null;
  readonly resetsAtUnixSec: number | null;
  readonly status: string | null;
  readonly remainingAmount?: number;
}

export declare function extractAntigravityQuotaSummary(payload: unknown): AntigravityQuotaWindow[];
