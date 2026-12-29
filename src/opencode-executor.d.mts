export declare const DEFAULT_OPENAI_CHAT_ORIGIN: "https://api.openai.com";
export declare const DEFAULT_OPENAI_CHAT_BASE_PATH: "/v1";

export interface OpenAiChatTokenUsage {
  inputTokens: number;
  outputTokens: number;
  cacheReadTokens: number;
  cacheCreationTokens: number;
}

export declare function extractOpenAiChatUsage(evt: unknown): OpenAiChatTokenUsage | null;
