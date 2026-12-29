export interface ModelHookTextPart {
  readonly partId: string;
  readonly sha256: string;
  readonly editable: true;
  readonly content: { readonly kind: "text"; readonly text: string };
}

export interface ModelBeforeRequestHookInput {
  readonly protocol: "anthropic.messages" | "openai.responses" | "google.cloudcode" | "openai.chat";
  readonly binding: {
    readonly bindingId: string;
    readonly agentId: string;
    readonly sessionId: string;
    readonly runtimeId: string;
    readonly incarnation: number;
  };
  readonly turn: {
    readonly bindingId: string;
    readonly runtimeId: string;
    readonly incarnation: number;
    readonly turnId: string;
    readonly phase: "start" | "end";
  } | null;
  readonly textParts: readonly ModelHookTextPart[];
}

export type ModelBeforeRequestHookResult =
  | { readonly decision: "pass" }
  | { readonly decision: "deny" }
  | {
      readonly decision: "edit";
      readonly edits: readonly {
        readonly kind: "replace_text";
        readonly partId: string;
        readonly expectedSha256: string;
        readonly content: { readonly kind: "text"; readonly text: string };
      }[];
    };

export interface StandingInstructionsPayload {
  readonly text: string;
  readonly sha256?: string;
  readonly roleId?: string;
  readonly projectId?: string;
  readonly versionTag?: string;
}

export interface ModelHookEngine {
  setStandingInstructions(bindingId: string, standingInstructions: StandingInstructionsPayload | null): void;
  clearStandingInstructions(bindingId: string): void;
  setTurnBoundary(params: {
    readonly bindingId: string;
    readonly runtimeId: string;
    readonly incarnation: number;
    readonly turnId: string;
    readonly phase: "start" | "end";
  }): void;
  registerBeforeRequestHook(params: {
    readonly hookId: string;
    readonly timeoutMs?: number;
    readonly required?: boolean;
    readonly handler: (input: ModelBeforeRequestHookInput) => ModelBeforeRequestHookResult | Promise<ModelBeforeRequestHookResult>;
  }): void;
  queueTurnBoundaryInjection(params: {
    readonly editId: string;
    readonly bindingId: string;
    readonly turnId: string;
    readonly content: string;
    readonly scope?: "turn" | "once";
    readonly expiresAtMs?: number;
  }): void;
  getEditReceipt(params: {
    readonly bindingId: string;
    readonly turnId: string;
    readonly editId: string;
  }): { readonly editId: string; readonly state: "applied" | "refused"; readonly reason?: string; readonly observedAtMs?: number } | null;
  transformBeforeRequest(params: {
    readonly protocol: "anthropic.messages" | "openai.responses" | "google.cloudcode" | "openai.chat";
    readonly binding: {
      readonly bindingId: string;
      readonly agentId: string;
      readonly sessionId: string;
      readonly runtimeId: string;
      readonly incarnation: number;
    };
    readonly bodyBuffer: Buffer;
  }): Promise<{ readonly bodyBuffer: Buffer; readonly appliedEditIds: readonly string[] }>;
}

export function createModelHookEngine(options?: { readonly maxClock?: () => number }): ModelHookEngine;
