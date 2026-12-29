export interface ToolAdmissionRequest {
  readonly schemaVersion: 1;
  readonly callId: string;
  readonly caller: { readonly agentId: string; readonly sessionId?: string };
  readonly providerId: string;
  readonly toolId: string;
  readonly wireName: string;
  readonly originalArguments: unknown;
  readonly originalDigest: string;
}

export type ToolAdmissionDecision =
  | { readonly decision: "pass" }
  | { readonly decision: "deny"; readonly reason_code: string; readonly message: string }
  | { readonly decision: "ask"; readonly offer_id: string; readonly reason_code: string }
  | { readonly decision: "rewrite"; readonly effective_arguments: unknown }
  | {
      readonly decision: "reroute";
      readonly target_provider_id: string;
      readonly target_tool_id: string;
      readonly effective_arguments: unknown;
    };

export interface ToolAdmissionRule {
  readonly id?: string;
  readonly match: {
    readonly providerId?: string;
    readonly toolId?: string;
    readonly agentId?: string;
  };
  readonly decision: "pass" | "deny" | "ask" | "rewrite" | "reroute";
  readonly reasonCode?: string;
  readonly message?: string;
  readonly offerId?: string;
  readonly effectiveArguments?: unknown;
  readonly targetProviderId?: string;
  readonly targetToolId?: string;
  readonly rewrite?: (originalArguments: unknown) => unknown;
}

export function canonicalArgumentsDigest(value: unknown): string;
export function evaluateToolAdmission(
  request: ToolAdmissionRequest,
  rules?: readonly ToolAdmissionRule[],
): ToolAdmissionDecision;
