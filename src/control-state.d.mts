import type { Binding, ControlOperation, Harness, Protocol, RequestPayload, SuccessfulResponsePayloads } from "./protocol.mjs";
import type { ControlStore } from "./control-store.mjs";

export interface DispatchPermit {
  readonly requestId: string;
  readonly signal: AbortSignal;
  claim(): Readonly<{ binding: Readonly<Binding>; coreEpoch: number; ownershipRevision: number; nativeInstanceDigest: string }>;
  release(): void;
}
export class ControlServiceState {
  constructor(options: { store: ControlStore; instanceId: string; protocols: Protocol[];
    clock?: () => number; monotonic?: () => number; isDataPlaneReady?: () => boolean;
    onTurnBoundary?: (event: { bindingId: string; phase: "start" | "end"; nativeTurnId: string | null; boundaryId: string }) => void;
    onStandingInstructions?: (event: { bindingId: string; standingInstructions: { text: string; sha256?: string; roleId?: string; projectId?: string; versionTag?: string } | null }) => void;
    maximumRoutes?: number; maximumRequests?: number | null; maximumPollers?: number; witnessTimeoutMs?: number });
  assertOpen(): void;
  readEpoch(): number;
  validateAcknowledgement<O extends ControlOperation>(operation: O, payload: RequestPayload<O>,
    response: SuccessfulResponsePayloads[O], context: { coreEpoch: number }): SuccessfulResponsePayloads[O];
  execute<O extends ControlOperation>(operation: O, payload: RequestPayload<O>, context: {
    coreEpoch: number; requestId: string; signal?: AbortSignal;
  }): Promise<SuccessfulResponsePayloads[O]>;
  requiresPayloadDigest(routeToken: string): boolean;
  admitModelRequest(routeToken: string, payloadDigest: string, options: { expectedHarness: Harness; signal?: AbortSignal }): Promise<DispatchPermit>;
  close(): void;
}
