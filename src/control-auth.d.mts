import type { ControlProof, RefusalCode } from "./protocol.mjs";

export const CONTROL_HEADER: "x-nexus-control-proof";
export const MAX_BODY_BYTES: 65536;
export const MAX_PROOF_BYTES: 8192;
export const MAX_ENVELOPE_LIFETIME_MS: 30000;
export const MAX_CLOCK_SKEW_MS: 5000;
export class ProxyControlError extends Error { readonly code: RefusalCode; constructor(code: RefusalCode); }
export interface TransportMaterial { method: "POST"; path: string; body: Uint8Array; }
export function parseControlJson(input: Uint8Array, maximum?: number): unknown;
export function controlSigningBytes(proof: ControlProof, transport: TransportMaterial): Uint8Array;
export function encodeControlHeader(proof: ControlProof): string;
export function decodeControlHeader(header: string): ControlProof;
type WithoutMac<T> = T extends unknown ? Omit<T, "mac"> : never;
export type UnsignedControlProof = WithoutMac<ControlProof>;
export function signControl(options: TransportMaterial & {
  proof: UnsignedControlProof; key: Uint8Array;
}): { proof: ControlProof; header: string; body: Uint8Array; messageDigest: string };
export class ControlReplayFence {
  constructor(options?: { maximum?: number });
  consume(proof: ControlProof, nowMs: number): void;
}
export interface ExpectedControlContext {
  direction: "core-to-plugin" | "plugin-to-core";
  grantId: string; manifestDigest: string; coreEpoch: number;
  instanceId: string | null;
  requestDigest: string | null;
  /** Required for replies; the original request ID, not a value from the reply. */
  requestId?: string;
  /** Plugin only: initial health may be unbound, or name its current instance. */
  allowHealthDiscovery?: boolean;
}
export function verifyControl(options: TransportMaterial & {
  header: string; status: number | null; key: Uint8Array;
  expected: ExpectedControlContext; nowMs: number; replayFence: ControlReplayFence;
}): { proof: ControlProof; payload: unknown; messageDigest: string };
export function verifyCoreControl(options: TransportMaterial & {
  header: string; key: Uint8Array;
  expected: { grantId: string; manifestDigest: string; instanceId: string;
    minimumCoreEpoch: number; allowHealthDiscovery?: boolean };
  nowMs: number; replayFence: ControlReplayFence;
}): { proof: ControlProof; payload: unknown; messageDigest: string };
