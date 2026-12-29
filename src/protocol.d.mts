/** Wire declarations for schemas/control/protocol.json; runtime validation is authoritative. */
export type ControlOperation = 'health' | 'launch' | 'renew' | 'rebind' | 'retire' | 'witness.next' | 'witness.ack' | 'turn.boundary';
export type RefusalCode =
  | 'proxy_protocol_invalid' | 'proxy_auth_failed' | 'proxy_control_expired'
  | 'proxy_replay' | 'proxy_capacity' | 'proxy_grant_unknown'
  | 'proxy_manifest_changed' | 'proxy_instance_changed' | 'proxy_epoch_stale'
  | 'proxy_binding_conflict' | 'proxy_route_unknown' | 'proxy_route_retired'
  | 'proxy_route_expired' | 'proxy_route_unenforceable' | 'proxy_witness_pending'
  | 'proxy_unavailable';
export type OpaqueId = string;
export type Digest = string;
export type Harness = 'claude' | 'codex' | 'agy' | 'opencode' | 'hermes' | 'pi';
export type Protocol = 'anthropic.messages' | 'openai.responses' | 'google.cloudcode' | 'openai.chat';
export type Descriptor =
  | { protocol: 'anthropic.messages'; routeSuffix: 'claude' }
  | { protocol: 'openai.responses'; routeSuffix: 'codex/v1' }
  | { protocol: 'google.cloudcode'; routeSuffix: 'antigravity' }
  | { protocol: 'openai.chat'; routeSuffix: 'opencode/v1' }
  | { protocol: 'openai.chat'; routeSuffix: 'hermes' }
  | { protocol: 'openai.chat'; routeSuffix: 'pi' };
export type ControlEndpoint =
  | { transport: 'http'; host: '127.0.0.1'; port: number }
  | { transport: 'unix'; path: string };
export interface Manifest {
  pluginInterface: 1;
  id: string;
  package: string;
  version: string;
  controlEndpoint: ControlEndpoint;
  modelListener: { scheme: 'http'; host: '127.0.0.1'; port: number };
  capabilities: ['model.proxy', 'health'] | ['health', 'model.proxy'];
  protocols: Protocol[];
}
export interface Binding {
  bindingId: OpaqueId;
  agentId: string;
  sessionId: string;
  runtimeId: string;
  incarnation: number;
  launchGeneration: number;
  harness: Harness;
}
interface ProofFields {
  pluginInterface: 1;
  grantId: OpaqueId;
  manifestDigest: Digest;
  requestId: OpaqueId;
  issuedAtMs: number;
  expiresAtMs: number;
  nonce: OpaqueId;
  coreEpoch: number;
  mac: Digest;
}
export type ControlProof = ProofFields & (
  | { direction: 'core-to-plugin'; operation: 'health'; instanceId: OpaqueId | null; status: null; requestDigest: null }
  | { direction: 'core-to-plugin'; operation: Exclude<ControlOperation, 'health'>; instanceId: OpaqueId; status: null; requestDigest: null }
  | { direction: 'plugin-to-core'; operation: ControlOperation; instanceId: OpaqueId; status: number; requestDigest: Digest }
);
export interface Witness {
  witnessId: OpaqueId;
  bindingId: OpaqueId;
  nativeInstanceDigest: Digest;
  requestId: OpaqueId;
  payloadDigest: Digest;
  observedAtMs: number;
}
export interface RequestPayloads {
  health: Record<string, never>;
  launch: {
    routeToken: string;
    ownershipRevision: number;
    leaseExpiresAtMs: number;
    nativeInstanceDigest: null;
  } & (
    | { binding: Binding & { harness: 'claude' }; protocol: 'anthropic.messages'; routeSuffix: 'claude' }
    | { binding: Binding & { harness: 'codex' }; protocol: 'openai.responses'; routeSuffix: 'codex/v1' }
    | { binding: Binding & { harness: 'agy' }; protocol: 'google.cloudcode'; routeSuffix: 'antigravity' }
    | { binding: Binding & { harness: 'opencode' }; protocol: 'openai.chat'; routeSuffix: 'opencode/v1' }
    | { binding: Binding & { harness: 'hermes' }; protocol: 'openai.chat'; routeSuffix: 'hermes' }
    | { binding: Binding & { harness: 'pi' }; protocol: 'openai.chat'; routeSuffix: 'pi' }
  );
  renew: { bindingId: OpaqueId; ownershipRevision: number; nativeInstanceDigest: Digest; leaseExpiresAtMs: number };
  rebind: {
    binding: Binding;
    routeToken: string;
    nativeInstanceDigest: Digest;
    priorCoreEpoch: number;
    ownershipRevision: number;
    leaseExpiresAtMs: number;
    firstRequestWitnessId: OpaqueId | null;
  };
  retire: { bindingId: OpaqueId; ownershipRevision: number; reason: 'exit' | 'crash' | 'replaced' | 'stopped' | 'grant_removed' };
  'witness.next': { bindingId: OpaqueId; afterWitnessId: OpaqueId | null; waitMs: number };
  'witness.ack': { bindingId: OpaqueId; witnessId: OpaqueId; ownershipRevision: number };
  'turn.boundary': { bindingId: OpaqueId; ownershipRevision: number; boundaryId: OpaqueId; phase: 'started' | 'completed' | 'interrupted'; nativeTurnId: string | null };
}
export interface SuccessfulResponsePayloads {
  health: { pluginInterface: 1; instanceId: OpaqueId; protocols: Protocol[] };
  launch: { bindingId: OpaqueId; instanceId: OpaqueId; descriptor: Descriptor; leaseExpiresAtMs: number };
  renew: { bindingId: OpaqueId; leaseExpiresAtMs: number };
  rebind: { bindingId: OpaqueId; leaseExpiresAtMs: number; firstRequestWitnessId: OpaqueId | null };
  retire: { bindingId: OpaqueId; retired: true };
  'witness.next': { bindingId: OpaqueId; witness: Witness | null };
  'witness.ack': { bindingId: OpaqueId; witnessId: OpaqueId; acknowledged: true };
  'turn.boundary': { boundaryId: OpaqueId; accepted: true };
}
export interface Refusal { error: { code: RefusalCode } }
export type RequestPayload<O extends ControlOperation> = RequestPayloads[O];
export type ResponsePayload<O extends ControlOperation> = SuccessfulResponsePayloads[O] | Refusal;
export const CONTROL_OPERATIONS: readonly ControlOperation[];
export const REFUSAL_CODES: readonly RefusalCode[];
/** Return the same value on success; throw TypeError('proxy_protocol_invalid') on failure. */
export function validateManifest(value: unknown): Manifest;
export function validateProof(value: unknown): ControlProof;
export function validateRequest<O extends ControlOperation>(operation: O, value: unknown): RequestPayload<O>;
export function validateResponse<O extends ControlOperation>(operation: O, value: unknown): ResponsePayload<O>;
