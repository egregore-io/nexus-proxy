import type { Binding, Digest, OpaqueId } from "./protocol.mjs";

/** Durable authority only: no route token, control key or model request body. */
export interface ControlBindingRecord {
  bindingId: OpaqueId;
  tokenDigest: Digest;
  binding: Binding;
  nativeInstanceDigest: Digest | null;
  ownershipRevision: number;
  /** Set only by an authenticated witness acknowledgement; immutable once set. */
  firstRequestWitnessId: OpaqueId | null;
  coreEpoch: number;
  retired: boolean;
}
export interface ControlStoreTransaction {
  get(bindingId: OpaqueId): ControlBindingRecord | null;
  put(record: ControlBindingRecord): void;
}
export interface ControlStore {
  /** Callback runs once, synchronously. A higher epoch survives callback rollback. */
  run<T>(epoch: number, callback: (transaction: ControlStoreTransaction) =>
    T & (T extends PromiseLike<unknown> ? never : unknown)): T;
  readEpoch(): number;
  readBinding(bindingId: OpaqueId): ControlBindingRecord | null;
  assertCurrent(): void;
  close(): void;
}
export interface OpenControlStoreOptions {
  /**
   * Existing canonical absolute POSIX directory, owned by this UID, mode 0700.
   * Ancestors must belong to this UID/root; shared writable ancestors require sticky mode.
   */
  directory: string;
  grantId: OpaqueId;
  manifestDigest: Digest;
  instanceId: OpaqueId;
  /** Includes permanent retired tombstones; capacity refusal requires operator action. */
  maximumBindings?: number;
}
/**
 * Every open claims the current instance and fences older handles/processes.
 * Throws ProxyControlError: proxy_grant_unknown for a different persisted grant,
 * proxy_manifest_changed for a different persisted manifest, proxy_protocol_invalid
 * for invalid arguments, or proxy_unavailable for unsafe/unqualified storage.
 */
export function openControlStore(options: OpenControlStoreOptions): ControlStore;
