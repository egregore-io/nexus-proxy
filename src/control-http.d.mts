import type { IncomingMessage, ServerResponse, Server } from "node:http";
import type { ControlOperation, RequestPayload, ResponsePayload, SuccessfulResponsePayloads } from "./protocol.mjs";

export interface ControlHttpState {
  /** Trusted persisted epoch, initially zero. Synchronous and monotonic. */
  readEpoch(): number;
  assertOpen(): void;
  /** Synchronously fence every positive acknowledgement against current durable
   * ownership, retirement, native proof, lease and data-readiness state. */
  validateAcknowledgement<O extends ControlOperation>(operation: O, payload: RequestPayload<O>,
    response: SuccessfulResponsePayloads[O], context: { coreEpoch: number }): void;
  /** Admit/persist coreEpoch before effects; honor signal before all effects. */
  execute<O extends ControlOperation>(operation: O, payload: RequestPayload<O>, context: {
    coreEpoch: number; signal: AbortSignal; requestId: string;
  }): Promise<ResponsePayload<O>>;
}
export interface ControlHttpOptions {
  grantId: string;
  manifestDigest: string;
  key: Uint8Array;
  instanceId: string;
  state: ControlHttpState;
  clock?: () => number;
  maximumRequests?: number;
  /** Server factory only: live sockets, including idle pre-header peers. 1..4096. */
  maximumSockets?: number;
  /** Also bounds time to complete first headers in the server factory. 1..120000 ms. */
  requestTimeoutMs?: number;
  /** Total per-instance operation capacity (1..65536, default 1024). Completed
   * acknowledgements permanently consume slots; exhaustion refuses until restart. */
  maximumOperations?: number;
}
/**
 * No listener, socket discovery or process lifecycle ownership. Embed in a Node
 * HTTP server bound to IPv4 loopback, with a 16-KiB parser header limit and strict
 * clientError handling. The handler rejects connection reuse and transfer coding.
 * Bytes Node classifies as a later HTTP message are not IncomingMessage body bytes.
 */
export function createControlHandler(options: ControlHttpOptions): {
  handler(req: IncomingMessage, res: ServerResponse): void;
  /** Abort and settle handler-owned work; does not close the embedding server. */
  close(): Promise<void>;
};

/** Unbound strict-parser server; never calls listen(). */
export function createControlServer(options: ControlHttpOptions): Server & {
  /** Stop socket admission and destroy owned sockets before aborting/draining
   * control work. Does not stop the embedding server listening. */
  closeControl(): Promise<void>;
};
