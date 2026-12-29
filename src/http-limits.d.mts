import type { Server } from "node:http";

export interface HttpSocketLimitOptions {
  /** Simultaneously live sockets, including pre-header idle peers. 1..4096. */
  maximumSockets?: number;
  /** First-header deadline from connection; partial bytes do not reset it.
   * Cleared when request, expectation or upgrade headers complete. 1..120000 ms. */
  timeoutMs?: number;
}
/** Install before listen(). Never binds, starts or closes the embedding server. */
export function installHttpSocketLimits(server: Server, options?: HttpSocketLimitOptions): {
  /** Stop admitting connections and destroy all owned sockets; idempotent. */
  close(): void;
};
