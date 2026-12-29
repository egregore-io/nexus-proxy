import { Server } from "node:http";

/** Bound connections before Node has received or parsed any request headers. */
export function installHttpSocketLimits(server, options = {}) {
  let maximumSockets, timeoutMs, onSocketRefused;
  try {
    if (!options || typeof options !== "object" || Array.isArray(options)) throw new Error();
    ({ maximumSockets = 64, timeoutMs = 10_000, onSocketRefused = null } = options);
    if (!(server instanceof Server)
        || (maximumSockets !== null
          && (!Number.isSafeInteger(maximumSockets) || maximumSockets < 1 || maximumSockets > 4096))
        || !Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 120_000
        || (onSocketRefused !== null && typeof onSocketRefused !== "function")) throw new Error();
  } catch { throw new TypeError("proxy_protocol_invalid"); }
  const sockets = new Map();
  let closed = false;
  const connection = socket => {
    if (closed || (maximumSockets !== null && sockets.size >= maximumSockets)) {
      if (!closed && onSocketRefused) {
        try {
          onSocketRefused({
            activeSockets: sockets.size,
            maximumSockets,
            reason: "max_sockets",
          });
        } catch {
          // Logging callback must never throw during connection refusal.
        }
      }
      socket.destroy();
      return;
    }
    const cleanup = () => {
      const entry = sockets.get(socket);
      if (!entry) return;
      clearTimeout(entry.timer); sockets.delete(socket);
    };
    // Bytes cannot extend the first-header deadline. Once headers complete,
    // the owning HTTP service applies its own request/stream deadline.
    const timer = setTimeout(() => socket.destroy(), timeoutMs);
    timer.unref?.();
    sockets.set(socket, { timer, cleanup });
    socket.once("close", cleanup);
  };
  // Keep the closed gate installed: closing this owner must also refuse later
  // connections if the embedding server has not yet stopped listening.
  server.prependListener("connection", connection);
  const headersComplete = req => {
    const entry = sockets.get(req.socket);
    if (!entry) return;
    clearTimeout(entry.timer); entry.timer = null;
  };
  server.prependListener("request", headersComplete);
  for (const event of ["checkContinue", "checkExpectation", "upgrade"]) {
    server.prependListener(event, req => {
      headersComplete(req);
      // These listeners suppress Node defaults. Without a host handler, close
      // instead of leaving an unowned expectation/upgrade connection alive.
      if (server.listenerCount(event) === 1) req.socket.destroy();
    });
  }
  const close = () => {
    if (closed) return;
    closed = true;
    for (const [socket, entry] of sockets) {
      clearTimeout(entry.timer); socket.off("close", entry.cleanup); socket.destroy();
    }
    sockets.clear();
  };
  server.once("close", close);
  return { close };
}
