/**
 * The daemon of Nexus on its local socket, as far as the proxy talks to it.
 * `answer(call, request)` gives the reply: `{ result }`, `{ error }`, SILENCE
 * or GONE. The number of the question is added like Nexus does it, unless the
 * reply names another one.
 */
import { once } from "node:events";
import { writeFileSync } from "node:fs";
import { createServer } from "node:net";

/** It takes the question and never answers. */
export const SILENCE = Symbol("silence");
/** The connection ends without an answer. */
export const GONE = Symbol("gone");
/** Nexus has no such question. */
export const UNKNOWN_METHOD = { error: { code: -32601, message: "unknown method" } };
export const TAKEN = { result: { accepted: true } };

export async function startDaemon(path, answer) {
  const sockets = new Set();
  const server = createServer(socket => {
    let data = Buffer.alloc(0); sockets.add(socket); socket.once("close", () => sockets.delete(socket)); socket.on("error", () => {});
    socket.on("data", async bytes => {
      data = Buffer.concat([data, bytes]); if (data.length < 4 || data.length < 4 + data.readUInt32BE(0)) return;
      const request = JSON.parse(data.subarray(4, 4 + data.readUInt32BE(0))); data = Buffer.alloc(0);
      const reply = await answer(request.call, request);
      if (reply === SILENCE) return;
      if (reply === GONE) { socket.destroy(); return; }
      const body = Buffer.from(JSON.stringify({ version: 1, requestId: request.requestId, ...reply })), size = Buffer.alloc(4); size.writeUInt32BE(body.length);
      if (!socket.destroyed) socket.end(Buffer.concat([size, body]));
    });
  });
  server.listen(path); await once(server, "listening");
  const close = () => { for (const socket of sockets) socket.destroy(); return new Promise(resolve => server.close(resolve)); };
  return { close, announce: (file, token = "fixture") => writeFileSync(file, JSON.stringify({ version: 1, path, token }), { mode: 0o600 }) };
}

/** Nothing is attached to any agent, and Nexus says so. */
export const nobodyAttached = ({ method }) => ({
  whoami: { result: { agentId: null, sessionId: "local-operator", tier: "admin" } },
  "plugin.proxy.evaluate_request": { result: { allow: true, headers: {}, headersSet: {}, headersUnset: [] } },
  "account_binding.get": { result: { bindings: [] } }, "proxy.event": TAKEN })[method] ?? UNKNOWN_METHOD;
