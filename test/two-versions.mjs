/**
 * One started proxy with everything around it: Nexus on the signed control
 * channel, the daemon on its local socket, and a stand-in provider with TLS.
 * `version` is "javascript", or "program" for NEXUS_PROXY_TEST_PROGRAM.
 */
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { once } from "node:events";
import { existsSync, readFileSync, rmSync } from "node:fs";
import { request } from "node:http";
import { createServer as createHttpsServer } from "node:https";
import { join } from "node:path";
import { GONE, TAKEN, UNKNOWN_METHOD, startDaemon } from "./daemon.mjs";
import { controlClient, proxyChild } from "./process-control-fixture.mjs";
import { processFixture } from "./process-fixture.mjs";
import { fixtureTls } from "./tls-fixture.mjs";

export const skip = !process.env.NEXUS_PROXY_TEST_PROGRAM && "needs NEXUS_PROXY_TEST_PROGRAM";
export const VERSIONS = ["javascript", "program"];
export const pause = ms => new Promise(resolve => setTimeout(resolve, ms));
export const until = async (check, what, ms = 5_000) => {
  const end = Date.now() + ms;
  while (!check()) { if (Date.now() > end) throw new Error(`waited in vain for ${what}`); await pause(5); }
};
const ONE_CONNECTION = new Set(["connection", "keep-alive", "transfer-encoding", "date", "host"]);
const pairs = raw => { const out = []; for (let i = 0; i < raw.length; i += 2) if (!ONE_CONNECTION.has(raw[i].toLowerCase())) out.push(`${raw[i]}: ${raw[i + 1]}`); return out; };
const ROUTES = { claude: ["anthropic.messages", "claude/v1/messages?beta=true"], codex: ["openai.responses", "codex/v1/responses"] };
const LEASE_MS = 60_000;
export { GONE, SILENCE, TAKEN, UNKNOWN_METHOD } from "./daemon.mjs";
/**
 * One decision out of the answers of the plugins, the way Nexus puts them
 * together (`dispatch_proxy_request` in its `plugin_runtime.rs`): in order, the
 * later one wins, and what Nexus does not know is lost, `passthrough` among it.
 */
export function chained(...answers) {
  const out = { allow: true, headers: {}, headersSet: {}, headersUnset: [] };
  for (const answer of answers) {
    Object.assign(out.headers, answer.headers, answer.headersSet); Object.assign(out.headersSet, answer.headersSet);
    out.headersUnset.push(...answer.headersUnset ?? []);
    for (const name of ["accountRef", "credentialRevision", "credentialFingerprint", "credentialState", "refreshFailureKind"]) if (answer[name] != null) out[name] = answer[name];
    if (answer.upstreamOverride != null) out.upstreamUrl = out.upstreamOverride = answer.upstreamOverride;
    if (answer.allow === false) return { ...out, allow: false, reason: answer.reason ?? "denied by plugin" };
  }
  return out;
}
/** What arrives when an account plugin hands out a login, or has nothing to do with the agent. */
export const composed = (accountRef, login) => chained(accountRef ? { allow: true, accountRef, headersSet: login } :
  { allow: true, passthrough: true, accountRef: null, loginHandle: null, credentialState: "valid", headers: {}, headersSet: {}, headersUnset: [], upstreamOverride: null });

/**
 * - `account`: attached at the launch, and its login is handed out
 * - `decide(question)`: the daemon's whole reply, `{ result }`, `{ error }` or SILENCE
 * - `binding(question)`: the same for the account Nexus has on record
 * - `event(params)`: the same for an event
 */
export async function world(t, version, { account = null, harness = "claude", decide, binding, event, origins, tls: tlsOptions, leaseMs = LEASE_MS } = {}) {
  const f = await processFixture(t), tls = fixtureTls(f.directory, tlsOptions), connections = new Set();
  const w = { version, directory: f.directory, seen: [], events: [], questions: [], records: [], connections: [], provider: null, closed: 0,
    decide: decide ?? (() => ({ result: account ? { allow: true, accountRef: account, loginHandle: "one@example.test",
      headersSet: { authorization: "Bearer of-the-account", "anthropic-beta": "oauth-1" }, headersUnset: ["x-api-key"] } : { allow: true, passthrough: true } })),
    binding: binding ?? (() => ({ result: { bindings: account ? [{ agentId: "a_1", harness, accountId: account, status: "active" }] : [] } })), event: event ?? (() => TAKEN) };
  const upstream = createHttpsServer({ cert: tls.cert, key: tls.key, maxHeaderSize: 256 * 1024 }, (req, res) => {
    const record = { line: `${req.method} ${req.url}`, host: req.headers.host, headers: pairs(req.rawHeaders), pieces: 0, bytes: 0 }, chunks = [];
    w.seen.push(record); res.on("close", () => { w.closed++; });
    req.on("data", chunk => { record.pieces++; record.bytes += chunk.length; chunks.push(chunk); }); req.on("error", () => {});
    req.once("end", () => { record.body = Buffer.concat(chunks); void w.provider(req, res, record); });
  });
  upstream.on("secureConnection", socket => { w.connections.push(socket); });
  upstream.on("connection", socket => { connections.add(socket); socket.setNoDelay(true); socket.on("error", () => {}); });
  upstream.listen(origins ? 443 : 0, "127.0.0.1"); await once(upstream, "listening");
  const path = join(f.directory, "d.sock"), endpoint = join(f.directory, "daemon-ipc-endpoint.json");
  const daemon = await startDaemon(path, async (call, request) => {
    if (call.method === "whoami") {
      return { result: { agentId: null, sessionId: "local-operator", tier: "admin" } };
    }
    if (call.method === "proxy.event") {
      const reply = await w.event(call.params, request.requestId);
      if (reply !== GONE) w.events.push(call.params);
      return reply;
    }
    if (call.method === "plugin.proxy.evaluate_request") { w.questions.push(call.params); return w.decide(call.params); }
    if (call.method === "account_binding.get") { w.records.push(call.params); return w.binding(call.params); }
    return UNKNOWN_METHOD;
  });
  w.daemonBack = () => daemon.announce(endpoint);
  w.daemonAway = () => rmSync(endpoint, { force: true });
  /**
   * Nobody takes events. The program still needs its questions answered before
   * it sends anything; the other version would take a lost connection for a yes.
   */
  w.eventsAway = () => { if (version === "program") w.event = () => GONE; else w.daemonAway(); };
  w.eventsBack = () => { w.event = () => TAKEN; w.daemonBack(); };
  w.daemonBack();
  const origin = `https://127.0.0.1:${upstream.address().port}`;
  f.configuration.upstreams = origins ?? { "anthropic.messages": { origin, basePath: "" }, "openai.responses": { origin, basePath: "/v1" } };
  f.configuration.daemonEndpointPath = endpoint; f.save();
  const nativeInstanceDigest = "cc".repeat(32), routeToken = randomBytes(32).toString("hex"), bindingId = randomBytes(16).toString("hex");
  const [protocol, usual] = ROUTES[harness];
  const identity = { bindingId, agentId: "a_1", sessionId: "s_1", runtimeId: "r_1", incarnation: 1, launchGeneration: 1, harness, accountRef: account };
  let child, control, epoch = 1, witnessId = null;
  const good = async (operation, payload, options) => {
    const reply = await control.send(operation, payload, options);
    assert.equal(reply.status, 200, `${operation}: ${JSON.stringify(reply.payload)}`);
    return reply.payload;
  };
  const start = async () => {
    const previous = process.env.NEXUS_PROXY_TEST_PROGRAM;
    if (version === "javascript") delete process.env.NEXUS_PROXY_TEST_PROGRAM;
    try { child = await proxyChild(f, { ca: tls.ca, env: { NEXUS_HOME: f.directory } }); }
    finally { if (previous === undefined) delete process.env.NEXUS_PROXY_TEST_PROGRAM; else process.env.NEXUS_PROXY_TEST_PROGRAM = previous; }
    control = controlClient(f, child); control.setEpoch(epoch);
    await good("health", {}, { instanceId: null });
  };
  w.renew = (ms = LEASE_MS) => good("renew", { bindingId, ownershipRevision: epoch, nativeInstanceDigest, leaseExpiresAtMs: Date.now() + ms });
  /** Everything around it ends too, so that its ports are free for the next one. */
  let ending;
  w.end = () => ending ??= (async () => {
    try { await child?.close(); } finally { for (const socket of connections) socket.destroy(); }
    await Promise.all([daemon.close(), new Promise(resolve => upstream.close(resolve))]);
  })();
  f.endFirst.push(w.end);
  await start();
  await good("launch", { binding: identity, routeToken, protocol, routeSuffix: harness === "codex" ? "codex/v1" : "claude", nativeInstanceDigest: null,
    ownershipRevision: 1, leaseExpiresAtMs: Date.now() + leaseMs });
  await w.renew(leaseMs);
  w.confirm = async () => {
    const { witness } = await good("witness.next", { bindingId, afterWitnessId: null, waitMs: 2_000 });
    ({ witnessId } = witness);
    await good("witness.ack", { bindingId, ownershipRevision: 1, witnessId });
    return witness.payloadDigest;
  };
  w.close = () => child.close();
  w.kill = () => child.kill();
  w.start = start;
  /** The proxy starts again, and a newer Nexus takes the route over. */
  w.startAgain = async () => {
    const priorCoreEpoch = epoch; epoch += 1; await start();
    await good("rebind", { binding: identity, routeToken, nativeInstanceDigest, priorCoreEpoch, ownershipRevision: epoch,
      leaseExpiresAtMs: Date.now() + LEASE_MS, firstRequestWitnessId: witnessId });
  };
  w.log = () => { const file = join(f.directory, "logs", "spool-proxy.jsonl"); return existsSync(file) ? readFileSync(file, "utf8") : ""; };
  w.output = () => Object.values(child.output()).join("");
  w.queueFile = join(f.configuration.stateDirectory, "daemon-events.queue.jsonl");
  /** Send one request. `body` may be a function that writes to it by itself. */
  w.send = (body, { method = "POST", address = usual, headers = {}, onPiece, agent = false } = {}) => new Promise(resolve => {
    const answer = { pieces: [] }, fixed = typeof body === "function" ? {} : { "content-length": Buffer.byteLength(body) };
    const outgoing = request({ host: "127.0.0.1", port: f.modelPort, method, agent, maxHeaderSize: 256 * 1024, path: `/a/${routeToken}/${address}`,
      headers: { "Content-Type": "application/json", Authorization: "Bearer of-the-agent", "X-Api-Key": "agent-key", "anthropic-beta": "one, two", "X-Stainless-Lang": "js", ...fixed, ...headers } }, incoming => {
      answer.status = incoming.statusCode; answer.headers = pairs(incoming.rawHeaders); answer.first = performance.now();
      incoming.on("data", piece => { answer.pieces.push(piece); onPiece?.(piece, outgoing, incoming); });
      const done = how => { answer.end ??= how; answer.body = Buffer.concat(answer.pieces); resolve(answer); };
      incoming.once("end", () => done("complete")); incoming.once("error", () => done("broken")); incoming.once("close", () => done("closed"));
    });
    outgoing.once("error", error => { answer.end ??= "no answer"; answer.error = error.code; resolve(answer); });
    if (typeof body === "function") void body(outgoing); else outgoing.end(body);
  });
  w.upstream = upstream; w.port = f.modelPort; w.upstreamPort = upstream.address().port; w.tls = tls; w.token = routeToken;
  // Every scene except the first-request one runs on a route in use.
  w.use = async () => {
    w.provider = (_req, res) => res.end("{}");
    const first = w.send('{"metadata":{"subagent":true}}'); await w.confirm(); await first; await pause(80);
    w.clear();
  };
  w.clear = () => { w.seen.length = w.events.length = w.questions.length = w.records.length = 0; w.closed = 0; };
  return w;
}
