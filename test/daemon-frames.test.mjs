/** What the daemon really receives from a started proxy, for both versions. */
import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { once } from "node:events";
import { existsSync, readFileSync } from "node:fs";
import { createServer as createHttpsServer } from "node:https";
import { join } from "node:path";
import test from "node:test";
import { PROXY_DAEMON_CALLER } from "../src/daemon-events.mjs";
import { GONE, TAKEN, nobodyAttached, startDaemon } from "./daemon.mjs";
import { bounded, controlClient, modelRequest, proxyChild } from "./process-control-fixture.mjs";
import { processFixture } from "./process-fixture.mjs";
import { fixtureTls } from "./tls-fixture.mjs";

const routeToken = "7a".repeat(32), nativeInstanceDigest = "7b".repeat(32), bindingId = "7c".repeat(16);
const until = async (check, ms = 4_000) => {
  const end = Date.now() + ms;
  while (!check()) { if (Date.now() > end) throw new Error("fixture deadline"); await new Promise(resolve => setTimeout(resolve, 20)); }
};

test("events wait on disk while the daemon is away and then arrive framed, in order and without a secret", async t => {
  const f = await processFixture(t), tls = fixtureTls(f.directory);
  const upstream = createHttpsServer({ cert: tls.cert, key: tls.key }, (req, res) => {
    req.resume(); req.once("end", () => { res.writeHead(429, { "content-type": "application/json", "retry-after": "12" }); res.end('{"error":"rate_limit"}'); });
  });
  upstream.listen(0, "127.0.0.1"); await once(upstream, "listening");
  t.after(() => { upstream.closeAllConnections(); upstream.close(); });
  const origin = `https://127.0.0.1:${upstream.address().port}`, endpoint = join(f.directory, "daemon-ipc-endpoint.json");
  f.configuration.upstreams = { "anthropic.messages": { origin, basePath: "" }, "openai.responses": { origin, basePath: "/v1" } };
  f.configuration.daemonEndpointPath = endpoint; f.save();
  const env = { NEXUS_HOME: f.directory }, queue = join(f.configuration.stateDirectory, "daemon-events.queue.jsonl");

  // The program sends nothing before its questions are answered, so for it the
  // daemon is there and only loses the events.
  const questions = await startDaemon(join(f.directory, "q.sock"), call => call.method === "proxy.event" ? GONE : nobodyAttached(call));
  t.after(() => questions.close());
  questions.announce(endpoint);
  const first = await proxyChild(f, { ca: tls.ca, env }), control = controlClient(f, first);
  await questions.close();
  const binding = { bindingId, agentId: "a_e2e", sessionId: "s_e2e", runtimeId: "r_e2e", incarnation: 1, launchGeneration: 1, harness: "claude" };
  await control.send("health", {}, { instanceId: null });
  await control.send("launch", { binding, routeToken, protocol: "anthropic.messages", routeSuffix: "claude",
    nativeInstanceDigest: null, ownershipRevision: 1, leaseExpiresAtMs: Date.now() + 60_000 });
  await control.send("renew", { bindingId, ownershipRevision: 1, nativeInstanceDigest, leaseExpiresAtMs: Date.now() + 60_000 });
  const pending = modelRequest(f, routeToken, "claude", Buffer.from('{"messages":[{"role":"user","content":"private words"}]}'),
    { headers: { "x-nexus-trace-id": "tr_e2e_429", "x-nexus-client-message-id": "cmsg_e2e_429" } });
  const { payload } = await control.send("witness.next", { bindingId, afterWitnessId: null, waitMs: 2_000 });
  await control.send("witness.ack", { bindingId, ownershipRevision: 1, witnessId: payload.witness.witnessId });
  assert.equal((await bounded(pending)).status, 429);
  await until(() => existsSync(queue) && readFileSync(queue, "utf8").includes("quota_observed"));
  const log = join(f.directory, "logs", "spool-proxy.jsonl");
  await until(() => existsSync(log) && readFileSync(log, "utf8").includes("delivery.proxy.ipc_error"));
  await first.close();

  const frames = [], path = join(f.directory, "d.sock"), token = `boot-${randomBytes(8).toString("hex")}`;
  await questions?.close();
  const daemon = await startDaemon(path, (call, frame) => {
    if (call.method !== "proxy.event") return nobodyAttached(call);
    frames.push(frame); return TAKEN;
  });
  t.after(() => daemon.close()); daemon.announce(endpoint, token);
  const second = await proxyChild(f, { ca: tls.ca, env });
  await until(() => frames.length >= 3);
  await until(() => readFileSync(queue, "utf8") === "");
  await second.close();

  assert.deepEqual(frames.map(frame => frame.call.params.kind), ["input_seen", "proxy_error", "quota_observed"]);
  for (const frame of frames) {
    assert.equal(frame.version, 1); assert.equal(frame.token, token); assert.deepEqual(frame.caller, PROXY_DAEMON_CALLER);
    assert.equal(frame.call.mode, "query"); assert.equal(frame.call.method, "proxy.event");
    assert.equal(frame.call.params.sessionId, "s_e2e"); assert.equal(frame.call.params.agentId, "a_e2e");
  }
  for (const frame of frames.slice(0, 2)) {
    assert.match(frame.requestId, /^tr_e2e_429:proxy_/); assert.equal(frame.call.params.traceId, "tr_e2e_429");
    assert.equal(frame.call.params.clientMessageId, "cmsg_e2e_429");
  }
  const fault = readFileSync(log, "utf8").trim().split("\n").map(line => JSON.parse(line)).find(line => line.event === "delivery.proxy.ipc_error");
  assert.equal(fault.component, "proxy"); assert.equal(fault.data.trace_id, "tr_e2e_429"); assert.equal(fault.data.client_message_id, "cmsg_e2e_429");
  assert.ok(!JSON.stringify(fault).includes(frames[0].call.params.userTextSha256));
  assert.equal(frames[0].call.params.userTextSha256, createHash("sha256").update("private words").digest("hex"));
  assert.equal(frames[1].call.params.status, 429); assert.equal(frames[1].call.params.errorKind, "rate_limit");
  assert.equal(frames[1].call.params.retryAfterMs, 12_000);
  const written = JSON.stringify(frames) + readFileSync(log, "utf8") + JSON.stringify([first.output(), second.output()]);
  for (const secret of ["private words", "disposable-native", routeToken]) assert.ok(!written.includes(secret), secret);
});
