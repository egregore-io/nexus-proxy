import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { createServer, request } from "node:http";
import { chmodSync, mkdtempSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { once } from "node:events";
import { setTimeout as delay } from "node:timers/promises";
import test from "node:test";
import { openControlStore } from "../src/control-store.mjs";
import { ControlServiceState } from "../src/control-state.mjs";
import { createModelServer } from "../src/model-http.mjs";

const routeToken = "71".repeat(32), nativeInstanceDigest = "72".repeat(32);
const goodBody = Buffer.from('{"model":"fixture","input":"correct endpoint","stream":false}');
const wrongBody = Buffer.from('{"model":"fixture","input":"wrong endpoint","stream":false}');
const sha = body => createHash("sha256").update(body).digest("hex");
const witnessTimeoutMs = 200;

async function listen(server) {
  server.listen(0, "127.0.0.1"); await once(server, "listening");
  return `http://127.0.0.1:${server.address().port}`;
}
async function close(server) {
  if (!server) return;
  await server.closeModel?.(); server.closeAllConnections();
  if (server.listening) await new Promise(resolve => server.close(resolve));
}
function post(origin, suffix, body) {
  const result = new Promise((resolve, reject) => {
    const outgoing = request(origin + `/a/${routeToken}/${suffix}`, { method: "POST", agent: false,
      headers: { "content-type": "application/json", "content-length": String(body.length) } }, response => {
      const chunks = [];
      response.on("data", chunk => chunks.push(chunk));
      response.once("error", reject);
      response.once("end", () => resolve({ status: response.statusCode, body: Buffer.concat(chunks) }));
    });
    outgoing.once("error", reject); outgoing.end(body);
  });
  result.catch(() => {});
  return result;
}
async function bounded(promise) {
  let timer;
  try {
    return await Promise.race([promise, new Promise((_, reject) => {
      timer = setTimeout(() => reject(new Error("fixture request did not settle")), 2000);
    })]);
  } finally { clearTimeout(timer); }
}

async function fixture(t, harness) {
  const directory = realpathSync(mkdtempSync(join(tmpdir(), "model-endpoint-witness-")));
  chmodSync(directory, 0o700);
  const instanceId = "73".repeat(16), grantId = "74".repeat(16), manifestDigest = "75".repeat(32);
  const store = openControlStore({ directory, instanceId, grantId, manifestDigest });
  const state = new ControlServiceState({ store, instanceId,
    protocols: ["anthropic.messages", "openai.responses"], isDataPlaneReady: () => true, witnessTimeoutMs });
  let model, upstream, sequence = 0;
  const forwards = [];
  t.after(async () => {
    await close(model); await close(upstream); state.close();
    rmSync(directory, { force: true, recursive: true });
  });
  const binding = { bindingId: "76".repeat(16), agentId: "a_endpoint_fixture", sessionId: "s_endpoint_fixture",
    runtimeId: "r_endpoint_fixture", incarnation: 1, launchGeneration: 1, harness };
  const execute = (operation, payload) => state.execute(operation, payload,
    { coreEpoch: 1, requestId: (++sequence).toString(16).padStart(32, "0") });
  const renew = () => execute("renew", { bindingId: binding.bindingId, ownershipRevision: 1,
    nativeInstanceDigest, leaseExpiresAtMs: Date.now() + 60_000 });
  const query = () => execute("witness.next", { bindingId: binding.bindingId, afterWitnessId: null, waitMs: 0 });
  const protocol = harness === "claude" ? "anthropic.messages" : "openai.responses";
  const routeSuffix = harness === "claude" ? "claude" : "codex/v1";
  await execute("launch", { binding, routeToken, protocol, routeSuffix, ownershipRevision: 1,
    leaseExpiresAtMs: Date.now() + 60_000, nativeInstanceDigest: null });
  await renew();
  upstream = createServer((req, res) => {
    const chunks = []; req.on("data", chunk => chunks.push(chunk));
    req.once("end", () => {
      forwards.push({ path: req.url, body: Buffer.concat(chunks) });
      res.writeHead(200, { "content-type": "application/json" }); res.end('{"ok":true}');
    });
  });
  const upstreamOrigin = await listen(upstream);
  model = createModelServer({ state, allowLoopbackHttpForTests: true, upstreams: {
    "anthropic.messages": { origin: upstreamOrigin, basePath: "" },
    "openai.responses": { origin: upstreamOrigin, basePath: "/v1" },
  } });
  const origin = await listen(model);
  return { state, store, binding, execute, query, renew, forwards, origin,
    correct: harness === "claude" ? "claude/v1/messages" : "codex/v1/responses",
    wrong: harness === "claude" ? "codex/v1/responses" : "claude/v1/messages",
    upstreamPath: harness === "claude" ? "/v1/messages" : "/v1/responses" };
}

for (const harness of ["claude", "codex"]) {
  test(`${harness} wrong endpoint cannot consume, quarantine or replace its real first witness`, async t => {
    const f = await fixture(t, harness), original = f.store.readBinding(f.binding.bindingId);
    const assertWrong = async () => {
      const response = await bounded(post(f.origin, f.wrong, wrongBody));
      assert.equal(response.status, 503);
      assert.deepEqual(JSON.parse(response.body), { error: { code: "proxy_binding_conflict" } });
    };
    assert.equal(original.firstRequestWitnessId, null); assert.equal(original.retired, false);

    // The incompatible frame must return without creating any ACK opportunity.
    await assertWrong();
    assert.equal(f.forwards.length, 0);
    assert.equal((await f.query()).witness, null);
    assert.deepEqual(f.store.readBinding(f.binding.bindingId), original);

    // Let the fixture's entire first-witness timeout pass. A wrong endpoint
    // cannot leave a timer that later quarantines an otherwise valid route.
    await delay(witnessTimeoutMs + 50);
    assert.equal((await f.query()).witness, null);
    await f.renew();
    assert.deepEqual(f.store.readBinding(f.binding.bindingId), original);
    assert.equal(f.forwards.length, 0);

    const correct = post(f.origin, f.correct, goodBody);
    const observed = await f.execute("witness.next", { bindingId: f.binding.bindingId,
      afterWitnessId: null, waitMs: 1000 });
    assert.ok(observed.witness);
    assert.equal(observed.witness.bindingId, f.binding.bindingId);
    assert.equal(observed.witness.nativeInstanceDigest, nativeInstanceDigest);
    assert.equal(observed.witness.payloadDigest, sha(goodBody));
    assert.notEqual(observed.witness.payloadDigest, sha(wrongBody));
    assert.equal(f.forwards.length, 0);
    assert.equal(f.store.readBinding(f.binding.bindingId).firstRequestWitnessId, null);

    // A mismatched frame arriving alongside the legitimate pending request
    // cannot join/replace its witness or gain a permit from its eventual ACK.
    await assertWrong();
    assert.deepEqual((await f.query()).witness, observed.witness);
    assert.deepEqual(f.store.readBinding(f.binding.bindingId), original);
    assert.equal(f.forwards.length, 0);
    await f.execute("witness.ack", { bindingId: f.binding.bindingId, ownershipRevision: 1,
      witnessId: observed.witness.witnessId });
    assert.equal((await bounded(correct)).status, 200);
    assert.deepEqual(f.forwards, [{ path: f.upstreamPath, body: goodBody }]);
    const acknowledged = f.store.readBinding(f.binding.bindingId);
    assert.equal(acknowledged.firstRequestWitnessId, observed.witness.witnessId);
    assert.equal(acknowledged.retired, false);

    // Established route proof also cannot make an incompatible endpoint legal.
    await assertWrong();
    assert.deepEqual(f.store.readBinding(f.binding.bindingId), acknowledged);
    assert.deepEqual(f.forwards, [{ path: f.upstreamPath, body: goodBody }]);
  });
}

test("missing and invalid endpoint harness selectors refuse before any witness side effect", async t => {
  const f = await fixture(t, "claude"), original = f.store.readBinding(f.binding.bindingId);
  for (const options of [undefined, {}, { expectedHarness: "other" }, { expectedHarness: null }]) {
    await assert.rejects(f.state.admitModelRequest(routeToken, sha(wrongBody), options),
      { code: "proxy_protocol_invalid" });
    assert.equal((await f.query()).witness, null);
    assert.deepEqual(f.store.readBinding(f.binding.bindingId), original);
  }
  assert.equal(f.forwards.length, 0);
});
