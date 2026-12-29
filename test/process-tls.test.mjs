import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { createServer } from "node:https";
import { once } from "node:events";
import { fixtureTls } from "./tls-fixture.mjs";
import { processFixture } from "./process-fixture.mjs";
import { proxyChild, controlClient, modelRequest, bounded } from "./process-control-fixture.mjs";

const deferred = () => { let resolve; const promise = new Promise(done => { resolve = done; }); return { promise, resolve }; };
const routeToken = "91".repeat(32), nativeInstanceDigest = "92".repeat(32);
const body = Buffer.from('{"model":"disposable-fixture","stream":true,"messages":[{"role":"user","content":"fixture text"}],"input":[{"opaque":true}],"tools":[{"unknown":"preserved"}],"signature":"opaque-bytes"}');
const firstBytes = Buffer.from('event: fixture_delta\ndata: {"text":"hello","unknown":{"x":1}}\n\n');
const finalBytes = Buffer.from('event: fixture_final\ndata: {"finished":true,"opaque":"unchanged"}\n\n');
const expectedBytes = Buffer.concat([firstBytes, finalBytes]);

async function setup(t) {
  const cleanups = [];
  const fixture = await processFixture({ after: callback => cleanups.unshift(callback) });
  t.after(async () => { for (const cleanup of cleanups) await cleanup(); });
  const tls = fixtureTls(fixture.directory), release = deferred(), observed = [];
  const upstream = createServer({ cert: tls.cert, key: tls.key }, (req, res) => {
    const chunks = []; req.on("data", chunk => chunks.push(chunk));
    req.once("end", () => {
      observed.push({ path: req.url, headers: req.headers, body: Buffer.concat(chunks) });
      res.writeHead(200, { "content-type": "text/event-stream", "x-disposable-vendor": "opaque-value" });
      res.write(firstBytes); release.promise.then(() => res.end(finalBytes));
    });
  });
  upstream.on("tlsClientError", () => {});
  upstream.listen(0, "127.0.0.1"); await once(upstream, "listening");
  cleanups.unshift(async () => {
    release.resolve(); upstream.closeAllConnections();
    if (upstream.listening) await new Promise(resolve => upstream.close(resolve));
  });
  const origin = `https://127.0.0.1:${upstream.address().port}`;
  fixture.configuration.upstreams = {
    "anthropic.messages": { origin, basePath: "" }, "openai.responses": { origin, basePath: "/v1" },
  };
  fixture.save();
  const children = [];
  async function start({ trust = true } = {}) {
    const child = await proxyChild(fixture, trust ? { ca: tls.ca } : {});
    children.push(child); cleanups.unshift(() => child.close());
    return { child, control: controlClient(fixture, child) };
  }
  return { fixture, tls, observed, release, start, children };
}

function binding(harness) {
  return { bindingId: "93".repeat(16), agentId: "a_disposable_tls_fixture", sessionId: "s_disposable_tls_fixture",
    runtimeId: "r_disposable_tls_fixture", incarnation: 1, launchGeneration: 1, harness };
}
async function activate(control, harness) {
  assert.equal((await control.send("health", {}, { instanceId: null })).status, 200);
  const launch = await control.send("launch", { binding: binding(harness), routeToken,
    protocol: harness === "claude" ? "anthropic.messages" : "openai.responses",
    routeSuffix: harness === "claude" ? "claude" : "codex/v1", nativeInstanceDigest: null,
    ownershipRevision: 1, leaseExpiresAtMs: Date.now() + 60_000 });
  assert.equal(launch.status, 200);
  assert.equal((await control.send("renew", { bindingId: binding(harness).bindingId,
    ownershipRevision: 1, nativeInstanceDigest, leaseExpiresAtMs: Date.now() + 60_000 })).status, 200);
}
async function acknowledge(control, harness, observed) {
  const reply = await control.send("witness.next", { bindingId: binding(harness).bindingId,
    afterWitnessId: null, waitMs: 1000 });
  assert.equal(reply.status, 200); assert.ok(reply.payload.witness);
  const witness = reply.payload.witness;
  assert.equal(witness.nativeInstanceDigest, nativeInstanceDigest);
  assert.equal(witness.payloadDigest, createHash("sha256").update(body).digest("hex"));
  assert.equal(observed.length, 0, "TLS HTTP effects remain zero before the exact witness ACK");
  const ack = await control.send("witness.ack", { bindingId: binding(harness).bindingId,
    ownershipRevision: 1, witnessId: witness.witnessId });
  assert.equal(ack.status, 200); assert.equal(ack.payload.witnessId, witness.witnessId);
  return witness;
}
function assertPrivateOutput(children, fixture) {
  for (const child of children) {
    const { stdout, stderr } = child.output();
    assert.equal(stderr, "");
    for (const secret of [routeToken, fixture.key.toString("hex"), "disposable-native-auth", "disposable-native-key", "fixture text"]) {
      assert.equal((stdout + stderr).includes(secret), false, "private traffic is absent from child diagnostics");
    }
    assert.deepEqual(Object.keys(JSON.parse(stdout.trim())).sort(), ["instanceId", "pluginInterface", "status"]);
  }
}

for (const harness of ["claude", "codex"]) {
  test(`standalone ${harness} uses signed admission before verified local TLS and raw SSE forwarding`, async t => {
    const h = await setup(t), { child, control } = await h.start();
    await activate(control, harness);
    const first = deferred(); let settled = false;
    const pending = modelRequest(h.fixture, routeToken, harness, body, { onChunk: () => first.resolve() });
    pending.then(() => { settled = true; }, () => { settled = true; });
    await acknowledge(control, harness, h.observed);
    await bounded(first.promise);
    assert.equal(settled, false, "the first stream bytes arrive before the held final event");
    assert.equal(h.observed.length, 1);
    const seen = h.observed[0];
    assert.equal(seen.path, (harness === "claude" ? "/v1/messages" : "/v1/responses") + "?fixture=opaque%2Fquery&repeat=1&repeat=2");
    assert.deepEqual(seen.body, body);
    assert.equal(seen.headers.authorization, "Bearer disposable-native-auth");
    assert.equal(seen.headers["x-api-key"], "disposable-native-key");
    assert.equal(seen.headers["anthropic-version"], "2023-06-01");
    assert.equal(JSON.stringify(seen.headers).includes(routeToken), false);
    assert.equal(seen.headers["x-nexus-control-proof"], undefined);
    h.release.resolve();
    const response = await bounded(pending);
    assert.equal(response.status, 200); assert.deepEqual(response.body, expectedBytes);
    assert.equal(response.headers["x-disposable-vendor"], "opaque-value");
    await child.close(); assertPrivateOutput(h.children, h.fixture);
  });
}

test("standalone verified TLS route recovers same token after process reopen and preserves explicit retirement", async t => {
  const h = await setup(t), first = await h.start(), harness = "codex";
  await activate(first.control, harness);
  const initial = modelRequest(h.fixture, routeToken, harness, body);
  const witness = await acknowledge(first.control, harness, h.observed);
  h.release.resolve(); assert.equal((await bounded(initial)).status, 200); assert.equal(h.observed.length, 1);
  await first.child.close();

  const second = await h.start(); assert.notEqual(second.child.instanceId, first.child.instanceId);
  const unknown = await bounded(modelRequest(h.fixture, routeToken, harness, body));
  assert.equal(unknown.status, 503); assert.deepEqual(JSON.parse(unknown.body), { error: { code: "proxy_route_unknown" } });
  assert.equal(h.observed.length, 1);
  second.control.setEpoch(2);
  assert.equal((await second.control.send("health", {}, { instanceId: null })).status, 200);
  const rebind = { binding: binding(harness), routeToken, nativeInstanceDigest,
    priorCoreEpoch: 1, ownershipRevision: 2, leaseExpiresAtMs: Date.now() + 60_000,
    firstRequestWitnessId: witness.witnessId };
  assert.equal((await second.control.send("rebind", { ...rebind, nativeInstanceDigest: "ff".repeat(32) })).status, 409);
  assert.equal(h.observed.length, 1);
  const rebound = await second.control.send("rebind", rebind);
  assert.equal(rebound.status, 200); assert.equal(rebound.payload.firstRequestWitnessId, witness.witnessId);
  const resumed = await bounded(modelRequest(h.fixture, routeToken, harness, body));
  assert.equal(resumed.status, 200); assert.deepEqual(resumed.body, expectedBytes); assert.equal(h.observed.length, 2);
  assert.equal((await second.control.send("retire", { bindingId: binding(harness).bindingId,
    ownershipRevision: 2, reason: "stopped" })).status, 200);
  const retired = await bounded(modelRequest(h.fixture, routeToken, harness, body));
  assert.notEqual(retired.status, 200); assert.equal(h.observed.length, 2);
  await second.child.close();

  const third = await h.start(); third.control.setEpoch(3);
  assert.equal((await third.control.send("health", {}, { instanceId: null })).status, 200);
  const attempt = await third.control.send("rebind", { ...rebind, priorCoreEpoch: 2, ownershipRevision: 3 });
  assert.equal(attempt.status, 409); assert.deepEqual(attempt.payload, { error: { code: "proxy_route_retired" } });
  assert.notEqual((await bounded(modelRequest(h.fixture, routeToken, harness, body))).status, 200);
  assert.equal(h.observed.length, 2);
  await third.child.close(); assertPrivateOutput(h.children, h.fixture);
});

test("standalone refuses an untrusted local TLS certificate without an HTTP effect or diagnostic leak", async t => {
  const h = await setup(t), { child, control } = await h.start({ trust: false }), harness = "claude";
  await activate(control, harness);
  const pending = modelRequest(h.fixture, routeToken, harness, body);
  await acknowledge(control, harness, h.observed);
  const response = await bounded(pending);
  assert.equal(response.status, 503); assert.deepEqual(JSON.parse(response.body), { error: { code: "proxy_unavailable" } });
  assert.equal(h.observed.length, 0, "certificate rejection happens before an upstream HTTP request");
  assert.equal(response.body.includes(Buffer.from("certificate")), false);
  await child.close(); assertPrivateOutput(h.children, h.fixture);
});
