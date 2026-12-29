/**
 * An agent with an attached account, and nobody to ask for its login. The
 * JavaScript version sends such a request with the login of this computer; the
 * program refuses. So this runs only against a named program.
 */
import assert from "node:assert/strict";
import { once } from "node:events";
import { createServer } from "node:https";
import test from "node:test";
import { bounded, controlClient, modelRequest, proxyChild } from "./process-control-fixture.mjs";
import { processFixture } from "./process-fixture.mjs";
import { fixtureTls } from "./tls-fixture.mjs";

const routeToken = "6a".repeat(32), bindingId = "6c".repeat(16);

test("an attached account is never replaced by the login of this computer", { skip: !process.env.NEXUS_PROXY_TEST_PROGRAM }, async t => {
  const f = await processFixture(t), tls = fixtureTls(f.directory);
  let calls = 0;
  const upstream = createServer({ cert: tls.cert, key: tls.key }, (_req, res) => { calls++; res.end("{}"); });
  upstream.listen(0, "127.0.0.1"); await once(upstream, "listening");
  t.after(() => { upstream.closeAllConnections(); upstream.close(); });
  const origin = `https://127.0.0.1:${upstream.address().port}`;
  f.configuration.upstreams = { "anthropic.messages": { origin, basePath: "" }, "openai.responses": { origin, basePath: "/v1" } }; f.save();
  const child = await proxyChild(f, { ca: tls.ca, daemon: false }), control = controlClient(f, child);
  const binding = { bindingId, agentId: "a_1", sessionId: "s_1", runtimeId: "r_1", incarnation: 1, launchGeneration: 1, harness: "claude", accountRef: "acc_attached" };
  await control.send("health", {}, { instanceId: null });
  await control.send("launch", { binding, routeToken, protocol: "anthropic.messages", routeSuffix: "claude",
    nativeInstanceDigest: null, ownershipRevision: 1, leaseExpiresAtMs: Date.now() + 60_000 });
  await control.send("renew", { bindingId, ownershipRevision: 1, nativeInstanceDigest: "6b".repeat(32), leaseExpiresAtMs: Date.now() + 60_000 });
  const pending = modelRequest(f, routeToken, "claude", Buffer.from("{}"));
  const { payload } = await control.send("witness.next", { bindingId, afterWitnessId: null, waitMs: 2_000 });
  await control.send("witness.ack", { bindingId, ownershipRevision: 1, witnessId: payload.witness.witnessId });
  const response = await bounded(pending);
  assert.equal(response.status, 503); assert.deepEqual(JSON.parse(response.body), { error: { code: "proxy_unavailable" } });
  assert.equal(calls, 0);
  await child.close();
});
