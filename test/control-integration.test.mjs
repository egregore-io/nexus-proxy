import assert from "node:assert/strict";
import { mkdtempSync, realpathSync, chmodSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { once } from "node:events";
import test from "node:test";
import { openControlStore } from "../src/control-store.mjs";
import { ControlServiceState } from "../src/control-state.mjs";
import { createControlServer } from "../src/control-http.mjs";
import { CONTROL_HEADER, ControlReplayFence, signControl, verifyControl } from "../src/control-auth.mjs";

test("real control HTTP, SQLite and first-forward barrier retain current authority", async () => {
  const directory = realpathSync(mkdtempSync(join(tmpdir(), "nexus-control-integration-")));
  chmodSync(directory, 0o700);
  const grantId = "11".repeat(16), manifestDigest = "22".repeat(32), instanceId = "33".repeat(16);
  const key = Buffer.alloc(32, 7), token = "a9".repeat(32), nativeDigest = "ab".repeat(32);
  const store = openControlStore({ directory, grantId, manifestDigest, instanceId });
  let ready = true, calls = 0, epoch = 1, sequence = 0;
  const state = new ControlServiceState({ store, instanceId,
    protocols: ["anthropic.messages", "openai.responses"], isDataPlaneReady: () => ready });
  const server = createControlServer({ grantId, manifestDigest, instanceId, key, state });
  const replies = new ControlReplayFence();
  server.listen(0, "127.0.0.1"); await once(server, "listening");
  const origin = `http://127.0.0.1:${server.address().port}`;
  const identifier = () => (++sequence).toString(16).padStart(32, "0");
  async function send(operation, payload, { requestId = identifier(), allowUnsigned = false } = {}) {
    const path = `/nexus/v1/${operation}`, now = Date.now(), body = Buffer.from(JSON.stringify(payload));
    const signed = signControl({ key, method: "POST", path, body,
      proof: { pluginInterface: 1, direction: "core-to-plugin", grantId, manifestDigest, requestId,
        issuedAtMs: now, expiresAtMs: now + 20_000, nonce: identifier(),
        instanceId: operation === "health" ? null : instanceId, coreEpoch: epoch,
        operation, status: null, requestDigest: null } });
    const response = await fetch(origin + path, { method: "POST", redirect: "manual",
      signal: AbortSignal.timeout(3000), headers: { "content-type": "application/json",
        "content-length": String(body.length), [CONTROL_HEADER]: signed.header, "connection": "close" }, body });
    const bytes = Buffer.from(await response.arrayBuffer()), header = response.headers.get(CONTROL_HEADER);
    if (!header) {
      assert.equal(allowUnsigned, true, "normal control replies must authenticate");
      assert.notEqual(response.status, 200);
      return { status: response.status, payload: JSON.parse(bytes) };
    }
    const verified = verifyControl({ header, key, body: bytes, method: "POST", path, status: response.status,
      nowMs: Date.now(), replayFence: replies, expected: { direction: "plugin-to-core", grantId, manifestDigest,
        instanceId, coreEpoch: epoch, requestId, requestDigest: signed.messageDigest } });
    return { status: response.status, payload: verified.payload };
  }
  try {
    assert.equal((await send("health", {})).status, 200);
    const binding = { bindingId: "44".repeat(16), agentId: "a_fixture", sessionId: "s_fixture",
      runtimeId: "r_fixture", incarnation: 1, launchGeneration: 1, harness: "claude" };
    const launch = { binding, routeToken: token, protocol: "anthropic.messages", routeSuffix: "claude",
      ownershipRevision: 1, leaseExpiresAtMs: Date.now() + 60_000, nativeInstanceDigest: null };
    const launchId = identifier();
    assert.equal((await send("launch", launch, { requestId: launchId })).status, 200);
    await assert.rejects(state.admitModelRequest(token, "55".repeat(32), { expectedHarness: "claude" }), { code: "proxy_unavailable" });
    assert.equal((await send("renew", { bindingId: binding.bindingId, ownershipRevision: 1,
      nativeInstanceDigest: nativeDigest, leaseExpiresAtMs: Date.now() + 60_000 })).status, 200);
    // A cached pre-spawn ack no longer represents an unconsumed reservation.
    assert.notEqual((await send("launch", launch, { requestId: launchId })).status, 200);
    const pending = state.admitModelRequest(token, "55".repeat(32), { expectedHarness: "claude" });
    assert.equal(calls, 0);
    const observed = (await send("witness.next", { bindingId: binding.bindingId, afterWitnessId: null, waitMs: 0 })).payload;
    assert.ok(observed.witness); assert.equal(calls, 0);
    assert.equal((await send("witness.ack", { bindingId: binding.bindingId, ownershipRevision: 1,
      witnessId: observed.witness.witnessId })).status, 200);
    const permit = await pending;
    const admitted = permit.claim(); calls++;
    assert.equal(admitted.binding.sessionId, binding.sessionId);
    assert.equal(admitted.nativeInstanceDigest, nativeDigest);
    assert.throws(() => permit.claim(), { code: "proxy_binding_conflict" }); permit.release();
    assert.equal(calls, 1);
    assert.equal(store.readBinding(binding.bindingId).firstRequestWitnessId, observed.witness.witnessId);
    assert.ok(!JSON.stringify(store.readBinding(binding.bindingId)).includes(token));
    ready = false;
    assert.notEqual((await send("health", {})).status, 200);
    await assert.rejects(state.admitModelRequest(token, "55".repeat(32), { expectedHarness: "claude" }), { code: "proxy_unavailable" });
    ready = true;
    assert.equal((await send("retire", { bindingId: binding.bindingId, ownershipRevision: 1, reason: "stopped" })).status, 200);
    assert.notEqual((await send("launch", launch, { requestId: launchId })).status, 200);
    await assert.rejects(state.admitModelRequest(token, "55".repeat(32), { expectedHarness: "claude" }), { code: "proxy_route_unknown" });
    epoch = 2; assert.equal((await send("health", {})).status, 200);
    epoch = 1; assert.notEqual((await send("health", {}, { allowUnsigned: true })).status, 200);
    assert.equal(calls, 1);
  } finally {
    await server.closeControl();
    await new Promise((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
    state.close(); rmSync(directory, { recursive: true, force: true });
  }
});
