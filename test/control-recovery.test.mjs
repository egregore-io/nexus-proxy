import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { chmodSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setImmediate as nextTurn } from "node:timers/promises";
import test from "node:test";
import { ProxyControlError } from "../src/control-auth.mjs";
import { ControlServiceState } from "../src/control-state.mjs";
import { openControlStore } from "../src/control-store.mjs";

const grantId = "11".repeat(16), manifestDigest = "22".repeat(32);
const instanceId = "33".repeat(16), nextInstanceId = "44".repeat(16);
const routeToken = "a1".repeat(32), otherToken = "b2".repeat(32);
const nativeInstanceDigest = "c3".repeat(32), payloadDigest = "d4".repeat(32);
const bindingId = "55".repeat(16);
const binding = () => ({ bindingId, agentId: "a_owner", sessionId: "s_owner", runtimeId: "r_owner",
  incarnation: 1, launchGeneration: 1, harness: "claude" });
const tokenDigest = createHash("sha256").update(Buffer.from(routeToken, "hex")).digest("hex");
const isCode = code => error => error instanceof ProxyControlError && error.code === code;
const refuse = (promise, code) => assert.rejects(promise, isCode(code));
const witnessQuery = () => ({ bindingId, afterWitnessId: null, waitMs: 0 });

function setup(t) {
  const directory = mkdtempSync(join(tmpdir(), "nexus-control-recovery-"));
  chmodSync(directory, 0o700);
  const wall = 1_700_000_000_000;
  const handles = [];
  let sequence = 0;
  function open(id = instanceId) {
    const store = openControlStore({ directory, grantId, manifestDigest, instanceId: id });
    const state = new ControlServiceState({ store, instanceId: id,
      protocols: ["anthropic.messages"], clock: () => wall, monotonic: () => 1000,
      isDataPlaneReady: () => true, witnessTimeoutMs: 100 });
    const plugin = { state, store };
    handles.push(plugin);
    return plugin;
  }
  t.after(() => {
    for (const { state, store } of handles.reverse()) {
      try { state.close(); } finally { store.close(); }
    }
    rmSync(directory, { recursive: true, force: true });
  });
  const execute = (plugin, operation, payload, coreEpoch = 1) => plugin.state.execute(operation, payload,
    { coreEpoch, requestId: (++sequence).toString(16).padStart(32, "0") });
  const renew = () => ({ bindingId, ownershipRevision: 1, nativeInstanceDigest,
    leaseExpiresAtMs: wall + 60_000 });
  const rebind = (overrides = {}) => ({ binding: binding(), routeToken, nativeInstanceDigest,
    priorCoreEpoch: 1, ownershipRevision: 2, leaseExpiresAtMs: wall + 60_000,
    firstRequestWitnessId: null, ...overrides });
  async function activate(plugin) {
    const launched = await execute(plugin, "launch", { binding: binding(), routeToken,
      protocol: "anthropic.messages", routeSuffix: "claude", ownershipRevision: 1,
      leaseExpiresAtMs: wall + 60_000, nativeInstanceDigest: null });
    assert.deepEqual(launched.descriptor, { protocol: "anthropic.messages", routeSuffix: "claude" });
    await execute(plugin, "renew", renew());
  }
  function observe(plugin, digest = payloadDigest) {
    const request = { status: "pending", permits: 0 };
    request.pending = plugin.state.admitModelRequest(routeToken, digest, { expectedHarness: "claude" });
    request.pending.catch(() => {});
    request.pending.then(() => { request.status = "fulfilled"; request.permits++; },
      () => { request.status = "rejected"; });
    return request;
  }
  return { initial: open(), open, execute, renew, rebind, activate, observe };
}

for (const reopen of [false, true]) {
  test(`first-witness timeout recovers the same native route ${reopen ? "after plugin/store reopen" : "in the same plugin"}`,
    { timeout: 3000 }, async t => {
      const h = setup(t);
      let plugin = h.initial, modelWork = 0;
      await h.activate(plugin);
      const originalRecord = plugin.store.readBinding(bindingId);
      const timedOut = h.observe(plugin);
      const oldWitnessReply = await h.execute(plugin, "witness.next", witnessQuery());
      const oldWitness = oldWitnessReply.witness;
      assert.ok(oldWitness);
      assert.equal(timedOut.status, "pending");
      assert.equal(modelWork, 0);
      await refuse(timedOut.pending, "proxy_route_unenforceable");
      assert.equal(timedOut.status, "rejected");
      assert.equal(timedOut.permits, 0);
      assert.equal(modelWork, 0);
      assert.deepEqual(plugin.store.readBinding(bindingId), originalRecord);
      assert.equal(originalRecord.retired, false);
      assert.equal(originalRecord.nativeInstanceDigest, nativeInstanceDigest);
      assert.equal(originalRecord.tokenDigest, tokenDigest);
      assert.deepEqual(originalRecord.binding, binding());
      assert.equal(originalRecord.firstRequestWitnessId, null);

      // Neither another model request nor a lease renewal bypasses quarantine.
      await refuse(plugin.state.admitModelRequest(routeToken, payloadDigest, { expectedHarness: "claude" }), "proxy_route_unenforceable");
      await refuse(h.execute(plugin, "renew", h.renew()), "proxy_route_unenforceable");
      if (reopen) {
        plugin.state.close();
        plugin = h.open(nextInstanceId);
        assert.deepEqual(plugin.store.readBinding(bindingId), originalRecord);
        await refuse(plugin.state.admitModelRequest(routeToken, payloadDigest, { expectedHarness: "claude" }), "proxy_route_unknown");
        await refuse(h.execute(plugin, "renew", h.renew()), "proxy_route_unknown");
      }

      // Failed recovery proofs cannot change the durable identity or clear the fence.
      for (const patch of [{ routeToken: otherToken }, { nativeInstanceDigest: "e5".repeat(32) },
        { ownershipRevision: 1 }, { priorCoreEpoch: 2 },
        { firstRequestWitnessId: oldWitness.witnessId },
        { binding: { ...binding(), runtimeId: "r_replacement" } }]) {
        await refuse(h.execute(plugin, "rebind", h.rebind(patch), 2), "proxy_binding_conflict");
        assert.deepEqual(plugin.store.readBinding(bindingId), originalRecord);
      }
      assert.equal(plugin.store.readEpoch(), 2);
      await refuse(h.execute(plugin, "health", {}, 1), "proxy_epoch_stale");
      const rebound = await h.execute(plugin, "rebind", h.rebind(), 2);
      assert.equal(rebound.bindingId, bindingId);
      assert.equal(rebound.firstRequestWitnessId, null);
      assert.deepEqual(plugin.store.readBinding(bindingId), {
        ...originalRecord, coreEpoch: 2, ownershipRevision: 2,
      });

      // These stale proofs use the CURRENT epoch and revision: epoch rejection
      // alone must not hide a timed-out witness authorizing replacement work.
      const lateAck = { bindingId, ownershipRevision: 2, witnessId: oldWitness.witnessId };
      await refuse(h.execute(plugin, "witness.ack", lateAck, 2), "proxy_witness_pending");
      assert.throws(() => plugin.state.validateAcknowledgement("witness.next", witnessQuery(),
        oldWitnessReply, { coreEpoch: 2 }), isCode("proxy_binding_conflict"));
      assert.equal(modelWork, 0);
      assert.equal(timedOut.permits, 0);

      const fresh = h.observe(plugin, "f6".repeat(32));
      const { witness } = await h.execute(plugin, "witness.next", witnessQuery(), 2);
      assert.ok(witness);
      assert.notEqual(witness.witnessId, oldWitness.witnessId);
      assert.notEqual(witness.requestId, oldWitness.requestId);
      assert.equal(witness.payloadDigest, "f6".repeat(32));
      assert.equal(witness.nativeInstanceDigest, nativeInstanceDigest);
      await refuse(h.execute(plugin, "witness.ack", lateAck, 2), "proxy_binding_conflict");
      assert.throws(() => plugin.state.validateAcknowledgement("witness.next", witnessQuery(),
        oldWitnessReply, { coreEpoch: 2 }), isCode("proxy_binding_conflict"));
      await nextTurn();
      assert.equal(fresh.status, "pending");
      assert.equal(fresh.permits, 0);
      assert.equal(timedOut.status, "rejected");
      assert.equal(timedOut.permits, 0);
      assert.equal(modelWork, 0);

      await h.execute(plugin, "witness.ack", {
        bindingId, ownershipRevision: 2, witnessId: witness.witnessId,
      }, 2);
      const permit = await fresh.pending;
      assert.equal(permit.requestId, witness.requestId);
      assert.notEqual(permit.requestId, oldWitness.requestId);
      assert.equal(modelWork, 0);
      const claim = permit.claim(); modelWork++;
      assert.deepEqual(claim.binding, binding());
      assert.equal(claim.nativeInstanceDigest, nativeInstanceDigest);
      assert.equal(claim.coreEpoch, 2);
      assert.equal(claim.ownershipRevision, 2);
      assert.throws(() => permit.claim(), isCode("proxy_binding_conflict"));
      permit.release();
      assert.equal(modelWork, 1);
      assert.equal(fresh.permits, 1);
      assert.equal(timedOut.permits, 0);
      assert.equal(plugin.store.readBinding(bindingId).firstRequestWitnessId, witness.witnessId);
      await refuse(h.execute(plugin, "witness.ack", lateAck, 2), "proxy_binding_conflict");

      // Actual retirement remains a permanent tombstone, including after reopen.
      const retiredRebind = h.rebind({ priorCoreEpoch: 2, firstRequestWitnessId: witness.witnessId });
      await h.execute(plugin, "retire", { bindingId, ownershipRevision: 2, reason: "stopped" }, 2);
      assert.equal(plugin.store.readBinding(bindingId).retired, true);
      await refuse(h.execute(plugin, "rebind", retiredRebind, 2), "proxy_route_retired");
      await refuse(plugin.state.admitModelRequest(routeToken, payloadDigest, { expectedHarness: "claude" }), "proxy_route_unknown");
      plugin.state.close();
      plugin = h.open("77".repeat(16));
      assert.equal(plugin.store.readBinding(bindingId).retired, true);
      assert.equal(plugin.store.readBinding(bindingId).firstRequestWitnessId, witness.witnessId);
      await refuse(h.execute(plugin, "rebind", { ...retiredRebind, ownershipRevision: 3 }, 3),
        "proxy_route_retired");
      assert.equal(modelWork, 1);
      assert.equal(timedOut.permits, 0);
    });
}
