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
const tokenDigest = createHash("sha256").update(Buffer.from(routeToken, "hex")).digest("hex");
const binding = () => ({ bindingId, agentId: "a_owner", sessionId: "s_owner", runtimeId: "r_owner",
  incarnation: 1, launchGeneration: 1, harness: "claude" });
const isCode = code => error => error instanceof ProxyControlError && error.code === code;
const refuse = (promise, code) => assert.rejects(promise, isCode(code));

function setup(t, options = {}) {
  const directory = mkdtempSync(join(tmpdir(), "nexus-control-state-"));
  chmodSync(directory, 0o700);
  const clocks = { wall: 1_700_000_000_000, mono: 1000 };
  const handles = [];
  let requestSequence = 0;
  const ctx = (coreEpoch = 1, extra = {}) => ({ coreEpoch,
    requestId: (++requestSequence).toString(16).padStart(32, "0"), ...extra });
  function open(id = instanceId, stateOptions = {}) {
    const store = openControlStore({ directory, grantId, manifestDigest, instanceId: id });
    const state = new ControlServiceState({ store, instanceId: id,
      protocols: ["anthropic.messages", "openai.responses"], clock: () => clocks.wall,
      monotonic: () => clocks.mono, isDataPlaneReady: () => true, ...options, ...stateOptions });
    handles.push({ state, store });
    return { state, store };
  }
  const first = open();
  t.after(() => {
    for (const { state, store } of handles.reverse()) {
      try { state.close(); } finally { store.close(); }
    }
    rmSync(directory, { recursive: true, force: true });
  });
  const launch = (overrides = {}) => ({ binding: binding(), routeToken,
    protocol: "anthropic.messages", routeSuffix: "claude", ownershipRevision: 1,
    leaseExpiresAtMs: clocks.wall + 60_000, nativeInstanceDigest: null, ...overrides });
  const renew = (overrides = {}) => ({ bindingId, ownershipRevision: 1,
    nativeInstanceDigest, leaseExpiresAtMs: clocks.wall + 60_000, ...overrides });
  const rebind = (overrides = {}) => ({ binding: binding(), routeToken, nativeInstanceDigest,
    priorCoreEpoch: 1, ownershipRevision: 1, leaseExpiresAtMs: clocks.wall + 60_000,
    firstRequestWitnessId: null, ...overrides });
  const execute = (operation, payload, epoch = 1, state = first.state, extra) =>
    state.execute(operation, payload, ctx(epoch, extra));
  async function activate() {
    await execute("launch", launch());
    await execute("renew", renew());
  }
  async function firstRequest(state = first.state, epoch = 1, signal) {
    const pending = state.admitModelRequest(routeToken, payloadDigest, { expectedHarness: "claude", signal });
    pending.catch(() => {});
    await nextTurn();
    const reply = await execute("witness.next", { bindingId, afterWitnessId: null, waitMs: 0 }, epoch, state);
    assert.ok(reply.witness, "a waiting first request must expose its bounded witness");
    return { pending, witness: reply.witness };
  }
  async function acknowledge(witness, state = first.state, epoch = 1, ownershipRevision = 1) {
    return execute("witness.ack", { bindingId, witnessId: witness.witnessId, ownershipRevision }, epoch, state);
  }
  async function permitted() {
    await activate();
    const request = await firstRequest();
    await acknowledge(request.witness);
    return { permit: await request.pending, witness: request.witness };
  }
  return { ...first, directory, clocks, open, ctx, launch, renew, rebind,
    execute, activate, firstRequest, acknowledge, permitted };
}

test("health refuses while the data plane is unavailable and reports only a ready instance", async t => {
  const h = setup(t, { isDataPlaneReady: undefined });
  assert.doesNotThrow(() => h.state.assertOpen());
  assert.equal(h.state.readEpoch(), 0);
  await refuse(h.execute("health", {}), "proxy_unavailable");
  assert.equal(h.state.readEpoch(), 1);
  const ready = h.open(nextInstanceId, { isDataPlaneReady: () => true });
  assert.deepEqual(await h.execute("health", {}, 1, ready.state), {
    pluginInterface: 1, instanceId: nextInstanceId, protocols: ["anthropic.messages", "openai.responses"],
  });
});

test("launch reserves a route without granting native admission or storing token/body material", async t => {
  const h = setup(t);
  const reply = await h.execute("launch", h.launch());
  assert.equal(reply.bindingId, bindingId);
  assert.equal(reply.instanceId, instanceId);
  assert.deepEqual(reply.descriptor, { protocol: "anthropic.messages", routeSuffix: "claude" });
  const record = h.store.readBinding(bindingId);
  assert.equal(record.nativeInstanceDigest, null);
  assert.equal(record.tokenDigest, tokenDigest);
  assert.equal(record.firstRequestWitnessId, null);
  assert.equal(record.retired, false);
  assert.equal(JSON.stringify(record).includes(routeToken), false);
  assert.deepEqual(Object.keys(record).sort(), ["bindingId", "tokenDigest", "binding", "nativeInstanceDigest",
    "ownershipRevision", "firstRequestWitnessId", "coreEpoch", "retired"].sort());
  await refuse(h.state.admitModelRequest(routeToken, payloadDigest, { expectedHarness: "claude" }), "proxy_unavailable");
});

test("launch enforces route capacity, fixed owners, harness pairing and immutable route credentials", async t => {
  const h = setup(t, { maximumRoutes: 2 });
  await refuse(h.execute("launch", h.launch({ binding: { ...binding(), harness: "codex" } })),
    "proxy_protocol_invalid");
  await h.execute("launch", h.launch());
  for (const field of ["agentId", "sessionId", "runtimeId"]) {
    await refuse(h.execute("launch", h.launch({ binding: { ...binding(), [field]: "different_owner" } })),
      "proxy_binding_conflict");
  }
  await refuse(h.execute("launch", h.launch({ routeToken: otherToken })), "proxy_binding_conflict");
  await refuse(h.execute("launch", h.launch({ binding: { ...binding(), bindingId: "66".repeat(16) } })),
    "proxy_binding_conflict");
  await h.execute("launch", h.launch({ routeToken: otherToken,
    binding: { ...binding(), bindingId: "66".repeat(16) } }));
  await refuse(h.execute("launch", h.launch({ routeToken: otherToken,
    binding: { ...binding(), bindingId: "77".repeat(16) } })), "proxy_capacity");
});

test("activation retains the ownership revision and the first request cannot dispatch before witness acknowledgement", async t => {
  const h = setup(t);
  await h.execute("launch", h.launch());
  await refuse(h.execute("renew", h.renew({ ownershipRevision: 2 })), "proxy_binding_conflict");
  await h.execute("renew", h.renew());
  await refuse(h.execute("renew", h.renew({ nativeInstanceDigest: "e5".repeat(32) })), "proxy_binding_conflict");
  let modelWork = 0, settled = false;
  const pending = h.state.admitModelRequest(routeToken, payloadDigest, { expectedHarness: "claude" });
  pending.then(() => { settled = true; }, () => { settled = true; });
  await nextTurn();
  assert.equal(settled, false);
  assert.equal(modelWork, 0);
  const { witness } = await h.execute("witness.next", { bindingId, afterWitnessId: null, waitMs: 0 });
  assert.ok(witness);
  assert.equal(witness.bindingId, bindingId);
  assert.equal(witness.nativeInstanceDigest, nativeInstanceDigest);
  assert.equal(witness.payloadDigest, payloadDigest);
  assert.equal(witness.observedAtMs, h.clocks.wall);
  assert.equal(settled, false);
  await h.acknowledge(witness);
  const permit = await pending;
  assert.equal(permit.requestId, witness.requestId);
  assert.equal(modelWork, 0);
  const claim = permit.claim();
  modelWork++;
  assert.deepEqual(claim.binding, binding());
  assert.equal(claim.nativeInstanceDigest, nativeInstanceDigest);
  assert.equal(claim.coreEpoch, 1);
  assert.equal(claim.ownershipRevision, 1);
  assert.equal(modelWork, 1);
  assert.throws(() => permit.claim(), error => error instanceof ProxyControlError);
  permit.release();
  assert.equal(h.store.readBinding(bindingId).firstRequestWitnessId, witness.witnessId);
});

test("the acknowledgement is bound to the exact first witness and owner revision", async t => {
  const h = setup(t); await h.activate();
  const { pending, witness } = await h.firstRequest();
  for (const [patch, code] of [[{ witnessId: "77".repeat(16) }, "proxy_binding_conflict"],
    [{ ownershipRevision: 2 }, "proxy_binding_conflict"]]) {
    await refuse(h.execute("witness.ack", { bindingId, witnessId: witness.witnessId,
      ownershipRevision: 1, ...patch }), code);
  }
  await h.acknowledge(witness);
  const permit = await pending; permit.release();
  assert.deepEqual(await h.execute("witness.next", {
    bindingId, afterWitnessId: witness.witnessId, waitMs: 0,
  }), { bindingId, witness: null });
});

test("reopening a plugin requires an exact same-token rebind and preserves the acknowledged witness", async t => {
  const h = setup(t), first = await h.permitted();
  first.permit.release(); h.state.close();
  const reopened = h.open(nextInstanceId);
  await refuse(h.execute("renew", h.renew(), 1, reopened.state), "proxy_route_unknown");
  await refuse(h.execute("launch", h.launch(), 1, reopened.state), "proxy_binding_conflict");
  const exact = h.rebind({ firstRequestWitnessId: first.witness.witnessId });
  for (const patch of [{ routeToken: otherToken }, { nativeInstanceDigest: "e5".repeat(32) },
    { priorCoreEpoch: 2 }, { firstRequestWitnessId: null },
    { binding: { ...binding(), sessionId: "s_latest_rollout" } },
    { binding: { ...binding(), launchGeneration: 2 } }]) {
    await refuse(h.execute("rebind", { ...exact, ...patch }, 1, reopened.state), "proxy_binding_conflict");
  }
  const reply = await h.execute("rebind", exact, 1, reopened.state);
  assert.equal(reply.firstRequestWitnessId, first.witness.witnessId);
  assert.equal(reopened.store.readBinding(bindingId).firstRequestWitnessId, first.witness.witnessId);
  const permit = await reopened.state.admitModelRequest(routeToken, payloadDigest, { expectedHarness: "claude" });
  assert.deepEqual(permit.claim().binding, binding()); permit.release();
});

test("a higher epoch is durable even when business logic refuses and requires a newer rebind revision", async t => {
  const h = setup(t), first = await h.permitted();
  first.permit.release();
  await refuse(h.execute("renew", h.renew({ bindingId: "88".repeat(16) }), 2), "proxy_route_unknown");
  assert.equal(h.state.readEpoch(), 2);
  assert.equal(h.store.readEpoch(), 2);
  await refuse(h.execute("renew", h.renew(), 1), "proxy_epoch_stale");
  await refuse(h.execute("rebind", h.rebind({ firstRequestWitnessId: first.witness.witnessId }), 2),
    "proxy_binding_conflict");
  await h.execute("rebind", h.rebind({ ownershipRevision: 2,
    firstRequestWitnessId: first.witness.witnessId }), 2);
  const permit = await h.state.admitModelRequest(routeToken, payloadDigest, { expectedHarness: "claude" });
  assert.equal(permit.claim().coreEpoch, 2); permit.release();
});

test("retirement aborts waiting work and permanently refuses token or binding reuse after reopen", async t => {
  const h = setup(t); await h.activate();
  const { pending } = await h.firstRequest();
  await h.execute("retire", { bindingId, ownershipRevision: 1, reason: "stopped" });
  await refuse(pending, "proxy_route_retired");
  assert.equal(h.store.readBinding(bindingId).retired, true);
  await refuse(h.state.admitModelRequest(routeToken, payloadDigest, { expectedHarness: "claude" }), "proxy_route_unknown");
  h.state.close(); const reopened = h.open(nextInstanceId);
  await refuse(h.execute("launch", h.launch(), 1, reopened.state), "proxy_binding_conflict");
  await refuse(h.execute("launch", h.launch({ routeToken: otherToken }), 1, reopened.state),
    "proxy_binding_conflict");
  await refuse(h.execute("rebind", h.rebind(), 1, reopened.state), "proxy_route_retired");
});

test("lease admission follows monotonic time despite wall-clock rollback and respects the 60-second ceiling", async t => {
  const h = setup(t);
  await refuse(h.execute("launch", h.launch({ leaseExpiresAtMs: h.clocks.wall + 65_001 })),
    "proxy_route_expired");
  const { permit, witness } = await h.permitted();
  h.clocks.wall -= 100_000; h.clocks.mono += 60_000;
  assert.throws(() => permit.claim(), isCode("proxy_route_expired"));
  await refuse(h.state.admitModelRequest(routeToken, payloadDigest, { expectedHarness: "claude" }), "proxy_route_expired");
  await refuse(h.execute("renew", h.renew()), "proxy_route_expired");
  permit.release();
  await h.execute("rebind", h.rebind({ firstRequestWitnessId: witness.witnessId }));
  const resumed = await h.state.admitModelRequest(routeToken, payloadDigest, { expectedHarness: "claude" });
  resumed.claim(); resumed.release();
});

test("a held permit rechecks terminal retirement before the caller can dispatch", async t => {
  const h = setup(t), { permit } = await h.permitted();
  await h.execute("retire", { bindingId, ownershipRevision: 1, reason: "exit" });
  assert.equal(permit.signal.aborted, true);
  assert.throws(() => permit.claim(), isCode("proxy_unavailable"));
  permit.release();
});

test("a held permit is fenced by a newer authenticated Core epoch", async t => {
  const h = setup(t), { permit } = await h.permitted();
  await h.execute("health", {}, 2);
  assert.equal(permit.signal.aborted, true);
  assert.throws(() => permit.claim(), isCode("proxy_unavailable"));
  permit.release();
});

test("a same-epoch ownership revision change invalidates an earlier dispatch permit", async t => {
  const h = setup(t), { permit, witness } = await h.permitted();
  await h.execute("rebind", h.rebind({ ownershipRevision: 2, firstRequestWitnessId: witness.witnessId }));
  assert.equal(permit.signal.aborted, true);
  assert.throws(() => permit.claim(), isCode("proxy_unavailable"));
  const replacement = await h.state.admitModelRequest(routeToken, payloadDigest, { expectedHarness: "claude" });
  assert.equal(replacement.claim().ownershipRevision, 2);
  replacement.release(); permit.release();
});

test("a lease with permitted Core clock skew still grants at most 60 monotonic seconds", async t => {
  const h = setup(t);
  const launch = await h.execute("launch", h.launch({ leaseExpiresAtMs: h.clocks.wall + 65_000 }));
  assert.equal(launch.leaseExpiresAtMs, h.clocks.wall + 60_000);
  const renew = await h.execute("renew", h.renew({ leaseExpiresAtMs: h.clocks.wall + 65_000 }));
  assert.equal(renew.leaseExpiresAtMs, h.clocks.wall + 60_000);
  h.clocks.mono += 60_000;
  await refuse(h.state.admitModelRequest(routeToken, payloadDigest, { expectedHarness: "claude" }), "proxy_route_expired");
});

test("caller cancellation invalidates its held permit and release returns request capacity", async t => {
  const h = setup(t, { maximumRequests: 1 }); await h.activate();
  const controller = new AbortController();
  const request = await h.firstRequest(h.state, 1, controller.signal);
  await h.acknowledge(request.witness); const permit = await request.pending;
  await refuse(h.state.admitModelRequest(routeToken, payloadDigest, { expectedHarness: "claude" }), "proxy_capacity");
  controller.abort();
  assert.equal(permit.signal.aborted, true);
  assert.throws(() => permit.claim(), error => error instanceof ProxyControlError);
  permit.release(); permit.release();
  const next = await h.state.admitModelRequest(routeToken, payloadDigest, { expectedHarness: "claude" });
  next.claim(); next.release();
});

test("an unacknowledged first witness quarantines new work without terminal retirement", { timeout: 2000 }, async t => {
  const h = setup(t, { witnessTimeoutMs: 20 }); await h.activate();
  let modelWork = 0;
  const request = h.state.admitModelRequest(routeToken, payloadDigest, { expectedHarness: "claude" });
  await refuse(request, "proxy_route_unenforceable");
  assert.equal(modelWork, 0);
  assert.equal(h.store.readBinding(bindingId).retired, false);
  await refuse(h.state.admitModelRequest(routeToken, payloadDigest, { expectedHarness: "claude" }), "proxy_route_unenforceable");
});

test("cancelled first turn does not retire the runtime or block its next queued turn", { timeout: 3000 }, async t => {
  const h = setup(t, { witnessTimeoutMs: 100 }); await h.activate();
  const controller = new AbortController();
  const first = await h.firstRequest(h.state, 1, controller.signal);
  controller.abort(); await assert.rejects(first.pending, isCode("proxy_unavailable"));
  await new Promise(resolve => setTimeout(resolve, 150));
  assert.equal(h.store.readBinding(bindingId).retired, false);
  const second = await h.firstRequest();
  assert.notEqual(second.witness.witnessId, first.witness.witnessId);
  await h.acknowledge(second.witness);
  const permit = await second.pending;
  assert.equal(permit.claim().binding.sessionId, binding().sessionId); permit.release();
});

test("cancelled and closed witness polls clean up capacity and settle promptly", async t => {
  const h = setup(t, { maximumPollers: 1 }); await h.activate();
  const controller = new AbortController();
  const poll = h.execute("witness.next", { bindingId, afterWitnessId: null, waitMs: 5000 },
    1, h.state, { signal: controller.signal });
  poll.catch(() => {}); await nextTurn();
  await refuse(h.execute("witness.next", { bindingId, afterWitnessId: null, waitMs: 5000 }), "proxy_capacity");
  controller.abort(); await assert.rejects(poll, error => error instanceof ProxyControlError);
  const after = h.execute("witness.next", { bindingId, afterWitnessId: null, waitMs: 5000 });
  after.catch(() => {}); await nextTurn(); h.state.close();
  await refuse(after, "proxy_unavailable");
  assert.throws(() => h.state.assertOpen(), isCode("proxy_unavailable"));
});

test("plain storage failures are redacted and leave the service closed to further admission", async t => {
  const h = setup(t);
  const failingStore = { ...h.store, run() { throw new Error("SECRET_STORAGE_DETAIL"); } };
  const state = new ControlServiceState({ store: failingStore, instanceId,
    protocols: ["anthropic.messages"], clock: () => h.clocks.wall,
    monotonic: () => h.clocks.mono, isDataPlaneReady: () => true });
  t.after(() => state.close());
  await assert.rejects(state.execute("launch", h.launch(), h.ctx()), error => {
    assert.equal(error.code, "proxy_unavailable");
    assert.equal(String(error).includes("SECRET_STORAGE_DETAIL"), false);
    return error instanceof ProxyControlError;
  });
  assert.throws(() => state.assertOpen(), isCode("proxy_unavailable"));
});
