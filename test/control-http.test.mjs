import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { request } from "node:http";
import { connect } from "node:net";
import test from "node:test";
import { setTimeout as delay } from "node:timers/promises";
import { ControlReplayFence, ProxyControlError, signControl, verifyControl } from "../src/control-auth.mjs";
import { createControlHandler, createControlServer } from "../src/control-http.mjs";

// Public fixture-only values. Servers in this file bind ephemeral IPv4 loopback.
const key = Buffer.alloc(32, 0x11), grantId = "ab".repeat(16), manifestDigest = "cd".repeat(32);
const instanceId = "ef".repeat(16), bindingId = "12".repeat(16), nowMs = 1_700_000_000_000;
const id = () => randomBytes(16).toString("hex");
const config = { key, grantId, manifestDigest, instanceId, clock: () => nowMs };
const launch = () => ({ binding: { bindingId, agentId: "fixture-agent", sessionId: "fixture-session",
  runtimeId: "fixture-runtime", incarnation: 1, launchGeneration: 1, harness: "codex" },
  protocol: "openai.responses", routeSuffix: "codex/v1", routeToken: "34".repeat(32),
  ownershipRevision: 1, leaseExpiresAtMs: nowMs + 60_000, nativeInstanceDigest: null });
const retire = (reason = "stopped") => ({ bindingId, ownershipRevision: 1, reason });

function signed(operation = "health", payload = {}, changes = {}, signingKey = key) {
  const path = `/nexus/v1/${operation}`, body = Buffer.from(JSON.stringify(payload));
  return { path, ...signControl({ method: "POST", path, body, key: signingKey, proof: {
    pluginInterface: 1, direction: "core-to-plugin", grantId, manifestDigest, instanceId,
    requestId: id(), nonce: id(), issuedAtMs: nowMs, expiresAtMs: nowMs + 30_000,
    coreEpoch: 7, operation, requestDigest: null, status: null, ...changes,
  } }) };
}

function fakeState(execute) {
  const state = {
    epoch: 0, open: true, calls: 0,
    readEpoch() { return this.epoch; },
    assertOpen() { if (!this.open) throw new ProxyControlError("proxy_unavailable"); },
    validateAcknowledgement() {},
    async execute(operation, payload, context) {
      this.assertOpen();
      if (context.signal.aborted) throw new ProxyControlError("proxy_unavailable");
      if (context.coreEpoch < this.epoch) throw new ProxyControlError("proxy_epoch_stale");
      this.epoch = context.coreEpoch; // Persist before effects, as the real state must.
      this.calls++;
      if (execute) return execute(operation, payload, context, this);
      if (operation === "health") return { pluginInterface: 1, instanceId, protocols: ["openai.responses"] };
      if (operation === "launch") return { bindingId, instanceId,
        descriptor: { protocol: "openai.responses", routeSuffix: "codex/v1" }, leaseExpiresAtMs: payload.leaseExpiresAtMs };
      if (operation === "retire") return { bindingId, retired: true };
      if (operation === "witness.next") return { bindingId, witness: null };
      throw new ProxyControlError("proxy_unavailable");
    },
  };
  return state;
}

async function fixture(t, state = fakeState(), options = {}) {
  const server = createControlServer({ ...config, state, ...options });
  assert.equal(server.listening, false);
  await new Promise((resolve, reject) => { server.once("error", reject); server.listen(0, "127.0.0.1", resolve); });
  const port = server.address().port;
  t.after(async () => {
    await server.closeControl();
    server.closeAllConnections();
    await new Promise(resolve => server.close(resolve));
  });
  return { server, port, state };
}

function send(port, input, overrides = {}) {
  let req;
  const promise = new Promise((resolve, reject) => {
    req = request({ host: "127.0.0.1", port, method: "POST", path: input.path,
      agent: false, headers: { "content-type": "application/json; charset=utf-8",
        "content-length": input.body.length, "x-nexus-control-proof": input.header }, ...overrides }, res => {
      const chunks = [];
      res.on("data", chunk => chunks.push(chunk)); res.on("error", reject);
      res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks) }));
    });
    req.once("error", reject); req.end(input.body);
  });
  return { promise, get request() { return req; } };
}

function verifyReply(input, response) {
  return verifyControl({ header: response.headers["x-nexus-control-proof"], method: "POST", path: input.path,
    status: response.status, body: response.body, key, nowMs, replayFence: new ControlReplayFence(),
    expected: { direction: "plugin-to-core", grantId, manifestDigest, instanceId,
      requestId: input.proof.requestId, requestDigest: input.messageDigest, coreEpoch: input.proof.coreEpoch } });
}

function raw(port, text, { keepOpen = false } = {}) {
  return new Promise((resolve, reject) => {
    const socket = connect({ port, host: "127.0.0.1" });
    const chunks = [];
    socket.once("connect", () => { socket.write(text); if (!keepOpen) socket.end(); });
    socket.on("data", chunk => chunks.push(chunk));
    socket.on("error", error => { if (error.code !== "ECONNRESET") reject(error); });
    socket.once("close", () => resolve(Buffer.concat(chunks).toString("utf8")));
    socket.setTimeout(2000, () => socket.destroy(new Error("fixture_timeout")));
  });
}
function rawRequest(input, extra = [], body = input.body.toString()) {
  return [`POST ${input.path} HTTP/1.1`, "Host: localhost", "Content-Type: application/json",
    `Content-Length: ${input.body.length}`, `X-Nexus-Control-Proof: ${input.header}`, ...extra, "", body].join("\r\n");
}
async function until(check) {
  for (let index = 0; index < 200 && !check(); index++) await delay(5);
  assert.ok(check(), "fixture condition reached");
}

function heldState() {
  let release;
  const state = fakeState(async (operation, _payload, context) => {
    await new Promise((resolve, reject) => {
      release = resolve;
      const abort = () => { state.aborted++; reject(new ProxyControlError("proxy_unavailable")); };
      context.signal.addEventListener("abort", abort, { once: true });
      if (context.signal.aborted) abort();
    });
    return operation === "health" ? { pluginInterface: 1, instanceId, protocols: ["openai.responses"] }
      : { bindingId, witness: null };
  });
  state.aborted = 0;
  return { state, release: () => release() };
}

test("library factory is inert; health discovery and launch use actual request/reply authentication", async t => {
  const service = createControlHandler({ ...config, state: fakeState() });
  await service.close(); await service.close();
  const { port, state } = await fixture(t);
  const health = signed("health", {}, { instanceId: null });
  const discovery = verifyReply(health, await send(port, health).promise);
  assert.equal(discovery.payload.instanceId, instanceId);
  assert.equal(state.epoch, 7);
  const input = signed("launch", launch());
  const reply = verifyReply(input, await send(port, input).promise);
  assert.deepEqual(reply.payload.descriptor, { protocol: "openai.responses", routeSuffix: "codex/v1" });
  assert.equal(state.calls, 2);
});

test("forged keys, wrong instance, unsupported paths and request headers cannot select authority", async t => {
  const { port, state } = await fixture(t);
  const inputs = [signed("health", {}, {}, Buffer.alloc(32, 0x99)),
    signed("health", {}, { instanceId: "99".repeat(16) })];
  for (const input of inputs) {
    const response = await send(port, input).promise;
    assert.equal(response.headers["x-nexus-control-proof"], undefined);
    assert.deepEqual(JSON.parse(response.body), { error: { code: "proxy_protocol_invalid" } });
  }
  const input = signed();
  for (const path of [input.path + "?grantId=" + grantId, input.path + "/", "/nexus/v1/nope"]) {
    const response = await send(port, { ...input, path }).promise;
    assert.equal(response.headers["x-nexus-control-proof"], undefined);
  }
  assert.equal(state.calls, 0);
});

test("raw duplicate and ambiguous framing headers fail closed without invoking state", async t => {
  const { port, state } = await fixture(t);
  for (const extra of [["x-NEXUS-control-PROOF: " + signed().header], ["content-length: 2"],
    ["CONTENT-TYPE: application/json"], ["Transfer-Encoding: chunked"],
    ["Transfer-Encoding: identity", "transfer-encoding: chunked"], ["Expect: 100-continue"],
    ["Upgrade: websocket", "Connection: Upgrade"]]) {
    const text = await raw(port, rawRequest(signed(), extra), { keepOpen: true });
    assert.ok(text === "" || !/x-nexus-control-proof:/i.test(text));
  }
  assert.equal(state.calls, 0);
});

test("oversized headers/body, short body, invalid media type and slow body never execute", async t => {
  const { port, state } = await fixture(t, fakeState(), { requestTimeoutMs: 40 });
  const input = signed();
  const cases = [rawRequest(input, ["X-Fill: " + "a".repeat(16_384)]),
    rawRequest(input).replace("Content-Length: 2", "Content-Length: 65537"),
    rawRequest(input).replace("Content-Length: 2", "Content-Length: 3"),
    rawRequest(input).replace("Content-Type: application/json", "Content-Type: text/plain"),
    rawRequest(input, [], "{")];
  for (const text of cases) {
    const response = await raw(port, text, { keepOpen: true });
    assert.ok(response === "" || !/x-nexus-control-proof:/i.test(response));
  }
  await raw(port, rawRequest(input).replace("Content-Length: 2", "Content-Length: 3"));
  assert.equal(state.calls, 0);
});

test("a request cannot execute a pipelined second operation on the same socket", async t => {
  const { port, state } = await fixture(t);
  const first = signed(), second = signed();
  await raw(port, rawRequest(first) + rawRequest(second), { keepOpen: true });
  assert.ok(state.calls <= 1);
});

test("fresh-nonce identical retries share one execution and return the same validated acknowledgement", async t => {
  const held = heldState(), { port } = await fixture(t, held.state);
  const first = signed(), second = signed("health", {}, { requestId: first.proof.requestId });
  const a = send(port, first).promise;
  await until(() => held.state.calls === 1);
  const b = send(port, second).promise;
  await delay(20); held.release();
  const [left, right] = await Promise.all([a, b]);
  assert.deepEqual(verifyReply(first, left).payload, verifyReply(second, right).payload);
  assert.notEqual(left.headers["x-nexus-control-proof"], right.headers["x-nexus-control-proof"]);
  const third = signed("health", {}, { requestId: first.proof.requestId });
  assert.deepEqual(verifyReply(third, await send(port, third).promise).payload, verifyReply(first, left).payload);
  assert.equal(held.state.calls, 1);
});

test("same request ID with changed authenticated bytes conflicts; wire nonce reuse is rejected", async t => {
  const { port, state } = await fixture(t);
  const first = signed("retire", retire());
  assert.equal(verifyReply(first, await send(port, first).promise).payload.retired, true);
  const changed = signed("retire", retire("exit"), { requestId: first.proof.requestId });
  assert.equal(verifyReply(changed, await send(port, changed).promise).payload.error.code, "proxy_binding_conflict");
  const replay = await send(port, first).promise;
  assert.equal(replay.headers["x-nexus-control-proof"], undefined);
  assert.equal(state.calls, 1);
});

test("a fresh-nonce request cannot reuse an authenticated request ID for another operation", async t => {
  const { port, state } = await fixture(t);
  const first = signed("health");
  assert.equal(verifyReply(first, await send(port, first).promise).payload.instanceId, instanceId);
  const other = signed("retire", retire(), { requestId: first.proof.requestId });
  const response = verifyReply(other, await send(port, other).promise);
  assert.equal(response.payload.error.code, "proxy_binding_conflict");
  assert.equal(state.calls, 1);
});

test("unexpired completed slots enforce capacity and evict once expired", async t => {
  let clockValue = nowMs;
  const { port, state } = await fixture(t, fakeState(), { maximumOperations: 1, clock: () => clockValue });
  const first = signed(); await send(port, first).promise;
  // Still within first envelope's validity window -> capacity cap still holds.
  clockValue += 1_000;
  const blocked = signed("health", {}, { issuedAtMs: clockValue, expiresAtMs: clockValue + 30_000 });
  const blockedResp = await send(port, blocked).promise;
  const verifiedBlocked = verifyControl({ header: blockedResp.headers["x-nexus-control-proof"], method: "POST", path: blocked.path,
    status: blockedResp.status, body: blockedResp.body, key, nowMs: clockValue, replayFence: new ControlReplayFence(),
    expected: { direction: "plugin-to-core", grantId, manifestDigest, instanceId, coreEpoch: 7,
      requestId: blocked.proof.requestId, requestDigest: blocked.messageDigest } });
  assert.equal(verifiedBlocked.payload.error.code, "proxy_capacity");
  assert.equal(state.calls, 1);

  // Past first envelope's expiresAtMs -> expired completed slot is evicted and new op succeeds.
  clockValue += 31_000;
  const second = signed("health", {}, { issuedAtMs: clockValue, expiresAtMs: clockValue + 30_000 });
  const response = await send(port, second).promise;
  const verified = verifyControl({ header: response.headers["x-nexus-control-proof"], method: "POST", path: second.path,
    status: response.status, body: response.body, key, nowMs: clockValue, replayFence: new ControlReplayFence(),
    expected: { direction: "plugin-to-core", grantId, manifestDigest, instanceId, coreEpoch: 7,
      requestId: second.proof.requestId, requestDigest: second.messageDigest } });
  assert.equal(response.status, 200);
  assert.equal(verified.payload.pluginInterface, 1);
  assert.equal(state.calls, 2);
});

test("long-run control plane handles >1024 ops over 60+ simulated minutes without proxy_capacity", async t => {
  let clockValue = nowMs;
  const { port, state } = await fixture(t, fakeState(), { maximumOperations: 1024, clock: () => clockValue });
  const replayFence = new ControlReplayFence({ maximum: 4096 });
  // 1,200 renewals spaced 15s apart = 5 simulated hours (>1024 ops and >60 min).
  for (let i = 0; i < 1200; i++) {
    clockValue += 15_000;
    const req = signed("health", {}, { issuedAtMs: clockValue, expiresAtMs: clockValue + 30_000 });
    const response = await send(port, req).promise;
    assert.equal(response.status, 200, `op ${i} failed with status ${response.status}`);
    const verified = verifyControl({
      header: response.headers["x-nexus-control-proof"],
      method: "POST",
      path: req.path,
      status: response.status,
      body: response.body,
      key,
      nowMs: clockValue,
      replayFence,
      expected: {
        direction: "plugin-to-core",
        grantId,
        manifestDigest,
        instanceId,
        coreEpoch: 7,
        requestId: req.proof.requestId,
        requestDigest: req.messageDigest,
      },
    });
    assert.equal(verified.payload.pluginInterface, 1);
  }
  assert.equal(state.calls, 1200);
});

test("request concurrency is bounded and last disconnected long poll aborts state work", async t => {
  const held = heldState(), { port } = await fixture(t, held.state, { maximumRequests: 1 });
  const input = signed("witness.next", { bindingId, afterWitnessId: null, waitMs: 1000 });
  const active = send(port, input); active.promise.catch(() => {});
  await until(() => held.state.calls === 1);
  const refusal = await send(port, signed()).promise;
  assert.equal(refusal.status, 429); assert.equal(refusal.headers["x-nexus-control-proof"], undefined);
  active.request.destroy();
  await until(() => held.state.aborted === 1);
});

test("disconnecting one joined retry keeps work live for its remaining waiter", async t => {
  const held = heldState(), { port } = await fixture(t, held.state);
  const input = signed(), retry = signed("health", {}, { requestId: input.proof.requestId });
  const first = send(port, input); first.promise.catch(() => {});
  await until(() => held.state.calls === 1);
  const second = send(port, retry);
  await delay(20); first.request.destroy(); await delay(20);
  assert.equal(held.state.aborted, 0);
  held.release();
  assert.equal(verifyReply(retry, await second.promise).payload.instanceId, instanceId);
  assert.equal(held.state.calls, 1);
});

test("authenticated business refusals are signed and stable; unknown errors are sanitized", async t => {
  const state = fakeState(() => { throw new ProxyControlError("proxy_route_retired"); });
  const { port } = await fixture(t, state);
  const input = signed("retire", retire());
  assert.equal(verifyReply(input, await send(port, input).promise).payload.error.code, "proxy_route_retired");
  const retry = signed("retire", retire(), { requestId: input.proof.requestId });
  assert.equal(verifyReply(retry, await send(port, retry).promise).payload.error.code, "proxy_route_retired");
  assert.equal(state.calls, 1);
  const other = await fixture(t, fakeState(() => { throw new Error("private secret fixture"); }));
  const health = signed(), response = await send(other.port, health).promise;
  assert.equal(verifyReply(health, response).payload.error.code, "proxy_unavailable");
  assert.ok(!response.body.toString().includes("secret"));
});

test("an epoch advanced before execution cannot perform an old effect", async t => {
  const state = fakeState();
  const execute = state.execute.bind(state);
  state.execute = async (...args) => { state.epoch = 8; return execute(...args); };
  const { port } = await fixture(t, state);
  const input = signed();
  assert.equal(verifyReply(input, await send(port, input).promise).payload.error.code, "proxy_epoch_stale");
  assert.equal(state.calls, 0);
});

test("epoch advancement or readiness loss before reply prevents a stale positive acknowledgement", async t => {
  for (const change of [state => { state.epoch = 8; }, state => { state.open = false; }]) {
    const state = fakeState((_op, _payload, _context, current) => {
      change(current); return { pluginInterface: 1, instanceId, protocols: ["openai.responses"] };
    });
    const { port } = await fixture(t, state), input = signed();
    const result = verifyReply(input, await send(port, input).promise).payload;
    assert.equal(result.error.code, state.open ? "proxy_epoch_stale" : "proxy_unavailable");
  }
});

test("cached acknowledgements are rechecked against durable epoch and process instance", async t => {
  const { port, state } = await fixture(t);
  const input = signed(); await send(port, input).promise;
  state.epoch = 8;
  const old = signed("health", {}, { requestId: input.proof.requestId });
  const oldRes = await send(port, old).promise;
  assert.equal(oldRes.status, 409);
  assert.equal(verifyReply(old, oldRes).payload.error.code, "proxy_epoch_stale");
  const restarted = await fixture(t, fakeState(), { instanceId: "98".repeat(16) });
  const oldInstance = signed("retire", retire());
  assert.equal((await send(restarted.port, oldInstance).promise).headers["x-nexus-control-proof"], undefined);
  assert.equal(state.calls, 1);
});

test("a synchronous acknowledgement validator is required at construction", () => {
  const state = fakeState();
  delete state.validateAcknowledgement;
  assert.throws(() => createControlHandler({ ...config, state }),
    error => error?.code === "proxy_protocol_invalid");
});

test("an asynchronous acknowledgement validator cannot authorize a positive response", async t => {
  const state = fakeState();
  state.validateAcknowledgement = async () => {};
  const { port } = await fixture(t, state), input = signed();
  assert.equal(verifyReply(input, await send(port, input).promise).payload.error.code, "proxy_unavailable");
});

test("same-epoch retirement and readiness changes fence cached positive acknowledgements", async t => {
  for (const refusal of ["proxy_route_retired", "proxy_unavailable"]) {
    const state = fakeState();
    state.retired = false; state.dataReady = true;
    let validations = 0;
    state.validateAcknowledgement = (operation, payload, response, context) => {
      validations++;
      assert.equal(operation, "launch"); assert.equal(payload.binding.bindingId, bindingId);
      assert.equal(response.bindingId, bindingId); assert.equal(context.coreEpoch, 7);
      if (state.retired) throw new ProxyControlError("proxy_route_retired");
      if (!state.dataReady) throw new ProxyControlError("proxy_unavailable");
    };
    const { port } = await fixture(t, state);
    const first = signed("launch", launch());
    assert.equal(verifyReply(first, await send(port, first).promise).payload.bindingId, bindingId);
    if (refusal === "proxy_route_retired") state.retired = true;
    else state.dataReady = false;
    const retry = signed("launch", launch(), { requestId: first.proof.requestId });
    assert.equal(verifyReply(retry, await send(port, retry).promise).payload.error.code, refusal);
    assert.equal(state.epoch, 7); assert.equal(state.calls, 1); assert.equal(validations, 2);
  }
});

test("timeout and explicit close abort active callbacks and close waits for their cleanup", async t => {
  const held = heldState(), { port, server } = await fixture(t, held.state, { requestTimeoutMs: 40 });
  const input = signed();
  const response = await send(port, input).promise;
  assert.equal(verifyReply(input, response).payload.error.code, "proxy_unavailable");
  await until(() => held.state.aborted === 1);
  let cleanupComplete = false;
  const state = fakeState(async (_op, _payload, context) => {
    await new Promise(resolve => context.signal.addEventListener("abort", resolve, { once: true }));
    await delay(20); cleanupComplete = true;
    throw new ProxyControlError("proxy_unavailable");
  });
  const other = await fixture(t, state);
  const active = send(other.port, signed());
  const disconnected = assert.rejects(active.promise, { code: "ECONNRESET" });
  await until(() => state.calls === 1);
  await other.server.closeControl();
  assert.equal(cleanupComplete, true);
  await disconnected;
  await server.closeControl();
});
