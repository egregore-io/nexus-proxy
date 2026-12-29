import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { createServer, request as httpRequest } from "node:http";
import { mkdtempSync, realpathSync, chmodSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { once } from "node:events";
import test from "node:test";
import { gzipSync } from "node:zlib";
import { createModelServer } from "./model-server.mjs";
import { ProxyControlError } from "../src/control-auth.mjs";
import { ControlServiceState } from "../src/control-state.mjs";
import { openControlStore } from "../src/control-store.mjs";

const token = "ab".repeat(32);
const nativeDigest = "cd".repeat(32);
const deferred = () => { let resolve, reject; const promise = new Promise((a, b) => { resolve = a; reject = b; }); return { promise, resolve, reject }; };
const wait = promise => Promise.race([promise, new Promise((_, reject) => { const timer = setTimeout(() => reject(new Error("fixture deadline")), 2000); timer.unref(); })]);
async function listen(server) {
  server.listen(0, "127.0.0.1"); await once(server, "listening");
  return `http://127.0.0.1:${server.address().port}`;
}
async function close(server) {
  await server.closeModel?.();
  server.closeAllConnections();
  if (server.listening) await new Promise(resolve => server.close(resolve));
}
function send(origin, path = `/a/${token}/claude/v1/messages`, body = Buffer.from('{"model":"fixture","stream":true}'), options = {}) {
  let req;
  const result = new Promise((resolve, reject) => {
    req = httpRequest(origin + path, { method: options.method ?? "POST", agent: false,
      headers: { "content-type": "application/json", "content-length": String(body.length), ...options.headers } }, res => {
      const chunks = [];
      res.on("data", chunk => { chunks.push(chunk); options.onChunk?.(chunk); });
      res.once("error", reject);
      res.once("end", () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks) }));
    });
    req.once("error", reject); req.end(body);
  });
  return { result, request: req };
}
function fakeState(harness = "claude") {
  const calls = [], controllers = [], released = [];
  return { calls, controllers, released,
    async admitModelRequest(value, digest, { signal, expectedHarness }) {
      calls.push({ token: value, digest, expectedHarness });
      const controller = new AbortController(); controllers.push(controller);
      const abort = () => controller.abort(); signal.addEventListener("abort", abort, { once: true });
      if (signal.aborted) abort();
      let claimed = false;
      return { requestId: "11".repeat(16), signal: controller.signal,
        claim() { if (claimed || controller.signal.aborted) throw new ProxyControlError("proxy_unavailable"); claimed = true; return { binding: { harness } }; },
        release() { released.push(true); signal.removeEventListener("abort", abort); } };
    } };
}
async function fixture(t, upstreamHandler, { state = fakeState(), ...options } = {}) {
  const upstream = createServer(upstreamHandler); const upstreamOrigin = await listen(upstream);
  const server = createModelServer({ state, allowLoopbackHttpForTests: true,
    upstreams: { "anthropic.messages": { origin: upstreamOrigin, basePath: "" },
      "openai.responses": { origin: upstreamOrigin, basePath: "/v1" },
      "openai.chat": { origin: upstreamOrigin, basePath: "" },
      "google.cloudcode": { origin: upstreamOrigin, basePath: "" } }, ...options });
  const origin = await listen(server);
  t.after(async () => { await close(server); await close(upstream); });
  return { state, server, origin, upstream };
}

for (const [harness, routePath, expectedPath] of [
  ["claude", "claude/v1/messages", "/v1/messages?beta=tools%2Fv2&x=1&x=2"],
  ["codex", "codex/v1/responses", "/v1/responses?beta=tools%2Fv2&x=1&x=2"],
]) test(`transparent ${harness} preserves native auth, vendor fields, query and raw body`, async t => {
  const raw = Buffer.from('{"model":"fixture","stream":true,"tools":[{"unknown":{"x":1}}],"thinking":{"signature":"opaque"}}');
  let seen;
  const f = await fixture(t, (req, res) => {
    const chunks = []; req.on("data", b => chunks.push(b)); req.on("end", () => {
      seen = { path: req.url, headers: req.headers, body: Buffer.concat(chunks) };
      res.writeHead(200, { "content-type": "application/json", "anthropic-request-id": "vendor-req", "x-nexus-internal": "must-not-cross" });
      res.end('{"opaque":{"tool_result":"unchanged"}}');
    });
  }, { state: fakeState(harness) });
  const response = await send(f.origin, `/a/${token}/${routePath}?beta=tools%2Fv2&x=1&x=2`, raw, { headers: {
    authorization: "Bearer native-owned-auth", "x-api-key": "native-key", "anthropic-version": "2023-06-01",
    "x-custom-vendor": "untouched", "x-nexus-agent-id": "forged", referer: f.origin + `/a/${token}/`,
    origin: f.origin, "x-forwarded-host": f.origin, connection: "close, x-discard", "x-discard": "hop" } }).result;
  assert.equal(response.status, 200); assert.equal(response.headers["anthropic-request-id"], "vendor-req");
  assert.equal(response.headers["x-nexus-internal"], undefined);
  assert.equal(seen.path, expectedPath); assert.deepEqual(seen.body, raw);
  assert.equal(seen.headers.authorization, "Bearer native-owned-auth"); assert.equal(seen.headers["x-api-key"], "native-key");
  assert.equal(seen.headers["x-custom-vendor"], "untouched");
  for (const field of ["x-nexus-agent-id", "referer", "origin", "x-forwarded-host", "x-discard"]) assert.equal(seen.headers[field], undefined);
  assert.equal(f.state.calls.length, 1); assert.equal(f.state.calls[0].token, token);
  assert.equal(f.state.calls[0].expectedHarness, harness);
  assert.equal(f.state.calls[0].digest, createHash("sha256").update(raw).digest("hex"));
  assert.equal(f.state.released.length, 1);
});

test("SSE bytes stream before final event without parsing or rewriting", async t => {
  const release = deferred(), first = deferred(); let ended = false;
  const expected = Buffer.from('event: content_block_delta\ndata: {"delta":{"text":"a"},"opaque":1}\n\nevent: message_stop\ndata: {"final":true}\n\n');
  const cut = expected.indexOf("event: message_stop");
  const f = await fixture(t, (_req, res) => {
    res.writeHead(200, { "content-type": "text/event-stream", "cache-control": "no-cache" });
    res.write(expected.subarray(0, cut));
    release.promise.then(() => { ended = true; res.end(expected.subarray(cut)); });
  });
  const pending = send(f.origin, undefined, undefined, { onChunk: () => first.resolve() });
  await wait(first.promise); assert.equal(ended, false); release.resolve();
  const response = await pending.result; assert.deepEqual(response.body, expected);
  assert.equal(response.headers["content-type"], "text/event-stream");
});

test("native provider error status and bytes pass through without fabricated completion", async t => {
  const raw = Buffer.from('{"error":{"type":"overloaded_error","unknown":true}}');
  const f = await fixture(t, (_req, res) => { res.writeHead(529, { "content-type": "application/json", "retry-after": "4" }); res.end(raw); }, { rateLimit: { maxRetries: 0 } });
  const response = await send(f.origin).result;
  assert.equal(response.status, 529); assert.equal(response.headers["retry-after"], "4"); assert.deepEqual(response.body, raw);
});

test("compressed response bytes and unknown vendor fields remain opaque", async t => {
  const raw = gzipSync(Buffer.from('{"output":[{"opaque":"\\u1234"}],"unknown":true}'));
  const f = await fixture(t, (_req, res) => { res.writeHead(200, { "content-type": "application/json", "content-encoding": "gzip", "content-length": String(raw.length) }); res.end(raw); });
  const response = await send(f.origin).result;
  assert.equal(response.headers["content-encoding"], "gzip"); assert.deepEqual(response.body, raw);
});

test("real SQLite first witness holds all upstream work until matching current ACK", async t => {
  const directory = realpathSync(mkdtempSync(join(tmpdir(), "model-http-state-"))); chmodSync(directory, 0o700);
  const instanceId = "33".repeat(16), grantId = "44".repeat(16), manifestDigest = "55".repeat(32);
  const store = openControlStore({ directory, grantId, manifestDigest, instanceId });
  const state = new ControlServiceState({ store, instanceId, protocols: ["anthropic.messages"], isDataPlaneReady: () => true });
  t.after(() => { state.close(); rmSync(directory, { recursive: true, force: true }); });
  let sequence = 0;
  const execute = (op, payload) => state.execute(op, payload, { coreEpoch: 1, requestId: (++sequence).toString(16).padStart(32, "0") });
  const binding = { bindingId: "66".repeat(16), agentId: "a_fixture", sessionId: "s_fixture", runtimeId: "r_fixture", incarnation: 1, launchGeneration: 1, harness: "claude" };
  await execute("launch", { binding, routeToken: token, protocol: "anthropic.messages", routeSuffix: "claude", ownershipRevision: 1, leaseExpiresAtMs: Date.now() + 60_000, nativeInstanceDigest: null });
  await execute("renew", { bindingId: binding.bindingId, ownershipRevision: 1, leaseExpiresAtMs: Date.now() + 60_000, nativeInstanceDigest: nativeDigest });
  let calls = 0;
  const f = await fixture(t, (_req, res) => { calls++; res.end('{"ok":true}'); }, { state });
  const pending = send(f.origin);
  const observed = await execute("witness.next", { bindingId: binding.bindingId, afterWitnessId: null, waitMs: 1000 });
  assert.ok(observed.witness); assert.equal(calls, 0);
  await assert.rejects(execute("witness.ack", { bindingId: binding.bindingId, ownershipRevision: 1, witnessId: "77".repeat(16) }), { code: "proxy_binding_conflict" });
  assert.equal(calls, 0);
  await execute("witness.ack", { bindingId: binding.bindingId, ownershipRevision: 1, witnessId: observed.witness.witnessId });
  assert.equal((await pending.result).status, 200); assert.equal(calls, 1);
});

test("wrong harness, unknown token and malformed endpoint cannot dispatch", async t => {
  let upstreamCalls = 0;
  const f = await fixture(t, (_req, res) => { upstreamCalls++; res.end("wrong"); }, { state: fakeState("codex") });
  const mismatch = await send(f.origin).result;
  assert.equal(mismatch.status, 503); assert.equal(JSON.parse(mismatch.body).error.code, "proxy_binding_conflict");
  for (const path of [`/a/${token}/claude/v1/messages/extra`, `/a/${token.toUpperCase()}/claude/v1/messages`, "/v1/messages"]) {
    assert.equal((await send(f.origin, path).result).status, 400);
  }
  assert.equal(upstreamCalls, 0);
  const unavailable = await fixture(t, (_req, res) => { upstreamCalls++; res.end("wrong"); }, {
    state: { async admitModelRequest() { throw new ProxyControlError("proxy_route_unknown"); } } });
  assert.equal(JSON.parse((await send(unavailable.origin).result).body).error.code, "proxy_route_unknown");
  assert.equal(upstreamCalls, 0);
});

test("redirects are refused with no second destination or auth/location/body exposure", async t => {
  let secondCalls = 0;
  const second = createServer((_req, res) => { secondCalls++; res.end("forbidden"); });
  const secondOrigin = await listen(second); t.after(() => close(second));
  let firstCalls = 0;
  const f = await fixture(t, (_req, res) => { firstCalls++; res.writeHead(307, { location: secondOrigin + "/credential-sink" }); res.end("native-secret"); });
  const response = await send(f.origin, undefined, undefined, { headers: { authorization: "Bearer native-secret" } }).result;
  assert.equal(response.status, 503); assert.equal(response.headers.location, undefined);
  assert.ok(!response.body.toString().includes("native-secret")); assert.equal(firstCalls, 1); assert.equal(secondCalls, 0);
});

test("client cancellation aborts the exact upstream stream without retry", async t => {
  const started = deferred(), stopped = deferred(); let calls = 0;
  const f = await fixture(t, (_req, res) => {
    calls++; res.writeHead(200, { "content-type": "text/event-stream" }); res.write("data: first\n\n");
    res.once("close", () => stopped.resolve()); started.resolve();
  });
  const first = deferred(); const pending = send(f.origin, undefined, undefined, { onChunk: () => first.resolve() });
  pending.result.catch(() => {});
  await wait(started.promise); await wait(first.promise); pending.request.destroy();
  await wait(stopped.promise); assert.equal(calls, 1);
});

test("permit revocation and close cancel upstream work rather than replaying", async t => {
  for (const mode of ["revoke", "close"]) {
    const started = deferred(), stopped = deferred(), state = fakeState(); let calls = 0;
    const f = await fixture(t, (_req, res) => {
      calls++; res.writeHead(200, { "content-type": "text/event-stream" }); res.write("data: x\n\n");
      res.once("close", () => stopped.resolve()); started.resolve();
    }, { state });
    const first = deferred(), pending = send(f.origin, undefined, undefined, { onChunk: () => first.resolve() }); pending.result.catch(() => {});
    await wait(started.promise); await wait(first.promise);
    if (mode === "revoke") state.controllers[0].abort(); else await f.server.closeModel();
    await wait(stopped.promise); assert.equal(calls, 1); assert.equal(state.released.length, 1);
  }
});

test("explicit body and response limits return 413 for oversized request and log every refusal", async t => {
  let calls = 0;
  const logs = [];
  const f = await fixture(t, (_req, res) => { calls++; res.writeHead(200, { "content-length": "80" }); res.end("x".repeat(80)); }, {
    maximumBodyBytes: 64,
    maximumResponseBytes: 64,
    onLog: (rec) => logs.push(rec),
  });
  const tooLarge = await send(f.origin, undefined, Buffer.alloc(65, 120)).result;
  assert.equal(tooLarge.status, 413);
  assert.equal(JSON.parse(tooLarge.body).error.code, "proxy_body_too_large");
  assert.equal(calls, 0); assert.equal(f.state.calls.length, 0);
  const reqRefusal = logs.find(l => l.event === "proxy.request.refused" && l.reason === "request_body_too_large");
  assert.ok(reqRefusal, "oversized request refusal must be logged");
  assert.equal(reqRefusal.bytes, 65);
  assert.equal(reqRefusal.limit, 64);
  assert.equal((await send(f.origin, undefined, Buffer.from("{}")).result).status, 429); assert.equal(calls, 1);
  assert.ok(logs.some(l => l.event === "proxy.request.refused" && l.reason === "response_body_too_large"));
});

test("configuration refuses cleartext, credentials, paths and arbitrary destination keys", () => {
  const state = fakeState();
  for (const origin of ["http://api.example.test", "https://user:secret@api.example.test", "https://api.example.test/path", "https://api.example.test?x=1", "https://api.example.test#x"]) {
    assert.throws(() => createModelServer({ state, upstreams: { "anthropic.messages": { origin, basePath: "" } } }), { code: "proxy_protocol_invalid" });
  }
  assert.throws(() => createModelServer({ state, allowLoopbackHttpForTests: true,
    upstreams: { "anthropic.messages": { origin: "http://localhost:1234", basePath: "" } } }), { code: "proxy_protocol_invalid" });
  assert.throws(() => createModelServer({ state, upstreams: { "other.protocol": { origin: "https://api.example.test", basePath: "" } } }), { code: "proxy_protocol_invalid" });
});

test("internal errors never reflect native secrets or upstream diagnostics", async t => {
  let calls = 0;
  const f = await fixture(t, (_req, res) => { calls++; res.end("forbidden"); }, {
    state: { async admitModelRequest() { throw new Error("Bearer native-secret at private-host"); } } });
  const response = await send(f.origin).result;
  assert.equal(response.status, 503); assert.deepEqual(JSON.parse(response.body), { error: { code: "proxy_unavailable" } });
  assert.equal(calls, 0);
});

test("structured event stream emits input_seen on dispatch and strips x-nexus-client-message-id upstream", async t => {
  const events = [];
  let seenHeaders = null;
  const f = await fixture(t, (req, res) => {
    seenHeaders = req.headers;
    res.writeHead(200, { "content-type": "application/json" });
    res.end('{"ok":true}');
  }, {
    onEvent: event => events.push(event),
    state: {
      async admitModelRequest() {
        const controller = new AbortController();
        return {
          signal: controller.signal,
          claim: () => ({ binding: { harness: "claude", agentId: "a_test_1", sessionId: "s_test_1" } }),
          release: () => {},
        };
      },
    },
  });
  const response = await send(f.origin, undefined, Buffer.from("{}"), {
    headers: { "x-nexus-client-message-id": "cmsg_123" },
  }).result;
  assert.equal(response.status, 200);
  assert.equal(seenHeaders["x-nexus-client-message-id"], undefined);
  assert.equal(events.length, 1);
  assert.equal(events[0].kind, "input_seen");
  assert.equal(events[0].tier, "proxy");
  assert.equal(events[0].agentId, "a_test_1");
  assert.equal(events[0].sessionId, "s_test_1");
  assert.equal(events[0].clientMessageId, "cmsg_123");
  assert.equal(events[0].provider, "anthropic");
  assert.equal(events[0].status, null);
  assert.equal(events[0].errorKind, null);
});

const sampleText = " \trun    task\r\n \t\rnext\u00a0line ";
const sampleDigest = "411bdddc094a9f94d32598a4ca1a7bbcd62753f7255ca266dad73eae824e60dc";
for (const [harness, path, payload] of [
  ["claude", "claude/v1/messages", { messages: [{ role: "user", content: [{ type: "text", text: sampleText }] }] }],
  ["codex", "codex/v1/responses", { input: [{ role: "user", content: [{ type: "input_text", text: sampleText }] }] }],
  ["opencode", "opencode/v1/chat/completions", { messages: [{ role: "user", content: sampleText }] }],
  ["agy", "antigravity/v1internal:generateContent", { request: { contents: [{ role: "user", parts: [{ text: sampleText }] }] } }],
]) test(`${harness} emits body-free evidence for the final user prompt without an ID`, async t => {
  const events = [];
  const f = await fixture(t, (_req, res) => res.end("{}"), {
    state: fakeState(harness), onEvent: event => events.push(event),
  });
  const response = await send(f.origin, `/a/${token}/${path}`, gzipSync(JSON.stringify(payload)), {
    headers: { "content-encoding": "gzip", "x-nexus-trace-id": "tr_proxy_1897" },
  }).result;
  assert.equal(response.status, 200);
  assert.equal(events[0].kind, "input_seen");
  assert.equal(events[0].traceId, "tr_proxy_1897");
  assert.equal(events[0].clientMessageId, null);
  assert.equal(events[0].userTextSha256, sampleDigest);
  assert.ok(!JSON.stringify(events).includes("task"));
});

test("Claude ignores only standalone system reminders around a single user prompt", async t => {
  const events = [];
  const f = await fixture(t, (_req, res) => res.end("{}"), { onEvent: event => events.push(event) });
  const block = text => ({ type: "text", text });
  const prompt = block(sampleText);
  const reminder = block("  <system-reminder>\nWorkspace context\n</system-reminder>\n");
  const check = async (content, digest) => {
    const payload = { messages: [{ role: "user", content }] };
    const before = events.length;
    await send(f.origin, undefined, Buffer.from(JSON.stringify(payload))).result;
    assert.equal(events.length, before + 1);
    assert.equal(events.at(-1).userTextSha256, digest);
    assert.ok(!JSON.stringify(events.at(-1)).includes("Workspace context"));
  };
  await check([reminder, prompt], sampleDigest);
  await check([reminder, reminder, prompt, reminder], sampleDigest);
  for (const content of [
    [reminder], reminder.text, [reminder, prompt, prompt],
    [reminder, { type: "tool_result", content: "answer" }, prompt],
    [reminder, { type: "image" }, prompt],
    [block("<system-reminder>missing close"), prompt],
    [block("missing open</system-reminder>"), prompt],
    [block(reminder.text + "more"), prompt],
    [block("<system-reminder>" + reminder.text + "</system-reminder>"), prompt],
    [block("<system-reminder> </system-reminder>"), prompt],
    [block(reminder.text + reminder.text), prompt],
  ]) await check(content, undefined);
});

test("no prompt evidence from history, side calls, blank, mixed, or tool content", async t => {
  const events = [];
  const f = await fixture(t, (_req, res) => res.end("{}"), { onEvent: event => events.push(event) });
  const user = { role: "user", content: sampleText };
  for (const last of [
    { role: "assistant", content: "answer" },
    { role: "user", content: " \t\n " },
    { role: "user", content: [{ type: "tool_result", text: sampleText }] },
    { role: "user", content: [{ type: "image" }, { type: "text", text: sampleText }] },
    { role: "user", content: [{ type: "text", text: sampleText }, { type: "text", text: "more" }] },
  ]) {
    await send(f.origin, undefined, Buffer.from(JSON.stringify({ messages: [user, last] }))).result;
    assert.equal(events.at(-1).kind, "input_seen");
    assert.equal(events.at(-1).userTextSha256, undefined);
  }
  const before = events.length;
  await send(f.origin, undefined, Buffer.from(JSON.stringify({ messages: [user], metadata: { subagent: true } }))).result;
  assert.equal(events.length, before);
});

test("system edits preserve the digest and user replacements withhold it", async t => {
  const events = [];
  const binding = { harness: "claude", sessionId: "s_hook" };
  const f = await fixture(t, (_req, res) => res.end("{}"), {
    state: { async admitModelRequest() {
      return { binding, signal: new AbortController().signal, claim: () => ({ binding }), release() {} };
    } },
    hookEngine: { transformBeforeRequest({ bodyBuffer }) {
      const data = JSON.parse(bodyBuffer);
      data.system = "changed";
      if (events.length) data.messages[0].content = "replaced";
      return { bodyBuffer: Buffer.from(JSON.stringify(data)) };
    } },
    onEvent: event => events.push(event),
  });
  const body = Buffer.from(JSON.stringify({ messages: [{ role: "user", content: sampleText }] }));
  await send(f.origin, undefined, body).result;
  await send(f.origin, undefined, body).result;
  assert.equal(events[0].userTextSha256, sampleDigest);
  assert.equal(events[1].userTextSha256, undefined);
});

test("structured event stream emits proxy_error for 429/401/529/500 with retryAfterMs", async t => {
  const cases = [
    { status: 429, retryAfter: "15", expectedKind: "rate_limit", expectedRetryMs: 15000 },
    { status: 401, retryAfter: undefined, expectedKind: "auth", expectedRetryMs: null },
    { status: 529, retryAfter: "5", expectedKind: "overload", expectedRetryMs: 5000 },
    { status: 500, retryAfter: undefined, expectedKind: "server_error", expectedRetryMs: null },
  ];
  for (const tc of cases) {
    const events = [];
    const f = await fixture(t, (_req, res) => {
      const hdrs = { "content-type": "application/json" };
      if (tc.retryAfter) hdrs["retry-after"] = tc.retryAfter;
      res.writeHead(tc.status, hdrs);
      res.end('{"error":"upstream"}');
    }, { onEvent: event => events.push(event), rateLimit: { maxRetries: 0 } });
    const response = await send(f.origin, undefined, Buffer.from("{}"), {
      headers: { "x-nexus-client-message-id": `cmsg_${tc.status}` },
    }).result;
    assert.equal(response.status, tc.status);
    assert.equal(events.length, 2);
    assert.equal(events[0].kind, "input_seen");
    assert.equal(events[1].kind, "proxy_error");
    assert.equal(events[1].status, tc.status);
    assert.equal(events[1].errorKind, tc.expectedKind);
    assert.equal(events[1].retryAfterMs, tc.expectedRetryMs);
    assert.equal(events[1].clientMessageId, `cmsg_${tc.status}`);
  }
});

test("structured event stream observer throw never disrupts transparent forwarding", async t => {
  const f = await fixture(t, (_req, res) => {
    res.writeHead(200, { "content-type": "application/json" });
    res.end('{"ok":true}');
  }, { onEvent: () => { throw new Error("observer boom"); } });
  const response = await send(f.origin).result;
  assert.equal(response.status, 200);
  assert.equal(response.body.toString("utf8"), '{"ok":true}');
});

test("E2E: model server forwards input_seen and proxy_error as u32BE length-prefixed DaemonIpcRequest frames", async t => {
  const { createServer: createNetServer } = await import("node:net");
  const { mkdtempSync, rmSync, writeFileSync } = await import("node:fs");
  const { join } = await import("node:path");
  const { tmpdir } = await import("node:os");
  const { createDaemonEventForwarder, PROXY_DAEMON_CALLER } = await import("../src/daemon-events.mjs");

  const dir = mkdtempSync(join(tmpdir(), "nexus-proxy-ev-"));
  const socketPath = join(dir, "daemon.sock");
  const endpointPath = join(dir, "daemon-ipc-endpoint.json");
  writeFileSync(endpointPath, JSON.stringify({
    version: 1,
    path: socketPath,
    token: "boot-tok-e2e-123",
    daemonBootId: "boot-1",
    createdAt: Date.now(),
  }), { mode: 0o600 });

  const received = [];
  const allReceived = deferred();
  const daemonServer = createNetServer(conn => {
    let buf = Buffer.alloc(0);
    conn.on("data", chunk => {
      buf = Buffer.concat([buf, chunk]);
      while (buf.length >= 4) {
        const frameLen = buf.readUInt32BE(0);
        assert.ok(frameLen > 0 && frameLen <= 16 * 1024 * 1024, `invalid u32BE frame length: ${frameLen}`);
        if (buf.length < 4 + frameLen) break;
        const payload = buf.subarray(4, 4 + frameLen).toString("utf8");
        buf = buf.subarray(4 + frameLen);
        received.push(JSON.parse(payload));
        if (received.length >= 2) allReceived.resolve();
      }
    });
  });
  await new Promise(resolve => daemonServer.listen(socketPath, resolve));
  t.after(async () => {
    await new Promise(resolve => daemonServer.close(() => resolve()));
    rmSync(dir, { recursive: true, force: true });
  });

  const f = await fixture(t, (_req, res) => {
    res.writeHead(429, { "content-type": "application/json", "retry-after": "12" });
    res.end('{"error":"rate_limit"}');
  }, {
    onEvent: createDaemonEventForwarder({ endpointPath }),
    rateLimit: { maxRetries: 0 },
    state: {
      async admitModelRequest() {
        const controller = new AbortController();
        return {
          signal: controller.signal,
          claim: () => ({ binding: { harness: "claude", agentId: "a_e2e", sessionId: "s_e2e" } }),
          release: () => {},
        };
      },
    },
  });

  const response = await send(f.origin, undefined, Buffer.from(JSON.stringify({
    messages: [{ role: "user", content: sampleText }],
  })), {
    headers: { "x-nexus-client-message-id": "cmsg_e2e_429", "x-nexus-trace-id": "tr_e2e_429" },
  }).result;
  assert.equal(response.status, 429);
  await wait(allReceived.promise);

  assert.equal(received.length, 2);
  for (const frame of received) {
    assert.equal(frame.version, 1);
    assert.equal(frame.token, "boot-tok-e2e-123");
    assert.deepEqual(frame.caller, PROXY_DAEMON_CALLER);
    assert.equal(frame.call.mode, "query");
    assert.equal(frame.call.method, "proxy.event");
  }
  assert.equal(received[0].call.params.kind, "input_seen");
  assert.equal(received[0].call.params.sessionId, "s_e2e");
  assert.equal(received[0].call.params.clientMessageId, "cmsg_e2e_429");

  assert.equal(received[0].call.params.traceId, "tr_e2e_429");
  assert.equal(received[0].call.params.userTextSha256, sampleDigest);
  assert.equal(received[1].call.params.userTextSha256, undefined);
  assert.equal(received[1].call.params.kind, "proxy_error");
  assert.equal(received[1].call.params.status, 429);
  assert.equal(received[1].call.params.errorKind, "rate_limit");
  assert.equal(received[1].call.params.retryAfterMs, 12000);
});

test("priority queue drains recording > delivery > analytics, sheds low lanes under backpressure, and survives daemon restart", async t => {
  const { createServer: createNetServer } = await import("node:net");
  const { mkdtempSync, rmSync, writeFileSync } = await import("node:fs");
  const { join } = await import("node:path");
  const { tmpdir } = await import("node:os");
  const { createDaemonEventForwarder } = await import("../src/daemon-events.mjs");

  const dir = mkdtempSync(join(tmpdir(), "nexus-proxy-q-"));
  const socketPath = join(dir, "daemon.sock");
  const endpointPath = join(dir, "daemon-ipc-endpoint.json");
  const queuePath = join(dir, "queue.jsonl");
  t.after(() => rmSync(dir, { recursive: true, force: true }));

  // Start with daemon offline (no socket listening yet) and bounded queue of 3.
  writeFileSync(endpointPath, JSON.stringify({
    version: 1, path: socketPath, token: "boot-old", daemonBootId: "b0", createdAt: Date.now(),
  }), { mode: 0o600 });

  const forwarder = createDaemonEventForwarder({
    endpointPath, queuePath, maxQueueSize: 3, retryMs: 30, autoStart: false,
  });

  // Enqueue low-priority analytics first, then delivery, then recording, then overflow with another recording.
  forwarder({ kind: "git_attribution", lane: "analytics", sessionId: "s_1", id: "an_1" });
  forwarder({ kind: "git_attribution", lane: "analytics", sessionId: "s_1", id: "an_2" });
  forwarder({ kind: "input_seen", sessionId: "s_1", id: "del_1" });
  // Queue is now full (3). Enqueuing a recording event MUST evict analytics, never recording!
  forwarder({ kind: "pact_record", lane: "recording", sessionId: "s_1", id: "rec_1" });
  // Enqueuing another analytics event while full MUST be dropped.
  forwarder({ kind: "git_attribution", lane: "analytics", sessionId: "s_1", id: "an_3" });

  const beforeRestart = forwarder.stats();
  assert.equal(beforeRestart.dropped.recording, 0);
  assert.equal(beforeRestart.dropped.analytics, 2);
  assert.equal(beforeRestart.pendingByLane.recording, 1);
  assert.equal(beforeRestart.pendingByLane.delivery, 1);
  assert.equal(beforeRestart.pendingByLane.analytics, 1);
  forwarder.close();

  // Daemon comes back with a rotated boot token; a fresh forwarder restores the persisted spool!
  writeFileSync(endpointPath, JSON.stringify({
    version: 1, path: socketPath, token: "boot-restarted-999", daemonBootId: "b1", createdAt: Date.now(),
  }), { mode: 0o600 });

  const received = [];
  const allDone = deferred();
  const daemonServer = createNetServer(conn => {
    let buf = Buffer.alloc(0);
    conn.on("data", chunk => {
      buf = Buffer.concat([buf, chunk]);
      while (buf.length >= 4) {
        const len = buf.readUInt32BE(0);
        if (buf.length < 4 + len) break;
        const msg = JSON.parse(buf.subarray(4, 4 + len).toString("utf8"));
        buf = buf.subarray(4 + len);
        received.push(msg);
        if (received.length >= 3) allDone.resolve();
      }
    });
  });
  await new Promise(resolve => daemonServer.listen(socketPath, resolve));
  t.after(async () => { await new Promise(resolve => daemonServer.close(() => resolve())); });

  const restored = createDaemonEventForwarder({
    endpointPath, queuePath, maxQueueSize: 3, retryMs: 30, autoStart: true,
  });
  t.after(() => restored.close());
  await wait(allDone.promise);

  // Strict priority order: recording first, then delivery, then surviving analytics; all with rotated boot token!
  assert.deepEqual(received.map(m => m.call.params.id), ["rec_1", "del_1", "an_2"]);
  assert.ok(received.every(m => m.token === "boot-restarted-999"));
});

test("concurrent backpressure eviction of an in-flight head does not drop the next unsent item", async t => {
  const { writeFileSync } = await import("node:fs");
  const { createDaemonEventForwarder } = await import("../src/daemon-events.mjs");
  const dir = mkdtempSync(join(tmpdir(), "nexus-proxy-backpressure-"));
  const socketPath = join(dir, "daemon.sock");
  const endpointPath = join(dir, "daemon-ipc-endpoint.json");
  t.after(() => rmSync(dir, { recursive: true, force: true }));

  writeFileSync(endpointPath, JSON.stringify({
    version: 1, path: socketPath, token: "boot-backpressure", daemonBootId: "b1", createdAt: Date.now(),
  }), { mode: 0o600 });

  const received = [];
  const firstInFlight = deferred();
  const releaseFirst = deferred();
  const allDelivered = deferred();

  // Deterministic transport hook: holds the first frame genuinely in-flight so eviction runs before sendFrame resolves.
  const sendFrame = async (_sockPath, frameBuf) => {
    const len = frameBuf.readUInt32BE(0);
    const msg = JSON.parse(frameBuf.subarray(4, 4 + len).toString("utf8"));
    const id = msg.call.params.id;
    received.push(id);
    if (received.length === 1) {
      firstInFlight.resolve();
      await releaseFirst.promise;
    } else if (received.length >= 3) {
      allDelivered.resolve();
    }
  };

  const forwarder = createDaemonEventForwarder({
    endpointPath, maxQueueSize: 2, retryMs: 20, autoStart: true, sendFrame,
  });
  t.after(() => forwarder.close());

  // Enqueue an_1 (analytics) — drainLoop starts sending it and pauses inside sendFrame.
  forwarder({ kind: "git_attribution", lane: "analytics", sessionId: "s_1", id: "an_1" });
  await wait(firstInFlight.promise);

  // While an_1 is still in-flight at lanes.analytics[0], fill queue (max=2) and push a recording event to evict an_1!
  forwarder({ kind: "git_attribution", lane: "analytics", sessionId: "s_1", id: "an_2" });
  forwarder({ kind: "pact_record", lane: "recording", sessionId: "s_1", id: "rec_1" });
  assert.equal(forwarder.stats().dropped.analytics, 1);

  // Release an_1's in-flight sendFrame: without the head-identity guard, lanes.analytics.shift() would drop an_2!
  releaseFirst.resolve();

  await wait(allDelivered.promise);
  assert.deepEqual(received, ["an_1", "rec_1", "an_2"]);
});

test("Codex OAuth override replaces /v1 exactly once and rejects unsafe paths", async t => {
  const seen = [];
  const state = fakeState("codex");
  const admit = state.admitModelRequest;
  state.admitModelRequest = async (...args) => ({ ...await admit(...args), binding: { harness: "codex" } });
  let suffix = "/backend-api/codex";
  const f = await fixture(t, (req, res) => {
    seen.push(req.url);
    res.end("{}");
  }, { state, proxyRequestEvaluator: async () => ({
    allow: true, upstreamOverride: "http://127.0.0.1:" + f.upstream.address().port + suffix,
  }) });
  const issue = () => send(f.origin, `/a/${token}/codex/v1/responses`).result;
  assert.equal((await issue()).status, 200);
  for (suffix of ["/bad?key=1", "/bad#frag", "/../bad", "/bad%2fpath"]) {
    assert.equal((await issue()).status, 400);
  }
  assert.deepEqual(seen, ["/backend-api/codex/responses"]);
});
