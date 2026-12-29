/**
 * Seven older cases check something that stays and, in the same breath, waiting
 * or a second try. Here is the part that stays, with the same input and the same
 * expectations, for both versions. The originals are unchanged. They use
 * Antigravity or Codex in places; here all of it runs with Claude.
 */
import assert from "node:assert/strict";
import { once } from "node:events";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createServer, request as httpRequest } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { gzipSync } from "node:zlib";
import { createMetricsCollector, createQuotaObserver } from "../src/quota-signals.mjs";
import { createModelServer } from "./model-server.mjs";

const TOKEN = "a1".repeat(32), OTHER = "b2".repeat(32);
const binding = (extra = {}) => ({ bindingId: "c3".repeat(16), agentId: "agent-one", sessionId: "sess-one",
  runtimeId: "rt-one", incarnation: 1, launchGeneration: 1, harness: "claude", ...extra });
const states = byToken => ({ async admitModelRequest(token) {
  const found = byToken[token];
  return { binding: found, signal: new AbortController().signal, claim: () => ({ binding: found }), release() {} };
} });

async function fixture(t, handler, options) {
  const upstream = createServer(handler);
  upstream.listen(0, "127.0.0.1"); await once(upstream, "listening");
  const origin = `http://127.0.0.1:${options.port ?? upstream.address().port}`, events = [];
  const proxy = createModelServer({ allowLoopbackHttpForTests: true, onEvent: event => events.push(event),
    upstreams: { "anthropic.messages": { origin, basePath: "" } }, state: states({ [TOKEN]: binding() }), ...options.server });
  proxy.listen(0, "127.0.0.1"); await once(proxy, "listening");
  t.after(async () => { await proxy.closeModel(); proxy.close(); upstream.closeAllConnections(); upstream.close(); });
  const send = (body = "{}", { token = TOKEN, headers = {} } = {}) => new Promise((resolve, reject) => {
    const request = httpRequest({ host: "127.0.0.1", port: proxy.address().port, method: "POST", agent: false,
      path: `/a/${token}/claude/v1/messages`, headers: { "content-type": "application/json", "content-length": Buffer.byteLength(body), ...headers } }, response => {
      const chunks = [];
      response.on("data", chunk => chunks.push(chunk)); response.once("error", reject);
      response.once("end", () => resolve({ status: response.statusCode, headers: response.headers, bytes: Buffer.concat(chunks), body: Buffer.concat(chunks).toString() }));
    });
    request.once("error", reject); request.end(body);
  });
  return { send, events, errors: () => events.filter(event => event.kind === "proxy_error" && event.errorKind !== "upstream_degraded") };
}
const unusedPort = async () => {
  const server = createServer(); server.listen(0, "127.0.0.1"); await once(server, "listening");
  const { port } = server.address(); await new Promise(resolve => server.close(resolve)); return port;
};

test("a daemon that does not answer gives 504, never 503", async t => {
  let calls = 0;
  const f = await fixture(t, (_req, res) => { calls++; res.end("{}"); }, { server: {
    state: states({ [TOKEN]: binding({ accountRef: "acc_timeout_1" }) }),
    proxyRequestEvaluator: async () => { throw Object.assign(new Error("daemon IPC timed out"), { code: "proxy_timeout", isTimeout: true }); },
  } });
  const response = await f.send();
  assert.equal(response.status, 504); assert.deepEqual(JSON.parse(response.body), { error: { code: "proxy_timeout" } });
  assert.equal(calls, 0);
});

test("the shared log names account, provider and trace, and holds no secret", async t => {
  const home = mkdtempSync(join(tmpdir(), "nexus-spool-")), previous = process.env.NEXUS_HOME, secret = "sk-ant-never-in-a-log";
  process.env.NEXUS_HOME = home;
  t.after(() => { if (previous === undefined) delete process.env.NEXUS_HOME; else process.env.NEXUS_HOME = previous; });
  const f = await fixture(t, (_req, res) => { res.writeHead(200, { "content-type": "application/json" }); res.end('{"ok":true}'); }, { server: {
    state: states({ [TOKEN]: binding({ accountRef: "acc_spool" }) }) } });
  t.after(() => rmSync(home, { recursive: true, force: true }));
  const response = await f.send('{"messages":[{"role":"user","content":"spool check"}]}',
    { headers: { "x-nexus-trace-id": "tr_spool_1", authorization: `Bearer ${secret}` } });
  assert.equal(response.status, 200);
  const file = join(home, "logs", "spool-proxy.jsonl"); assert.ok(existsSync(file));
  const raw = readFileSync(file, "utf8");
  assert.ok(!raw.includes(secret)); assert.ok(!raw.includes("spool check")); assert.ok(!raw.includes(TOKEN));
  const line = raw.trim().split("\n").map(JSON.parse).find(entry => entry.event === "proxy.model.request" && entry.trace_id === "tr_spool_1");
  assert.ok(line); assert.equal(line.account, "acc_spool"); assert.equal(line.provider, "anthropic");
  assert.equal(line.status, 200); assert.equal(line.outcome, "ok"); assert.equal(line.component, "proxy");
});

test("a login that cannot be renewed ends the request once and cleanly", async t => {
  let calls = 0;
  const f = await fixture(t, (_req, res) => { calls++; res.writeHead(401, { "content-type": "application/json" }); res.end('{"error":"expired"}'); }, { server: {
    state: states({ [TOKEN]: binding({ accountRef: "acc_refresh" }) }),
    proxyRequestEvaluator: async context => {
      if (context.forceRefreshAfter401) throw new Error("vault locked");
      return { allow: true, accountRef: "acc_refresh", headersSet: { authorization: "Bearer old" }, credentialFingerprint: "fp" };
    } } });
  const response = await f.send();
  assert.equal(response.status, 503); assert.equal(calls, 1);
  assert.equal(f.errors().length, 1); assert.equal(f.errors()[0].status, 401); assert.equal(f.errors()[0].errorKind, "auth");
});

test("used-up quota, an outage and a refused connection are each reported clearly", async t => {
  let status = 429;
  const f = await fixture(t, (_req, res) => {
    res.writeHead(status, { "content-type": "application/json", ...(status === 429 ? { "retry-after": "3600" } : {}) });
    res.end('{"error":{"message":"as the provider says"}}');
  }, {});
  const quota = await f.send();
  assert.equal(quota.status, 429); assert.equal(quota.headers["retry-after"], "3600"); assert.match(quota.body, /as the provider says/);
  status = 503; const outage = await f.send(); assert.equal(outage.status, 503); assert.match(outage.body, /as the provider says/);
  assert.deepEqual(f.errors().map(event => [event.status, event.errorKind, event.retryAfterMs]), [[429, "rate_limit", 3_600_000], [503, "overload", null]]);
  const nobody = await fixture(t, () => {}, { port: await unusedPort() });
  assert.equal((await nobody.send()).status, 503);
  assert.deepEqual(nobody.errors().map(event => [event.status, event.errorKind, event.midStream]), [[null, "network", false]]);
});

test("two accounts on one machine never mix logins or reports", async t => {
  const seen = [];
  const f = await fixture(t, (req, res) => {
    seen.push(req.headers.authorization); const first = req.headers.authorization === "Bearer one";
    res.writeHead(first ? 429 : 200, { "content-type": "application/json", ...(first ? { "retry-after": "120" } : {}) });
    res.end(first ? '{"error":"limited"}' : '{"usage":{"input_tokens":5,"output_tokens":2}}');
  }, { server: {
    state: states({ [TOKEN]: binding({ accountRef: "acc_one" }),
      [OTHER]: binding({ bindingId: "d4".repeat(16), agentId: "agent-two", sessionId: "sess-two", runtimeId: "rt-two", accountRef: "acc_two" }) }),
    proxyRequestEvaluator: async ({ agentId }) => agentId === "agent-one"
      ? { allow: true, accountRef: "acc_one", loginHandle: "one@example.test", headersSet: { authorization: "Bearer one" } }
      : { allow: true, accountRef: "acc_two", loginHandle: "two@example.test", headersSet: { authorization: "Bearer two" } },
  } });
  const [one, two] = await Promise.all([f.send(), f.send("{}", { token: OTHER })]);
  assert.equal(one.status, 429); assert.equal(two.status, 200);
  assert.deepEqual(seen.sort(), ["Bearer one", "Bearer two"]);
  assert.deepEqual(f.errors().map(event => [event.agentId, event.accountRef, event.accountLoginHandle]), [["agent-one", "acc_one", "one@example.test"]]);
  assert.deepEqual(f.events.filter(event => event.kind === "usage_observed").map(event => [event.agentId, event.accountRef, event.inputTokens]), [["agent-two", "acc_two", 5]]);
  assert.ok(!JSON.stringify(f.events).includes("Bearer"));
});

test("an answer that breaks off is reported and never asked for again", async t => {
  let calls = 0;
  const f = await fixture(t, (_req, res) => {
    calls++; res.writeHead(200, { "content-type": "text/event-stream" });
    res.write('data: {"type":"message_start","message":{"usage":{"input_tokens":3}}}\n\n'); setTimeout(() => res.socket.destroy(), 20);
  }, {});
  await assert.rejects(f.send()); await new Promise(resolve => setTimeout(resolve, 100));
  assert.equal(calls, 1);
  assert.deepEqual(f.errors().map(event => [event.status, event.errorKind, event.midStream]), [[null, "network", true]]);
});

test("a connection that breaks before the answer is not tried again", async t => {
  let calls = 0;
  const f = await fixture(t, req => { calls++; req.socket.destroy(); }, {});
  assert.equal((await f.send()).status, 503); assert.equal(calls, 1);
  assert.equal(f.errors().filter(event => event.errorKind === "network").length, 1);
});

test("usage and limits name the account and hold nothing of the conversation", async t => {
  // usage-quota-events and manager-proxy also read counters in memory. Nothing in the program reads
  // those, and the program has none; here is what can be seen from outside.
  const observers = { quotaObserver: createQuotaObserver(), metricsCollector: createMetricsCollector() };
  const f = await fixture(t, (_req, res) => {
    res.writeHead(200, { "content-type": "application/json", "anthropic-ratelimit-unified-5h-utilization": "0.42",
      "anthropic-ratelimit-unified-5h-reset": "1800000000", "anthropic-ratelimit-unified-5h-status": "allowed" });
    res.end(JSON.stringify({ id: "msg_1", type: "message", content: [{ type: "text", text: "secret-reply-body" }],
      usage: { input_tokens: 120, output_tokens: 45, cache_read_input_tokens: 30, cache_creation_input_tokens: 10 } }));
  }, { server: { state: states({ [TOKEN]: binding({ accountRef: "acc_claude_1602" }) }), ...observers } });
  await f.send('{"model":"claude-sonnet","messages":[{"role":"user","content":"secret-prompt"}]}', { headers: { authorization: "Bearer sk-ant-secret-token" } });
  const quota = f.events.find(event => event.kind === "quota_observed"), usage = f.events.find(event => event.kind === "usage_observed");
  assert.equal(quota.lane, "analytics"); assert.equal(quota.accountRef, "acc_claude_1602"); assert.equal(quota.agentId, "agent-one"); assert.equal(quota.sessionId, "sess-one");
  assert.deepEqual(quota.windows[0], { window: "5h", usedPercent: 42, resetsAtUnixSec: 1_800_000_000, status: "allowed" });
  assert.equal(usage.lane, "analytics"); assert.equal(usage.accountRef, "acc_claude_1602");
  assert.deepEqual([usage.inputTokens, usage.outputTokens, usage.cacheReadTokens, usage.cacheCreationTokens], [120, 45, 30, 10]);
  for (const secret of ["secret-reply-body", "secret-prompt", "sk-ant-secret-token"]) assert.ok(!JSON.stringify(f.events).includes(secret));
});

test("a small packed answer that unpacks to 16 MiB passes and is not read to its end", async t => {
  const plain = Buffer.concat([Buffer.alloc(16 * 1024 * 1024, 0x20), Buffer.from('\ndata: {"type":"message_delta","usage":{"input_tokens":123,"output_tokens":7}}\n\n')]), packed = gzipSync(plain);
  const f = await fixture(t, (_req, res) => { res.writeHead(200, { "content-type": "text/event-stream", "content-encoding": "gzip", "content-length": packed.length }); res.end(packed); }, {});
  const response = await f.send('{"model":"claude-sonnet-4-6","messages":[{"role":"user","content":"hi"}]}');
  assert.equal(response.status, 200); assert.ok(response.bytes.equals(packed));
  await new Promise(resolve => setTimeout(resolve, 300));
  assert.equal(f.events.filter(event => event.kind === "usage_observed").length, 0);
});
