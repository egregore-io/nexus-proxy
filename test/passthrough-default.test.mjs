import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { createServer, request as httpRequest } from "node:http";
import { once } from "node:events";

import { createModelServer } from "./model-server.mjs";
import { resolveRateLimitConfig } from "../src/rate-limit.mjs";

const sha256 = (buf) => createHash("sha256").update(buf).digest("hex");

function makeStreamingState(bindingsByToken) {
  const released = [];
  return {
    released,
    requiresPayloadDigest() {
      return false;
    },
    async admitModelRequest(token, _digest, { expectedHarness, signal }) {
      const binding = bindingsByToken[token];
      assert.ok(binding, `unexpected token ${token}`);
      assert.equal(expectedHarness, binding.harness);
      const controller = new AbortController();
      const onAbort = () => controller.abort();
      signal?.addEventListener("abort", onAbort, { once: true });
      if (signal?.aborted) onAbort();
      return {
        requestId: "11".repeat(16),
        binding,
        signal: controller.signal,
        claim() {
          return { binding };
        },
        release() {
          released.push(binding.agentId);
          signal?.removeEventListener("abort", onAbort);
        },
      };
    },
  };
}

function sendRaw(port, path, bodyBuf, { headers = {}, chunked = false } = {}) {
  return new Promise((resolve, reject) => {
    const reqHeaders = {
      "content-type": "application/json",
      ...(chunked ? { "transfer-encoding": "chunked" } : { "content-length": String(bodyBuf.length) }),
      ...headers,
    };
    const req = httpRequest(
      {
        hostname: "127.0.0.1",
        port,
        path,
        method: "POST",
        agent: false,
        headers: reqHeaders,
      },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("error", reject);
        res.on("end", () =>
          resolve({
            status: res.statusCode,
            headers: res.headers,
            body: Buffer.concat(chunks),
          }),
        );
      },
    );
    req.on("error", reject);
    if (chunked) {
      const step = 64 * 1024;
      let offset = 0;
      const writeNext = () => {
        while (offset < bodyBuf.length) {
          const part = bodyBuf.subarray(offset, Math.min(offset + step, bodyBuf.length));
          offset += part.length;
          if (!req.write(part)) {
            req.once("drain", writeNext);
            return;
          }
        }
        req.end();
      };
      writeNext();
    } else {
      req.end(bodyBuf);
    }
  });
}

test("default pass-through streams 20 MiB Claude turn and 20 MiB compaction byte-identically without size refusal", async (t) => {
  const tokenClaude = "11".repeat(32);
  const tokenCodex = "22".repeat(32);
  const received = [];
  const events = [];
  const logs = [];

  const upstream = createServer((req, res) => {
    const hash = createHash("sha256");
    let totalBytes = 0;
    req.on("data", (c) => {
      hash.update(c);
      totalBytes += c.length;
    });
    req.on("end", () => {
      received.push({
        url: req.url,
        bytes: totalBytes,
        sha256: hash.digest("hex"),
        auth: req.headers.authorization || "",
      });
      const sse = [
        'event: message_start',
        'data: {"type":"message_start","message":{"model":"claude-sonnet-4-6","usage":{"input_tokens":42000,"output_tokens":1}}}',
        '',
        'event: message_delta',
        'data: {"type":"message_delta","usage":{"output_tokens":128}}',
        '',
        'event: message_stop',
        'data: {"type":"message_stop"}',
        '',
      ].join("\n");
      res.writeHead(200, {
        "content-type": "text/event-stream",
        "cache-control": "no-cache",
      });
      res.end(sse);
    });
  });
  upstream.listen(0, "127.0.0.1");
  await once(upstream, "listening");
  t.after(() => {
    upstream.closeAllConnections?.();
    upstream.close();
  });

  const upOrigin = `http://127.0.0.1:${upstream.address().port}`;
  const state = makeStreamingState({
    [tokenClaude]: {
      bindingId: "a".repeat(32),
      agentId: "agent-large-claude",
      sessionId: "sess-large-claude",
      runtimeId: "rt-large-claude",
      incarnation: 1,
      launchGeneration: 1,
      harness: "claude",
      accountRef: null,
    },
    [tokenCodex]: {
      bindingId: "b".repeat(32),
      agentId: "agent-large-codex",
      sessionId: "sess-large-codex",
      runtimeId: "rt-large-codex",
      incarnation: 1,
      launchGeneration: 1,
      harness: "codex",
      accountRef: null,
    },
  });

  const proxy = createModelServer({
    state,
    upstreams: {
      "anthropic.messages": { origin: upOrigin, basePath: "" },
      "openai.responses": { origin: upOrigin, basePath: "/v1" },
    },
    allowLoopbackHttpForTests: true,
    onEvent: (ev) => events.push(ev),
    onLog: (rec) => logs.push(rec),
  });
  proxy.listen(0, "127.0.0.1");
  await once(proxy, "listening");
  t.after(async () => {
    await proxy.closeModel();
    proxy.close();
  });
  const port = proxy.address().port;

  // Build a realistic 20 MiB Claude payload (e.g. screenshot-heavy conversation).
  const padding = "A".repeat(20 * 1024 * 1024);
  const claudePayload = Buffer.from(
    `{"model":"claude-sonnet-4-6","stream":true,"messages":[{"role":"user","content":"${padding}"}]}`,
    "utf8",
  );
  assert.ok(claudePayload.length > 20 * 1024 * 1024);

  const claudeResp = await sendRaw(port, `/a/${tokenClaude}/claude/v1/messages`, claudePayload, {
    headers: { authorization: "Bearer host-native-claude" },
  });
  assert.equal(claudeResp.status, 200);
  assert.equal(received.length, 1);
  assert.equal(received[0].bytes, claudePayload.length);
  assert.equal(received[0].sha256, sha256(claudePayload));
  assert.equal(received[0].auth, "Bearer host-native-claude");

  // Also test 20 MiB compaction request (both Claude compaction turn and Codex /responses/compact chunked).
  const compactPayload = Buffer.from(
    `{"model":"claude-sonnet-4-6","stream":true,"messages":[{"role":"user","content":"/compact ${padding}"}]}`,
    "utf8",
  );
  const claudeCompact = await sendRaw(port, `/a/${tokenClaude}/claude/v1/messages`, compactPayload, {
    headers: { authorization: "Bearer host-native-claude" },
    chunked: true,
  });
  assert.equal(claudeCompact.status, 200);
  assert.equal(received.length, 2);
  assert.equal(received[1].bytes, compactPayload.length);
  assert.equal(received[1].sha256, sha256(compactPayload));

  const codexCompact = await sendRaw(port, `/a/${tokenCodex}/codex/v1/responses/compact`, compactPayload, {
    headers: { authorization: "Bearer host-native-codex" },
  });
  assert.equal(codexCompact.status, 200);
  assert.equal(received.length, 3);
  assert.equal(received[2].url, "/v1/responses/compact");
  assert.equal(received[2].bytes, compactPayload.length);
  assert.equal(received[2].sha256, sha256(compactPayload));

  // UI telemetry (usage_observed and input_seen) still fires cleanly on 20 MiB turns.
  const usageEvents = events.filter((e) => e.kind === "usage_observed" && e.agentId === "agent-large-claude");
  assert.equal(usageEvents.length, 2);
  assert.equal(usageEvents[0].inputTokens, 42000);
  assert.equal(usageEvents[0].outputTokens, 128);
  assert.equal(usageEvents[0].model, "claude-sonnet-4-6");
  assert.ok(events.some((e) => e.kind === "input_seen" && e.agentId === "agent-large-claude"));
  assert.equal(logs.filter((l) => l.event === "proxy.request.refused").length, 0);
});

test("explicit maximumBodyBytes returns 413 (never 429) with clear message and logs agent, size, and limit", async (t) => {
  const token = "33".repeat(32);
  const logs = [];
  const upstream = createServer((_req, res) => {
    res.writeHead(200);
    res.end("{}");
  });
  upstream.listen(0, "127.0.0.1");
  await once(upstream, "listening");
  t.after(() => upstream.close());

  const state = makeStreamingState({
    [token]: {
      bindingId: "c".repeat(32),
      agentId: "agent-cap-check",
      sessionId: "sess-cap-check",
      runtimeId: "rt-cap-check",
      incarnation: 1,
      launchGeneration: 1,
      harness: "claude",
      accountRef: null,
    },
  });

  const proxy = createModelServer({
    state,
    upstreams: {
      "anthropic.messages": { origin: `http://127.0.0.1:${upstream.address().port}`, basePath: "" },
    },
    allowLoopbackHttpForTests: true,
    maximumBodyBytes: 128,
    onLog: (rec) => logs.push(rec),
  });
  proxy.listen(0, "127.0.0.1");
  await once(proxy, "listening");
  t.after(async () => {
    await proxy.closeModel();
    proxy.close();
  });

  const oversized = Buffer.alloc(256, 0x78);
  // Chunked streaming hits the limit after admission so agent_id is also populated in the refusal log.
  const resp = await sendRaw(proxy.address().port, `/a/${token}/claude/v1/messages`, oversized, { chunked: true });
  assert.equal(resp.status, 413);
  const parsed = JSON.parse(resp.body.toString("utf8"));
  assert.equal(parsed.error.code, "proxy_body_too_large");
  assert.match(parsed.error.message, /128 bytes/);

  const refusal = logs.find((l) => l.event === "proxy.request.refused" && l.reason === "request_body_too_large");
  assert.ok(refusal);
  assert.equal(refusal.agent_id, "agent-cap-check");
  assert.equal(refusal.bytes, 256);
  assert.equal(refusal.limit, 128);
});

test("10 concurrent streaming requests on one account all start simultaneously with zero wait or refusal", async (t) => {
  const token = "44".repeat(32);
  const events = [];
  let inFlight = 0;
  let peakInFlight = 0;
  const heldResponses = [];
  let resolveAllArrived;
  const allArrived = new Promise((r) => { resolveAllArrived = r; });

  const upstream = createServer((req, res) => {
    req.resume();
    req.on("end", () => {
      inFlight += 1;
      peakInFlight = Math.max(peakInFlight, inFlight);
      heldResponses.push(res);
      if (heldResponses.length === 10) {
        resolveAllArrived();
      }
    });
  });
  upstream.listen(0, "127.0.0.1");
  await once(upstream, "listening");
  t.after(() => {
    upstream.closeAllConnections?.();
    upstream.close();
  });

  const state = makeStreamingState({
    [token]: {
      bindingId: "d".repeat(32),
      agentId: "agent-concurrent-10",
      sessionId: "sess-concurrent-10",
      runtimeId: "rt-concurrent-10",
      incarnation: 1,
      launchGeneration: 1,
      harness: "claude",
      accountRef: "acc_shared_10",
    },
  });

  const proxy = createModelServer({
    state,
    upstreams: {
      "anthropic.messages": { origin: `http://127.0.0.1:${upstream.address().port}`, basePath: "" },
    },
    allowLoopbackHttpForTests: true,
    proxyRequestEvaluator: async () => ({
      allow: true,
      accountRef: "acc_shared_10",
      headersSet: { Authorization: "Bearer tok_shared_10" },
    }),
    onEvent: (ev) => events.push(ev),
  });
  proxy.listen(0, "127.0.0.1");
  await once(proxy, "listening");
  t.after(async () => {
    await proxy.closeModel();
    proxy.close();
  });

  const body = Buffer.from(JSON.stringify({ model: "claude-sonnet-4-6", messages: [{ role: "user", content: "hi" }] }));
  const requests = Array.from({ length: 10 }, () =>
    sendRaw(proxy.address().port, `/a/${token}/claude/v1/messages`, body),
  );

  // Every single one of the 10 streams must reach upstream concurrently BEFORE any finishes.
  await Promise.race([
    allArrived,
    new Promise((_, reject) => setTimeout(() => reject(new Error(`only ${heldResponses.length}/10 arrived concurrently`)), 3000)),
  ]);
  assert.equal(peakInFlight, 10);

  for (let i = 0; i < heldResponses.length; i++) {
    const out = JSON.stringify({ ok: true, idx: i });
    heldResponses[i].writeHead(200, { "content-type": "application/json", "content-length": String(out.length) });
    heldResponses[i].end(out);
  }

  const results = await Promise.all(requests);
  assert.ok(results.every((r) => r.status === 200));
  assert.equal(events.filter((e) => e.kind === "rate_limit_wait").length, 0);
});

test("upstream 429 with Retry-After arrives byte-identical with zero proxy retries and emits proxy_error status", async (t) => {
  const token = "55".repeat(32);
  let upstreamCalls = 0;
  const events = [];
  const exactProviderBody = Buffer.from(
    '{"type":"error","error":{"type":"rate_limit_error","message":"Rate limit exceeded for org"}}',
    "utf8",
  );

  const upstream = createServer((req, res) => {
    upstreamCalls += 1;
    req.resume();
    req.on("end", () => {
      res.writeHead(429, {
        "content-type": "application/json",
        "content-length": String(exactProviderBody.length),
        "retry-after": "7",
        "anthropic-request-id": "req_exact_429_passthrough",
      });
      res.end(exactProviderBody);
    });
  });
  upstream.listen(0, "127.0.0.1");
  await once(upstream, "listening");
  t.after(() => upstream.close());

  const state = makeStreamingState({
    [token]: {
      bindingId: "e".repeat(32),
      agentId: "agent-429-exact",
      sessionId: "sess-429-exact",
      runtimeId: "rt-429-exact",
      incarnation: 1,
      launchGeneration: 1,
      harness: "claude",
      accountRef: null,
    },
  });

  const proxy = createModelServer({
    state,
    upstreams: {
      "anthropic.messages": { origin: `http://127.0.0.1:${upstream.address().port}`, basePath: "" },
    },
    allowLoopbackHttpForTests: true,
    onEvent: (ev) => events.push(ev),
  });
  proxy.listen(0, "127.0.0.1");
  await once(proxy, "listening");
  t.after(async () => {
    await proxy.closeModel();
    proxy.close();
  });

  const resp = await sendRaw(
    proxy.address().port,
    `/a/${token}/claude/v1/messages`,
    Buffer.from('{"model":"claude-sonnet-4-6","messages":[{"role":"user","content":"hello"}]}'),
  );
  assert.equal(upstreamCalls, 1, "pass-through default must never retry upstream 429");
  assert.equal(resp.status, 429);
  assert.equal(resp.headers["retry-after"], "7");
  assert.equal(resp.headers["anthropic-request-id"], "req_exact_429_passthrough");
  assert.deepEqual(resp.body, exactProviderBody);

  const errEvents = events.filter((e) => e.kind === "proxy_error");
  assert.equal(errEvents.length, 1);
  assert.equal(errEvents[0].status, 429);
  assert.equal(errEvents[0].errorKind, "rate_limit");
  assert.equal(errEvents[0].retryAfterMs, 7000);
  assert.equal(events.filter((e) => e.kind === "rate_limit_wait").length, 0);
});

test("client disconnecting mid-stream cancels upstream stream and releases permit", async (t) => {
  const token = "66".repeat(32);
  let resolveUpstreamClosed;
  const upstreamClosed = new Promise((r) => { resolveUpstreamClosed = r; });

  const upstream = createServer((req, res) => {
    req.resume();
    req.on("end", () => {
      res.writeHead(200, { "content-type": "text/event-stream", "cache-control": "no-cache" });
      res.write('data: {"chunk":1}\n\n');
      res.on("close", () => resolveUpstreamClosed());
    });
  });
  upstream.listen(0, "127.0.0.1");
  await once(upstream, "listening");
  t.after(() => {
    upstream.closeAllConnections?.();
    upstream.close();
  });

  const state = makeStreamingState({
    [token]: {
      bindingId: "f".repeat(32),
      agentId: "agent-disconnect",
      sessionId: "sess-disconnect",
      runtimeId: "rt-disconnect",
      incarnation: 1,
      launchGeneration: 1,
      harness: "claude",
      accountRef: null,
    },
  });

  const proxy = createModelServer({
    state,
    upstreams: {
      "anthropic.messages": { origin: `http://127.0.0.1:${upstream.address().port}`, basePath: "" },
    },
    allowLoopbackHttpForTests: true,
  });
  proxy.listen(0, "127.0.0.1");
  await once(proxy, "listening");
  t.after(async () => {
    await proxy.closeModel();
    proxy.close();
  });

  const payload = Buffer.from('{"model":"claude-sonnet-4-6","stream":true,"messages":[{"role":"user","content":"cancel me"}]}');
  await new Promise((resolve, reject) => {
    const req = httpRequest(
      {
        hostname: "127.0.0.1",
        port: proxy.address().port,
        path: `/a/${token}/claude/v1/messages`,
        method: "POST",
        agent: false,
        headers: { "content-type": "application/json", "content-length": String(payload.length) },
      },
      (res) => {
        res.once("data", () => {
          req.destroy();
          res.destroy();
          resolve();
        });
      },
    );
    req.on("error", () => {});
    req.end(payload);
    setTimeout(() => reject(new Error("timed out waiting for first chunk")), 3000).unref();
  });

  await Promise.race([
    upstreamClosed,
    new Promise((_, reject) => setTimeout(() => reject(new Error("upstream was not canceled on client disconnect")), 3000)),
  ]);
  await new Promise((r) => setTimeout(r, 30));
  assert.deepEqual(state.released, ["agent-disconnect"]);
});

test("two-account isolation: attached account uses only that account, refreshes on 401 with log, and fails closed when unavailable (never billing another account or host)", async (t) => {
  const tokenOrgA = "77".repeat(32);
  const tokenOrgB = "88".repeat(32);
  const seenAuth = [];
  const events = [];
  const logs = [];

  const upstream = createServer((req, res) => {
    seenAuth.push(req.headers.authorization || "");
    req.resume();
    req.on("end", () => {
      if (req.headers.authorization === "Bearer tok_org_a_expired") {
        const body = JSON.stringify({ error: { message: "expired" } });
        res.writeHead(401, { "content-type": "application/json", "content-length": String(body.length) });
        res.end(body);
        return;
      }
      const ok = JSON.stringify({ ok: true, used: req.headers.authorization });
      res.writeHead(200, { "content-type": "application/json", "content-length": String(ok.length) });
      res.end(ok);
    });
  });
  upstream.listen(0, "127.0.0.1");
  await once(upstream, "listening");
  t.after(() => upstream.close());

  const state = makeStreamingState({
    [tokenOrgA]: {
      bindingId: "12".repeat(16),
      agentId: "agent-org-a",
      sessionId: "sess-org-a",
      runtimeId: "rt-org-a",
      incarnation: 1,
      launchGeneration: 1,
      harness: "claude",
      accountRef: "acc_org_a",
    },
    [tokenOrgB]: {
      bindingId: "34".repeat(16),
      agentId: "agent-org-b",
      sessionId: "sess-org-b",
      runtimeId: "rt-org-b",
      incarnation: 1,
      launchGeneration: 1,
      harness: "claude",
      accountRef: "acc_org_b",
    },
  });

  let orgAMode = "ok";
  const proxy = createModelServer({
    state,
    upstreams: {
      "anthropic.messages": { origin: `http://127.0.0.1:${upstream.address().port}`, basePath: "" },
    },
    allowLoopbackHttpForTests: true,
    proxyRequestEvaluator: async (ctx) => {
      if (ctx.agentId === "agent-org-b") {
        return {
          allow: true,
          accountRef: "acc_org_b",
          headersSet: { Authorization: "Bearer tok_org_b" },
        };
      }
      if (orgAMode === "ok") {
        return {
          allow: true,
          accountRef: "acc_org_a",
          headersSet: { Authorization: "Bearer tok_org_a_valid" },
        };
      }
      if (orgAMode === "vault_error") {
        throw new Error("vault locked: cannot open acc_org_a");
      }
      if (orgAMode === "denied") {
        return { allow: false, accountRef: "acc_org_a" };
      }
      if (orgAMode === "missing_passthrough") {
        return { allow: true, passthrough: true, accountRef: null };
      }
      if (orgAMode === "empty_no_account") {
        return { allow: true, headersSet: {} };
      }
      if (orgAMode === "no_credentials") {
        return { allow: true, accountRef: "acc_org_a", headersSet: {} };
      }
      if (orgAMode === "api_key_ok") {
        return {
          allow: true,
          accountRef: "acc_org_a",
          headersSet: { "x-api-key": "sk-ant-org-a-key" },
          headersUnset: ["authorization"],
        };
      }
      if (orgAMode === "expired_refresh_ok") {
        return {
          allow: true,
          accountRef: "acc_org_a",
          credentialRevision: ctx.forceRefreshAfter401 ? 2 : 1,
          credentialFingerprint: ctx.forceRefreshAfter401 ? "fp_fresh" : "fp_expired",
          headersSet: {
            Authorization: ctx.forceRefreshAfter401
              ? "Bearer tok_org_a_fresh"
              : "Bearer tok_org_a_expired",
          },
        };
      }
      if (orgAMode === "expired_refresh_wrong_account") {
        if (ctx.forceRefreshAfter401) {
          return {
            allow: true,
            accountRef: "acc_org_b",
            headersSet: { Authorization: "Bearer tok_org_b" },
          };
        }
        return {
          allow: true,
          accountRef: "acc_org_a",
          credentialFingerprint: "fp_expired",
          headersSet: { Authorization: "Bearer tok_org_a_expired" },
        };
      }
      if (orgAMode === "expired_refresh_passthrough") {
        if (ctx.forceRefreshAfter401) {
          return { allow: true, passthrough: true, accountRef: null, headersSet: {} };
        }
        return {
          allow: true,
          accountRef: "acc_org_a",
          credentialFingerprint: "fp_expired",
          headersSet: { Authorization: "Bearer tok_org_a_expired" },
        };
      }
      if (orgAMode === "expired_refresh_null") {
        if (ctx.forceRefreshAfter401) return null;
        return {
          allow: true,
          accountRef: "acc_org_a",
          credentialFingerprint: "fp_expired",
          headersSet: { Authorization: "Bearer tok_org_a_expired" },
        };
      }
      if (orgAMode === "expired_refresh_no_creds") {
        if (ctx.forceRefreshAfter401) {
          return { allow: true, accountRef: "acc_org_a", headersSet: {} };
        }
        return {
          allow: true,
          accountRef: "acc_org_a",
          credentialFingerprint: "fp_expired",
          headersSet: { Authorization: "Bearer tok_org_a_expired" },
        };
      }
      return null;
    },
    onEvent: (ev) => events.push(ev),
    onLog: (rec) => logs.push(rec),
  });
  proxy.listen(0, "127.0.0.1");
  await once(proxy, "listening");
  t.after(async () => {
    await proxy.closeModel();
    proxy.close();
  });

  const port = proxy.address().port;
  const reqBody = Buffer.from('{"model":"claude-sonnet-4-6","messages":[{"role":"user","content":"bill properly"}]}');
  const hostAuthHeader = { authorization: "Bearer tok_host_default_login" };

  // 1. Both accounts isolated (including x-api-key credential support).
  const rOrgA = await sendRaw(port, `/a/${tokenOrgA}/claude/v1/messages`, reqBody, { headers: hostAuthHeader });
  const rOrgB = await sendRaw(port, `/a/${tokenOrgB}/claude/v1/messages`, reqBody, { headers: hostAuthHeader });
  assert.equal(rOrgA.status, 200);
  assert.equal(rOrgB.status, 200);
  assert.deepEqual(seenAuth, ["Bearer tok_org_a_valid", "Bearer tok_org_b"]);

  orgAMode = "api_key_ok";
  const rApiKey = await sendRaw(port, `/a/${tokenOrgA}/claude/v1/messages`, reqBody, { headers: hostAuthHeader });
  assert.equal(rApiKey.status, 200);

  // 2. Attached account cannot be opened (vault error): MUST fail closed with 0 upstream calls (never uses host login or account B).
  seenAuth.length = 0;
  orgAMode = "vault_error";
  const rVaultErr = await sendRaw(port, `/a/${tokenOrgA}/claude/v1/messages`, reqBody, { headers: hostAuthHeader });
  assert.equal(rVaultErr.status, 503);
  assert.equal(seenAuth.length, 0);
  assert.ok(logs.some((l) => l.event === "proxy.request.refused" && l.agent_id === "agent-org-a" && l.account === "acc_org_a" && l.reason === "attached_account_unavailable"));

  // 3. Attached account denied: 403 fail closed, 0 upstream calls.
  orgAMode = "denied";
  const rDenied = await sendRaw(port, `/a/${tokenOrgA}/claude/v1/messages`, reqBody, { headers: hostAuthHeader });
  assert.equal(rDenied.status, 403);
  assert.equal(seenAuth.length, 0);
  assert.ok(logs.some((l) => l.event === "proxy.request.refused" && l.agent_id === "agent-org-a" && l.reason === "attached_account_denied"));

  // 4. Attached account missing (passthrough OR empty { allow: true } without accountRef) or empty credentials: 403 fail closed, 0 upstream calls.
  orgAMode = "missing_passthrough";
  assert.equal((await sendRaw(port, `/a/${tokenOrgA}/claude/v1/messages`, reqBody, { headers: hostAuthHeader })).status, 403);
  assert.equal(seenAuth.length, 0);
  assert.ok(logs.some((l) => l.event === "proxy.request.refused" && l.agent_id === "agent-org-a" && l.reason === "attached_account_missing"));

  orgAMode = "empty_no_account";
  assert.equal((await sendRaw(port, `/a/${tokenOrgA}/claude/v1/messages`, reqBody, { headers: hostAuthHeader })).status, 403);
  assert.equal(seenAuth.length, 0);

  orgAMode = "no_credentials";
  assert.equal((await sendRaw(port, `/a/${tokenOrgA}/claude/v1/messages`, reqBody, { headers: hostAuthHeader })).status, 403);
  assert.equal(seenAuth.length, 0);
  assert.ok(logs.some((l) => l.event === "proxy.request.refused" && l.agent_id === "agent-org-a" && l.reason === "attached_account_no_credentials"));

  // 5. Attached account token expires -> single reactive 401 refresh succeeds and is logged.
  orgAMode = "expired_refresh_ok";
  const rRefreshed = await sendRaw(port, `/a/${tokenOrgA}/claude/v1/messages`, reqBody, { headers: hostAuthHeader });
  assert.equal(rRefreshed.status, 200);
  assert.deepEqual(seenAuth, ["Bearer tok_org_a_expired", "Bearer tok_org_a_fresh"]);
  assert.equal(events.filter((e) => e.kind === "credential_retry_after_401" && e.accountRef === "acc_org_a").length, 1);
  assert.ok(logs.some((l) => l.event === "proxy.credential.retry_after_401" && l.agent_id === "agent-org-a" && l.account === "acc_org_a"));

  // 6. Mid-401 refresh returning wrong account, passthrough, null, or empty credentials MUST fail closed with zero retry sent upstream.
  for (const [modeName, expectedReason] of [
    ["expired_refresh_wrong_account", "attached_account_mismatch_after_401"],
    ["expired_refresh_passthrough", "attached_account_missing_after_401"],
    ["expired_refresh_null", "attached_account_refresh_unverified"],
    ["expired_refresh_no_creds", "attached_account_no_credentials_after_401"],
  ]) {
    seenAuth.length = 0;
    orgAMode = modeName;
    const rBad = await sendRaw(port, `/a/${tokenOrgA}/claude/v1/messages`, reqBody, { headers: hostAuthHeader });
    assert.notEqual(rBad.status, 200, `${modeName} must not succeed`);
    assert.deepEqual(seenAuth, ["Bearer tok_org_a_expired"], `${modeName} must not send retry upstream`);
    assert.ok(logs.some((l) => l.event === "proxy.request.refused" && l.reason === expectedReason), `expected refusal reason ${expectedReason}`);
  }
});

test("live-attached account fails closed on later evaluator error until explicitly detached", async (t) => {
  const token = "aa".repeat(32);
  const seenAuth = [];
  const logs = [];

  const upstream = createServer((req, res) => {
    seenAuth.push(req.headers.authorization || "");
    req.resume();
    req.on("end", () => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end('{"ok":true}');
    });
  });
  upstream.listen(0, "127.0.0.1");
  await once(upstream, "listening");
  t.after(() => upstream.close());

  const state = makeStreamingState({
    [token]: {
      bindingId: "78".repeat(16),
      agentId: "agent-live-attach",
      sessionId: "sess-live-attach",
      runtimeId: "rt-live-attach",
      incarnation: 1,
      launchGeneration: 1,
      harness: "claude",
      accountRef: null,
    },
  });

  let mode = "attached";
  const proxy = createModelServer({
    state,
    upstreams: {
      "anthropic.messages": { origin: `http://127.0.0.1:${upstream.address().port}`, basePath: "" },
    },
    allowLoopbackHttpForTests: true,
    proxyRequestEvaluator: async () => {
      if (mode === "attached") {
        return { allow: true, accountRef: "acc_live_a", headersSet: { Authorization: "Bearer tok_live_a" } };
      }
      if (mode === "ipc_error") {
        throw new Error("vault locked after live attach");
      }
      if (mode === "empty_no_passthrough") {
        return { allow: true, headersSet: {} };
      }
      if (mode === "explicit_detach") {
        return { allow: true, passthrough: true, accountRef: null, headersSet: {} };
      }
      throw new Error("unexpected");
    },
    onLog: (rec) => logs.push(rec),
  });
  proxy.listen(0, "127.0.0.1");
  await once(proxy, "listening");
  t.after(async () => {
    await proxy.closeModel();
    proxy.close();
  });

  const port = proxy.address().port;
  const reqBody = Buffer.from('{"model":"claude-sonnet-4-6","messages":[{"role":"user","content":"live attach"}]}');
  const hostHeaders = { authorization: "Bearer tok_host_default" };

  // 1. Live-attached account succeeds with its own token.
  assert.equal((await sendRaw(port, `/a/${token}/claude/v1/messages`, reqBody, { headers: hostHeaders })).status, 200);
  assert.deepEqual(seenAuth, ["Bearer tok_live_a"]);

  // 2. Evaluator throws after live attach: MUST fail closed (never leak host token!).
  seenAuth.length = 0;
  mode = "ipc_error";
  assert.equal((await sendRaw(port, `/a/${token}/claude/v1/messages`, reqBody, { headers: hostHeaders })).status, 503);
  assert.equal(seenAuth.length, 0);
  assert.ok(logs.some((l) => l.event === "proxy.request.refused" && l.account === "acc_live_a" && l.reason === "attached_account_unavailable"));

  // 3. Empty { allow: true } without explicit passthrough: MUST fail closed.
  mode = "empty_no_passthrough";
  assert.equal((await sendRaw(port, `/a/${token}/claude/v1/messages`, reqBody, { headers: hostHeaders })).status, 403);
  assert.equal(seenAuth.length, 0);

  // 4. Explicit detach (`allow: true, passthrough: true, accountRef: null`) clears live attachment and passes host token through.
  mode = "explicit_detach";
  assert.equal((await sendRaw(port, `/a/${token}/claude/v1/messages`, reqBody, { headers: hostHeaders })).status, 200);
  assert.deepEqual(seenAuth, ["Bearer tok_host_default"]);

  // 5. After explicit detach, evaluator IPC error passes through untouched again.
  seenAuth.length = 0;
  mode = "ipc_error";
  assert.equal((await sendRaw(port, `/a/${token}/claude/v1/messages`, reqBody, { headers: hostHeaders })).status, 200);
  assert.deepEqual(seenAuth, ["Bearer tok_host_default"]);
});

test("multi-harness two-account isolation plus unattached passthrough across Codex and Antigravity", async (t) => {
  const tokCodexA = "b1".repeat(32);
  const tokCodexB = "b2".repeat(32);
  const tokCodexFree = "b3".repeat(32);
  const tokAgyA = "c1".repeat(32);
  const tokAgyB = "c2".repeat(32);
  const tokAgyFree = "c3".repeat(32);

  const seenCodex = [];
  const seenAgy = [];
  const logs = [];

  const codexUpstream = createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      seenCodex.push({
        url: req.url,
        auth: req.headers.authorization || "",
        accountHeader: req.headers["chatgpt-account-id"] || "",
        body: Buffer.concat(chunks),
      });
      res.writeHead(200, { "content-type": "application/json" });
      res.end('{"id":"resp_codex"}');
    });
  });
  codexUpstream.listen(0, "127.0.0.1");
  await once(codexUpstream, "listening");
  t.after(() => codexUpstream.close());

  const agyUpstream = createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const raw = Buffer.concat(chunks);
      seenAgy.push({
        url: req.url,
        auth: req.headers.authorization || "",
        raw,
        json: JSON.parse(raw.toString("utf8")),
      });
      res.writeHead(200, { "content-type": "application/json" });
      res.end('{"response":{"candidates":[]}}');
    });
  });
  agyUpstream.listen(0, "127.0.0.1");
  await once(agyUpstream, "listening");
  t.after(() => agyUpstream.close());

  const codexOrigin = `http://127.0.0.1:${codexUpstream.address().port}`;
  const agyOrigin = `http://127.0.0.1:${agyUpstream.address().port}`;

  const state = makeStreamingState({
    [tokCodexA]: { bindingId: "d1".repeat(16), agentId: "codex-a", sessionId: "s-ca", runtimeId: "r-ca", incarnation: 1, launchGeneration: 1, harness: "codex", accountRef: "acc_codex_a" },
    [tokCodexB]: { bindingId: "d2".repeat(16), agentId: "codex-b", sessionId: "s-cb", runtimeId: "r-cb", incarnation: 1, launchGeneration: 1, harness: "codex", accountRef: "acc_codex_b" },
    [tokCodexFree]: { bindingId: "d3".repeat(16), agentId: "codex-free", sessionId: "s-cf", runtimeId: "r-cf", incarnation: 1, launchGeneration: 1, harness: "codex", accountRef: null },
    [tokAgyA]: { bindingId: "e1".repeat(16), agentId: "agy-a", sessionId: "s-aa", runtimeId: "r-aa", incarnation: 1, launchGeneration: 1, harness: "agy", accountRef: "acc_agy_a" },
    [tokAgyB]: { bindingId: "e2".repeat(16), agentId: "agy-b", sessionId: "s-ab", runtimeId: "r-ab", incarnation: 1, launchGeneration: 1, harness: "agy", accountRef: "acc_agy_b" },
    [tokAgyFree]: { bindingId: "e3".repeat(16), agentId: "agy-free", sessionId: "s-af", runtimeId: "r-af", incarnation: 1, launchGeneration: 1, harness: "agy", accountRef: null },
  });

  let failCodexA = false;
  let failAgyA = false;
  const proxy = createModelServer({
    state,
    upstreams: {
      "openai.responses": { origin: codexOrigin, basePath: "/v1" },
      "google.cloudcode": { origin: agyOrigin, basePath: "" },
    },
    allowLoopbackHttpForTests: true,
    proxyRequestEvaluator: async (ctx) => {
      if (ctx.agentId === "codex-a") {
        if (failCodexA) throw new Error("vault locked for acc_codex_a");
        return {
          allow: true,
          accountRef: "acc_codex_a",
          upstreamOverride: `${codexOrigin}/backend-api/codex`,
          headersSet: { Authorization: "Bearer tok_codex_a", "ChatGPT-Account-ID": "org_codex_a" },
        };
      }
      if (ctx.agentId === "codex-b") {
        return {
          allow: true,
          accountRef: "acc_codex_b",
          headersSet: { Authorization: "Bearer tok_codex_b", "ChatGPT-Account-ID": "org_codex_b" },
        };
      }
      if (ctx.agentId === "codex-free") {
        return { allow: true, passthrough: true, accountRef: null, headersSet: {} };
      }
      if (ctx.agentId === "agy-a") {
        if (failAgyA) throw new Error("vault locked for acc_agy_a");
        return {
          allow: true,
          accountRef: "acc_agy_a",
          projectId: "proj-agy-a",
          headersSet: { Authorization: "Bearer ya29.agy_a" },
        };
      }
      if (ctx.agentId === "agy-b") {
        return {
          allow: true,
          accountRef: "acc_agy_b",
          projectId: "proj-agy-b",
          headersSet: { Authorization: "Bearer ya29.agy_b" },
        };
      }
      return { allow: true, passthrough: true, accountRef: null, headersSet: {} };
    },
    onLog: (rec) => logs.push(rec),
  });
  proxy.listen(0, "127.0.0.1");
  await once(proxy, "listening");
  t.after(async () => {
    await proxy.closeModel();
    proxy.close();
  });

  const port = proxy.address().port;
  const codexBody = Buffer.from('{"model":"gpt-5.4","input":"hello"}');
  const agyBody = Buffer.from('{"project":"proj-host-orig","request":{"contents":[{"role":"user","parts":[{"text":"hi"}]}]}}');

  // Codex: two attached accounts isolated + unattached agent passes through byte-for-byte.
  assert.equal((await sendRaw(port, `/a/${tokCodexA}/codex/v1/responses`, codexBody, { headers: { authorization: "Bearer host_codex" } })).status, 200);
  assert.equal((await sendRaw(port, `/a/${tokCodexB}/codex/v1/responses`, codexBody, { headers: { authorization: "Bearer host_codex" } })).status, 200);
  assert.equal((await sendRaw(port, `/a/${tokCodexFree}/codex/v1/responses`, codexBody, { headers: { authorization: "Bearer host_codex_free" } })).status, 200);
  assert.equal(seenCodex.length, 3);
  assert.equal(seenCodex[0].url, "/backend-api/codex/responses");
  assert.equal(seenCodex[0].auth, "Bearer tok_codex_a");
  assert.equal(seenCodex[0].accountHeader, "org_codex_a");
  assert.equal(seenCodex[1].auth, "Bearer tok_codex_b");
  assert.equal(seenCodex[1].accountHeader, "org_codex_b");
  assert.equal(seenCodex[2].auth, "Bearer host_codex_free");
  assert.deepEqual(seenCodex[2].body, codexBody);

  // Codex attached account vault error -> 503 fail closed, 0 upstream calls.
  seenCodex.length = 0;
  failCodexA = true;
  assert.equal((await sendRaw(port, `/a/${tokCodexA}/codex/v1/responses`, codexBody, { headers: { authorization: "Bearer host_codex" } })).status, 503);
  assert.equal(seenCodex.length, 0);

  // Antigravity: two vault-backed accounts swap Authorization + project cleanly; unattached keeps exact bytes & project.
  assert.equal((await sendRaw(port, `/a/${tokAgyA}/antigravity/v1internal:generateContent`, agyBody, { headers: { authorization: "Bearer host_agy" } })).status, 200);
  assert.equal((await sendRaw(port, `/a/${tokAgyB}/antigravity/v1internal:generateContent`, agyBody, { headers: { authorization: "Bearer host_agy" } })).status, 200);
  assert.equal((await sendRaw(port, `/a/${tokAgyFree}/antigravity/v1internal:generateContent`, agyBody, { headers: { authorization: "Bearer host_agy_free" } })).status, 200);
  assert.equal(seenAgy.length, 3);
  assert.equal(seenAgy[0].auth, "Bearer ya29.agy_a");
  assert.equal(seenAgy[0].json.project, "proj-agy-a");
  assert.equal(seenAgy[1].auth, "Bearer ya29.agy_b");
  assert.equal(seenAgy[1].json.project, "proj-agy-b");
  assert.equal(seenAgy[2].auth, "Bearer host_agy_free");
  assert.deepEqual(seenAgy[2].raw, agyBody);

  // Antigravity attached account vault error -> 503 fail closed, 0 upstream calls.
  seenAgy.length = 0;
  failAgyA = true;
  assert.equal((await sendRaw(port, `/a/${tokAgyA}/antigravity/v1internal:generateContent`, agyBody, { headers: { authorization: "Bearer host_agy" } })).status, 503);
  assert.equal(seenAgy.length, 0);
  assert.ok(logs.some((l) => l.event === "proxy.request.refused" && l.agent_id === "agy-a" && l.account === "acc_agy_a" && l.reason === "attached_account_unavailable"));
});

test("unattached agent passes through byte-for-byte even when daemon permit evaluator errors", async (t) => {
  const token = "99".repeat(32);
  const seen = [];
  const logs = [];
  const exactBody = Buffer.from('{"model":"claude-sonnet-4-6","custom_vendor":{"keep":true},"messages":[{"role":"user","content":"untouched"}]}');

  const upstream = createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      seen.push({
        auth: req.headers.authorization || "",
        body: Buffer.concat(chunks),
      });
      res.writeHead(200, { "content-type": "application/json" });
      res.end('{"ok":true}');
    });
  });
  upstream.listen(0, "127.0.0.1");
  await once(upstream, "listening");
  t.after(() => upstream.close());

  const state = makeStreamingState({
    [token]: {
      bindingId: "56".repeat(16),
      agentId: "agent-unattached",
      sessionId: "sess-unattached",
      runtimeId: "rt-unattached",
      incarnation: 1,
      launchGeneration: 1,
      harness: "claude",
      accountRef: null,
    },
  });

  const proxy = createModelServer({
    state,
    upstreams: {
      "anthropic.messages": { origin: `http://127.0.0.1:${upstream.address().port}`, basePath: "" },
    },
    allowLoopbackHttpForTests: true,
    proxyRequestEvaluator: async () => {
      throw new Error("daemon IPC socket unavailable");
    },
    onLog: (rec) => logs.push(rec),
  });
  proxy.listen(0, "127.0.0.1");
  await once(proxy, "listening");
  t.after(async () => {
    await proxy.closeModel();
    proxy.close();
  });

  const resp = await sendRaw(proxy.address().port, `/a/${token}/claude/v1/messages`, exactBody, {
    headers: { authorization: "Bearer host-own-login" },
  });
  assert.equal(resp.status, 200);
  assert.equal(seen.length, 1);
  assert.equal(seen[0].auth, "Bearer host-own-login");
  assert.deepEqual(seen[0].body, exactBody);
  assert.ok(logs.some((l) => l.event === "proxy.permit.passthrough_on_error" && l.agent_id === "agent-unattached"));
});

test("resolveRateLimitConfig defaults to disabled (pass-through) and honors explicit opt-in via config or env", () => {
  const def = resolveRateLimitConfig({ configRateLimit: null, env: {} });
  assert.equal(def.enabled, false);

  const byConfig = resolveRateLimitConfig({ configRateLimit: { enabled: true }, env: {} });
  assert.equal(byConfig.enabled, true);
  assert.equal(byConfig.maxConcurrencyByProvider.anthropic, 6);
  assert.equal(byConfig.maxConcurrencyByProvider.openai, 6);
  assert.equal(byConfig.maxConcurrencyByProvider.google, 4);

  const byEnv = resolveRateLimitConfig({ configRateLimit: null, env: { NEXUS_PROXY_RATE_LIMIT_ENABLED: "1" } });
  assert.equal(byEnv.enabled, true);

  const envDisablesConfig = resolveRateLimitConfig({
    configRateLimit: { enabled: true },
    env: { NEXUS_PROXY_RATE_LIMIT_ENABLED: "0" },
  });
  assert.equal(envDisablesConfig.enabled, false);
});
