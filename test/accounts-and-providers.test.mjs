/**
 * Stability scenarios (nexus-proxy layer — Accounts & Providers):
 * - A1: Login expires mid-turn: reactive 401 refresh succeeds once; permanent/revoked refresh
 *       fails cleanly without looping and emits proxy_error(401, auth).
 * - A2: Quota exhausted, transient provider 429 (rate_limit_wait + retry recovery), and
 *       provider outage (503 / connection refused): clear status events, never hangs.
 * - A3: Two accounts on one machine: concurrent routes carry isolated credentials, projects,
 *       rate-limit cooldowns, and telemetry with zero cross-account bleed.
 * - A4: Usage and quota events strictly attributed to the account actually used, including
 *       across a mid-session live account switch.
 */

import test from "node:test";
import assert from "node:assert/strict";
import { createServer, request as httpRequest } from "node:http";
import { once } from "node:events";

import { createModelServer } from "./model-server.mjs";
import { createAccountRateLimitCoordinator } from "../src/rate-limit.mjs";
import { createQuotaObserver } from "../src/quota-signals.mjs";

const TOKEN_A = "a".repeat(64);
const TOKEN_B = "b".repeat(64);

function makeMultiRouteState(routes) {
  return {
    async admitModelRequest(token, _bodyHash, { expectedHarness }) {
      const binding = routes[token];
      assert.ok(binding, `unexpected route token ${token}`);
      assert.equal(binding.harness, expectedHarness);
      const controller = new AbortController();
      return {
        binding,
        signal: controller.signal,
        claim() {
          return { binding };
        },
        release() {},
      };
    },
  };
}

function postJson(port, path, body, headers = {}) {
  return new Promise((resolve, reject) => {
    const buf = Buffer.from(JSON.stringify(body), "utf8");
    const req = httpRequest(
      {
        hostname: "127.0.0.1",
        port,
        path,
        method: "POST",
        agent: false,
        headers: {
          "content-type": "application/json",
          "content-length": String(buf.length),
          ...headers,
        },
      },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () =>
          resolve({
            status: res.statusCode,
            headers: res.headers,
            body: Buffer.concat(chunks).toString("utf8"),
          }),
        );
      },
    );
    req.on("error", reject);
    req.end(buf);
  });
}

test("mid-turn 401 refresh succeeds once; revoked refresh fails cleanly without looping and emits proxy_error(401, auth)", async (t) => {
  const seenAuth = [];
  const evalReqs = [];
  const events = [];

  const upstream = createServer((req, res) => {
    seenAuth.push(req.headers.authorization || "");
    req.resume();
    req.on("end", () => {
      if (req.headers.authorization === "Bearer ya29.refreshed_ok") {
        const ok = JSON.stringify({
          response: {
            modelVersion: "gemini-4-neon",
            usageMetadata: { promptTokenCount: 25, candidatesTokenCount: 10 },
            candidates: [{ content: { parts: [{ text: "ok" }] } }],
          },
        });
        res.writeHead(200, { "content-type": "application/json", "content-length": String(Buffer.byteLength(ok)) });
        res.end(ok);
        return;
      }
      const unauth = JSON.stringify({ error: { code: 401, message: "UNAUTHENTICATED" } });
      res.writeHead(401, { "content-type": "application/json", "content-length": String(Buffer.byteLength(unauth)) });
      res.end(unauth);
    });
  });
  upstream.listen(0, "127.0.0.1");
  await once(upstream, "listening");
  t.after(() => upstream.close());

  let mode = "refreshable";
  const server = createModelServer({
    state: makeMultiRouteState({
      [TOKEN_A]: {
        bindingId: "1".repeat(32),
        agentId: "agt_a1",
        sessionId: "s_a1",
        harness: "agy",
        accountRef: "acc_work",
      },
    }),
    upstreams: {
      "google.cloudcode": { origin: `http://127.0.0.1:${upstream.address().port}`, basePath: "" },
    },
    allowLoopbackHttpForTests: true,
    proxyRequestEvaluator: async (req) => {
      evalReqs.push({ forceRefreshAfter401: Boolean(req.forceRefreshAfter401) });
      if (mode === "refreshable") {
        const tok = req.forceRefreshAfter401 ? "ya29.refreshed_ok" : "ya29.expired_1";
        return {
          allow: true,
          accountRef: "acc_work",
          loginHandle: "work@example.com",
          projectId: "proj-work",
          credentialRevision: req.forceRefreshAfter401 ? 2 : 1,
          credentialFingerprint: req.forceRefreshAfter401 ? "fp_2" : "fp_1",
          headersSet: { Authorization: `Bearer ${tok}` },
          headersUnset: [],
        };
      }
      // Permanent revocation: initial token is expired and forced refresh is denied/revoked.
      if (req.forceRefreshAfter401) {
        return {
          allow: false,
          accountRef: "acc_work",
          loginHandle: "work@example.com",
          refreshFailureKind: "invalid_grant",
          reason: "OAuth refresh token revoked",
        };
      }
      return {
        allow: true,
        accountRef: "acc_work",
        loginHandle: "work@example.com",
        projectId: "proj-work",
        credentialRevision: 1,
        credentialFingerprint: "fp_revoked",
        headersSet: { Authorization: "Bearer ya29.revoked" },
        headersUnset: [],
      };
    },
    onEvent: (ev) => events.push(ev),
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => server.close());

  // 1. Refreshable mid-turn 401 -> retries ONCE with refreshed token and succeeds.
  const refreshResponse = await postJson(
    server.address().port,
    `/a/${TOKEN_A}/antigravity/v1internal:generateContent`,
    { project: "proj-old", request: {} },
  );
  assert.equal(refreshResponse.status, 200);
  assert.deepEqual(seenAuth, ["Bearer ya29.expired_1", "Bearer ya29.refreshed_ok"]);
  assert.equal(events.filter((e) => e.kind === "credential_retry_after_401").length, 1);

  // 2. Permanently revoked token -> tries refresh once, gets allow:false, does NOT loop, emits proxy_error(401, auth).
  mode = "revoked";
  const revokedResponse = await postJson(
    server.address().port,
    `/a/${TOKEN_A}/antigravity/v1internal:generateContent`,
    { project: "proj-old", request: {} },
  );
  assert.equal(revokedResponse.status, 503);
  assert.equal(evalReqs.length, 4); // 2 for refreshable + 2 (initial + 1 refresh) for revoked, zero infinite loop.
  const authErrors = events.filter((e) => e.kind === "proxy_error" && e.status === 401 && e.errorKind === "auth");
  assert.equal(authErrors.length, 1);
  assert.equal(authErrors[0].accountRef, "acc_work");
  assert.equal(authErrors[0].accountLoginHandle, "work@example.com");
});

test("quota exhausted, transient 429 retry recovery, and 503/connection-refused outage emit clear status events", async (t) => {
  const events = [];
  let behavior = "transient_429";
  let transientAttempts = 0;

  const upstream = createServer((req, res) => {
    req.resume();
    req.on("end", () => {
      if (behavior === "transient_429") {
        transientAttempts += 1;
        if (transientAttempts === 1) {
          const body = JSON.stringify({ error: { type: "rate_limit_error", message: "try again shortly" } });
          res.writeHead(429, {
            "content-type": "application/json",
            "retry-after": "0.05",
            "content-length": String(Buffer.byteLength(body)),
          });
          res.end(body);
          return;
        }
        const ok = JSON.stringify({
          id: "msg_recovered",
          type: "message",
          content: [{ type: "text", text: "recovered" }],
          usage: { input_tokens: 12, output_tokens: 8 },
        });
        res.writeHead(200, { "content-type": "application/json", "content-length": String(Buffer.byteLength(ok)) });
        res.end(ok);
        return;
      }
      if (behavior === "quota_exhausted") {
        const body = JSON.stringify({
          error: {
            code: 429,
            status: "RESOURCE_EXHAUSTED",
            message: "Quota exceeded for quota metric; reset in 3600s",
          },
        });
        res.writeHead(429, {
          "content-type": "application/json",
          "retry-after": "3600",
          "anthropic-ratelimit-unified-5h-utilization": "1.0",
          "anthropic-ratelimit-unified-5h-status": "rejected",
          "content-length": String(Buffer.byteLength(body)),
        });
        res.end(body);
        return;
      }
      if (behavior === "outage_503") {
        const body = JSON.stringify({ error: { message: "Service Unavailable" } });
        res.writeHead(503, { "content-type": "application/json", "content-length": String(Buffer.byteLength(body)) });
        res.end(body);
      }
    });
  });
  upstream.listen(0, "127.0.0.1");
  await once(upstream, "listening");
  t.after(() => upstream.close());

  const rateLimit = createAccountRateLimitCoordinator({
    maxRetries: 2,
    maxWaitMs: 500,
    transientBackoffBaseMs: 25,
    minSpacingMs: 0,
    randomIntFn: () => 0,
  });

  const server = createModelServer({
    state: makeMultiRouteState({
      [TOKEN_A]: {
        bindingId: "1".repeat(32),
        agentId: "agt_a2",
        sessionId: "s_a2",
        harness: "claude",
        accountRef: "acc_claude",
      },
      [TOKEN_B]: {
        bindingId: "2".repeat(32),
        agentId: "agt_a2_outage",
        sessionId: "s_a2_outage",
        harness: "claude",
        accountRef: "acc_claude_outage",
      },
    }),
    upstreams: {
      "anthropic.messages": { origin: `http://127.0.0.1:${upstream.address().port}`, basePath: "" },
    },
    allowLoopbackHttpForTests: true,
    rateLimit,
    quotaObserver: createQuotaObserver(),
    onEvent: (ev) => events.push(ev),
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => server.close());

  // 1. Transient 429 -> emits rate_limit_wait, retries automatically, completes with 200 + usage_observed.
  behavior = "transient_429";
  const r429 = await postJson(server.address().port, `/a/${TOKEN_A}/claude/v1/messages`, {
    model: "claude-sonnet-4-6",
    messages: [{ role: "user", content: "hi" }],
  });
  assert.equal(r429.status, 200);
  assert.equal(transientAttempts, 2);
  assert.ok(events.some((e) => e.kind === "rate_limit_wait"), "transient 429 must emit rate_limit_wait");
  assert.ok(events.some((e) => e.kind === "usage_observed"), "recovered 429 must emit usage_observed");

  // 2. Hard quota exhaustion (Retry-After 3600s > maxRetryIntervalMs) -> fails fast with clear 429 + proxy_error.
  events.length = 0;
  behavior = "quota_exhausted";
  const rQuota = await postJson(server.address().port, `/a/${TOKEN_A}/claude/v1/messages`, {
    model: "claude-sonnet-4-6",
    messages: [{ role: "user", content: "hi" }],
  });
  assert.equal(rQuota.status, 429);
  const quotaErr = events.find((e) => e.kind === "proxy_error" && e.status === 429);
  assert.ok(quotaErr, "quota exhaustion must emit proxy_error(429)");
  assert.equal(quotaErr.errorKind, "rate_limit");

  // 3. Provider 503 outage (on clean sibling account so step 2's 3600s cooldown doesn't short-circuit it).
  events.length = 0;
  behavior = "outage_503";
  const r503 = await postJson(server.address().port, `/a/${TOKEN_B}/claude/v1/messages`, {
    model: "claude-sonnet-4-6",
    messages: [{ role: "user", content: "hi" }],
  });
  assert.equal(r503.status, 503);
  const outageErr = events.find((e) => e.kind === "proxy_error" && e.status === 503);
  assert.ok(outageErr, "503 outage must emit proxy_error(503)");

  // 4. Connection-refused outage (dead upstream port) -> fails cleanly with 503 + proxy_error(network).
  const deadPort = upstream.address().port;
  await new Promise((resolve) => upstream.close(resolve));
  // Clear TOKEN_B's 503 cooldown from step 3 so step 4 exercises a real TCP ECONNREFUSED attempt.
  rateLimit.recordSuccess("account:anthropic:acc_claude_outage", "claude-sonnet-4-6");
  events.length = 0;
  const rNet = await postJson(server.address().port, `/a/${TOKEN_B}/claude/v1/messages`, {
    model: "claude-sonnet-4-6",
    messages: [{ role: "user", content: "hi" }],
  });
  assert.equal(rNet.status, 503);
  const netErr = events.find((e) => e.kind === "proxy_error" && e.errorKind === "network");
  assert.ok(netErr, "connection-refused outage must emit proxy_error(network)");
  assert.equal(netErr.retriesExhausted, true);
  assert.equal(netErr.midStream, false);
  assert.ok(deadPort > 0);
});

test("two accounts on one machine have zero credential/cooldown/telemetry bleed and strict attribution across live swap", async (t) => {
  const seenRequests = [];
  const events = [];

  const upstream = createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const body = JSON.parse(Buffer.concat(chunks).toString("utf8"));
      const auth = req.headers.authorization || "";
      seenRequests.push({ tag: body.tag, auth, project: body.project });

      // Simulate Account A hitting 429 rate-limit while Account B stays completely healthy!
      if (body.tag === "acctA_rate_limited") {
        const err = JSON.stringify({ error: { code: 429, status: "RESOURCE_EXHAUSTED", message: "Quota exhausted" } });
        res.writeHead(429, {
          "content-type": "application/json",
          "retry-after": "120",
          "content-length": String(Buffer.byteLength(err)),
        });
        res.end(err);
        return;
      }

      const ok = JSON.stringify({
        response: {
          modelVersion: "gemini-4-neon",
          usageMetadata: { promptTokenCount: body.tokens || 10, candidatesTokenCount: 5 },
          candidates: [{ content: { parts: [{ text: "ok" }] } }],
        },
      });
      res.writeHead(200, { "content-type": "application/json", "content-length": String(Buffer.byteLength(ok)) });
      res.end(ok);
    });
  });
  upstream.listen(0, "127.0.0.1");
  await once(upstream, "listening");
  t.after(() => upstream.close());

  let routeASwappedToWork = false;
  const rateLimit = createAccountRateLimitCoordinator({
    maxRetries: 1,
    maxWaitMs: 200,
    transientBackoffBaseMs: 25,
    minSpacingMs: 0,
    randomIntFn: () => 0,
  });

  const server = createModelServer({
    state: makeMultiRouteState({
      [TOKEN_A]: {
        bindingId: "1".repeat(32),
        agentId: "agt_personal",
        sessionId: "s_personal",
        harness: "agy",
        accountRef: "acc_personal",
      },
      [TOKEN_B]: {
        bindingId: "2".repeat(32),
        agentId: "agt_work",
        sessionId: "s_work",
        harness: "agy",
        accountRef: "acc_work",
      },
    }),
    upstreams: {
      "google.cloudcode": { origin: `http://127.0.0.1:${upstream.address().port}`, basePath: "" },
    },
    allowLoopbackHttpForTests: true,
    rateLimit,
    proxyRequestEvaluator: async (req) => {
      if (req.agentId === "agt_work" || (req.agentId === "agt_personal" && routeASwappedToWork)) {
        return {
          allow: true,
          accountRef: "acc_work",
          loginHandle: "work@example.com",
          projectId: "proj-work-secret",
          credentialRevision: 10,
          credentialFingerprint: "fp_work",
          headersSet: { Authorization: "Bearer ya29.SECRET_WORK_TOKEN" },
          headersUnset: [],
        };
      }
      return {
        allow: true,
        accountRef: "acc_personal",
        loginHandle: "personal@example.com",
        projectId: "proj-personal-secret",
        credentialRevision: 1,
        credentialFingerprint: "fp_personal",
        headersSet: { Authorization: "Bearer ya29.SECRET_PERSONAL_TOKEN" },
        headersUnset: [],
      };
    },
    onEvent: (ev) => events.push(ev),
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => server.close());
  const port = server.address().port;

  // 1. Concurrent requests from Account A and Account B on one proxy -> strictly isolated credentials & projects.
  const [resA, resB] = await Promise.all([
    postJson(port, `/a/${TOKEN_A}/antigravity/v1internal:generateContent`, {
      tag: "concurrent_A",
      project: "placeholder",
      tokens: 111,
      request: {},
    }),
    postJson(port, `/a/${TOKEN_B}/antigravity/v1internal:generateContent`, {
      tag: "concurrent_B",
      project: "placeholder",
      tokens: 222,
      request: {},
    }),
  ]);
  assert.equal(resA.status, 200);
  assert.equal(resB.status, 200);

  const reqA = seenRequests.find((r) => r.tag === "concurrent_A");
  const reqB = seenRequests.find((r) => r.tag === "concurrent_B");
  assert.deepEqual(reqA, { tag: "concurrent_A", auth: "Bearer ya29.SECRET_PERSONAL_TOKEN", project: "proj-personal-secret" });
  assert.deepEqual(reqB, { tag: "concurrent_B", auth: "Bearer ya29.SECRET_WORK_TOKEN", project: "proj-work-secret" });

  // 2. Account A hits a 120s cooldown; Account B MUST remain unaffected and immediately succeed.
  const resALimited = await postJson(port, `/a/${TOKEN_A}/antigravity/v1internal:generateContent`, {
    tag: "acctA_rate_limited",
    project: "placeholder",
    request: {},
  });
  assert.equal(resALimited.status, 429);

  const t0 = Date.now();
  const resBHealthy = await postJson(port, `/a/${TOKEN_B}/antigravity/v1internal:generateContent`, {
    tag: "acctB_unaffected",
    project: "placeholder",
    tokens: 333,
    request: {},
  });
  assert.equal(resBHealthy.status, 200);
  assert.ok(Date.now() - t0 < 2000, "Account A cooldown must never throttle Account B");

  // 3. Live swap Route A (originally bound to acc_personal) onto acc_work -> usage attributed to acc_work!
  routeASwappedToWork = true;
  const resASwapped = await postJson(port, `/a/${TOKEN_A}/antigravity/v1internal:generateContent`, {
    tag: "routeA_swapped_to_work",
    project: "placeholder",
    tokens: 444,
    request: {},
  });
  assert.equal(resASwapped.status, 200);

  const usageEvents = events.filter((e) => e.kind === "usage_observed");
  const byTokens = Object.fromEntries(usageEvents.map((e) => [e.inputTokens, e]));
  assert.equal(byTokens[111].accountRef, "acc_personal");
  assert.equal(byTokens[111].accountLoginHandle, "personal@example.com");
  assert.equal(byTokens[222].accountRef, "acc_work");
  assert.equal(byTokens[222].accountLoginHandle, "work@example.com");
  assert.equal(byTokens[333].accountRef, "acc_work");
  assert.equal(byTokens[333].accountLoginHandle, "work@example.com");
  assert.equal(
    byTokens[444].accountRef,
    "acc_work",
    "swapped route must attribute usage to acc_work (actually used), never original acc_personal",
  );
  assert.equal(byTokens[444].accountLoginHandle, "work@example.com");
});

test("pre-byte OpenAI connection error and 5xx retry with backoff, while mid-stream drops NEVER retry and emit proxy_error", async (t) => {
  let mode = "prebyte_conn_then_ok";
  let attempts = 0;
  const events = [];

  const upstream = createServer((req, res) => {
    attempts += 1;
    if (mode === "prebyte_conn_then_ok") {
      if (attempts <= 2) {
        req.socket.destroy();
        return;
      }
      req.resume();
      req.on("end", () => {
        const body = JSON.stringify({
          id: "resp_ok_conn",
          model: "gpt-5.4",
          usage: { input_tokens: 40, output_tokens: 12 },
          output: [{ type: "message", content: [{ type: "output_text", text: "recovered" }] }],
        });
        res.writeHead(200, { "content-type": "application/json", "content-length": String(Buffer.byteLength(body)) });
        res.end(body);
      });
      return;
    }
    if (mode === "prebyte_5xx_then_ok") {
      req.resume();
      req.on("end", () => {
        if (attempts === 1) {
          const err = JSON.stringify({ error: { message: "Bad Gateway" } });
          res.writeHead(502, { "content-type": "application/json", "content-length": String(Buffer.byteLength(err)) });
          res.end(err);
          return;
        }
        if (attempts === 2) {
          const err = JSON.stringify({ error: { message: "Gateway Timeout" } });
          res.writeHead(504, { "content-type": "application/json", "content-length": String(Buffer.byteLength(err)) });
          res.end(err);
          return;
        }
        const ok = JSON.stringify({
          id: "resp_ok_5xx",
          model: "gpt-5.4",
          usage: { input_tokens: 55, output_tokens: 18 },
        });
        res.writeHead(200, { "content-type": "application/json", "content-length": String(Buffer.byteLength(ok)) });
        res.end(ok);
      });
      return;
    }
    if (mode === "midstream_drop") {
      req.resume();
      req.on("end", () => {
        res.writeHead(200, { "content-type": "text/event-stream", "cache-control": "no-cache" });
        res.write('data: {"type":"response.output_text.delta","delta":"partial"}\n\n');
        setTimeout(() => res.socket?.destroy(), 20);
      });
      return;
    }
    if (mode === "always_502") {
      req.resume();
      req.on("end", () => {
        const err = JSON.stringify({ error: { message: "Upstream 502" } });
        res.writeHead(502, { "content-type": "application/json", "content-length": String(Buffer.byteLength(err)) });
        res.end(err);
      });
    }
  });
  upstream.listen(0, "127.0.0.1");
  await once(upstream, "listening");
  t.after(() => {
    upstream.closeAllConnections?.();
    upstream.close();
  });

  const rateLimit = createAccountRateLimitCoordinator({
    maxRetries: 2,
    maxWaitMs: 5_000,
    transientBackoffBaseMs: 25,
    minSpacingMs: 0,
    randomIntFn: () => 0,
  });

  const server = createModelServer({
    state: makeMultiRouteState({
      [TOKEN_A]: {
        bindingId: "3".repeat(32),
        agentId: "agt_retry",
        sessionId: "s_retry",
        harness: "codex",
        accountRef: "acc_openai",
      },
    }),
    upstreams: {
      "openai.responses": { origin: `http://127.0.0.1:${upstream.address().port}`, basePath: "" },
    },
    allowLoopbackHttpForTests: true,
    rateLimit,
    onEvent: (ev) => events.push(ev),
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(async () => {
    await server.closeModel();
    server.close();
  });
  const port = server.address().port;
  const path = `/a/${TOKEN_A}/codex/v1/responses`;

  // 1. Pre-byte OpenAI connection error (transient pre-byte drop case): drops twice, succeeds on 3rd attempt.
  mode = "prebyte_conn_then_ok";
  attempts = 0;
  events.length = 0;
  const rConn = await postJson(port, path, { model: "gpt-5.4", input: "hello" }, {
    "x-nexus-client-message-id": "cmsg_retry_conn_ok",
  });
  assert.equal(rConn.status, 200);
  assert.equal(attempts, 3, "expected 2 pre-byte connection error retries before 200");
  assert.equal(events.filter((e) => e.kind === "rate_limit_wait" && e.errorKind === "network").length, 2);
  assert.equal(events.filter((e) => e.kind === "proxy_error").length, 0, "recovered retry must emit zero proxy_error");

  // 2. Pre-byte OpenAI 502 -> 504 -> 200: retries with backoff and recovers cleanly.
  mode = "prebyte_5xx_then_ok";
  attempts = 0;
  events.length = 0;
  const r5xx = await postJson(port, path, { model: "gpt-5.4", input: "hello 5xx" }, {
    "x-nexus-client-message-id": "cmsg_retry_5xx_ok",
  });
  assert.equal(r5xx.status, 200);
  assert.equal(attempts, 3, "expected 502 + 504 retries before 200");
  assert.equal(events.filter((e) => e.kind === "rate_limit_wait" && e.errorKind === "server_error").length, 2);
  assert.equal(events.filter((e) => e.kind === "proxy_error").length, 0);

  // 3. Exhausted pre-byte 502 retries: emits proxy_error with retriesExhausted=true, midStream=false, retryCount=2.
  mode = "always_502";
  attempts = 0;
  events.length = 0;
  const rExhausted = await postJson(port, path, { model: "gpt-5.4", input: "hello exhausted" }, {
    "x-nexus-client-message-id": "cmsg_retry_502_exhausted",
  });
  assert.equal(rExhausted.status, 502);
  assert.equal(attempts, 3);
  const exhaustedErr = events.find((e) => e.kind === "proxy_error");
  assert.ok(exhaustedErr, "exhausted 502 retries must emit proxy_error");
  assert.equal(exhaustedErr.status, 502);
  assert.equal(exhaustedErr.errorKind, "server_error");
  assert.equal(exhaustedErr.retriesExhausted, true);
  assert.equal(exhaustedErr.midStream, false);
  assert.equal(exhaustedErr.retryCount, 2);
  assert.equal(exhaustedErr.clientMessageId, "cmsg_retry_502_exhausted");

  // 4. Mid-stream drop AFTER 200 headers + partial SSE bytes reached the harness:
  //    MUST NOT retry (attempts === 1) and MUST emit proxy_error(network, midStream: true).
  mode = "midstream_drop";
  attempts = 0;
  events.length = 0;
  const midstreamResult = await new Promise((resolve) => {
    const body = Buffer.from(JSON.stringify({ model: "gpt-5.4", input: "hello midstream" }));
    const req = httpRequest(
      {
        hostname: "127.0.0.1",
        port,
        path,
        method: "POST",
        headers: {
          "content-type": "application/json",
          "content-length": String(body.length),
          "x-nexus-client-message-id": "cmsg_retry_midstream",
        },
      },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => resolve({ status: res.statusCode, partial: Buffer.concat(chunks).toString("utf8"), ended: true }));
        res.on("close", () => resolve({ status: res.statusCode, partial: Buffer.concat(chunks).toString("utf8"), ended: false }));
        res.on("error", (err) => resolve({ status: res.statusCode, partial: Buffer.concat(chunks).toString("utf8"), error: err.code }));
      },
    );
    req.on("error", (err) => resolve({ error: err.code }));
    req.end(body);
  });
  // Give pipeline rejection callback a tick to emit proxy_error
  await new Promise((r) => setTimeout(r, 50));
  assert.equal(attempts, 1, "mid-stream drop after bytes sent to harness MUST NEVER retry");
  assert.equal(midstreamResult.status, 200);
  assert.ok(midstreamResult.partial.includes("partial"), "harness received partial SSE bytes before drop");
  const midErr = events.find((e) => e.kind === "proxy_error");
  assert.ok(midErr, "mid-stream drop MUST emit proxy_error (never a silent stop)");
  assert.equal(midErr.errorKind, "network");
  assert.equal(midErr.midStream, true);
  assert.equal(midErr.clientMessageId, "cmsg_retry_midstream");
});
