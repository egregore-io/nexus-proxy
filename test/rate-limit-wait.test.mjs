import assert from "node:assert/strict";
import { createServer, request as httpRequest } from "node:http";
import { once } from "node:events";
import test from "node:test";
import { gzipSync } from "node:zlib";
import { createModelServer } from "./model-server.mjs";
import { laneForEvent } from "../src/daemon-events.mjs";
import {
  ANTIGRAVITY_RETRY_DELAY_CEILING_MS,
  CLIPROXYAPI_UPSTREAM_COMMIT,
  COOLDOWN_WAIT_JITTER_CAP_MS,
  DEFAULT_ACCOUNT_MAX_CONCURRENCY,
  DEFAULT_PROVIDER_MAX_CONCURRENCY,
  QUOTA_BACKOFF_BASE_MS,
  QUOTA_BACKOFF_MAX_MS,
  antigravityTpuRetryBackoffMs,
  createAccountRateLimitCoordinator,
  jitteredCooldownWaitMs,
  nextQuotaCooldownMs,
  parseGoDurationMs,
  parseProviderRetrySignal,
  parseRetryAfterHeaderMs,
  resolveRateLimitConfig,
} from "../src/rate-limit.mjs";

const TOKEN_A = "a".repeat(64);
const SECRET_TOKEN = "ya29.super-secret-oauth-token-do-not-log";

function makeState({ harness = "agy", accountRef = "acc_shared_agy_1", agentId = "a_agy_1", sessionId = "s_agy_1" } = {}) {
  return {
    async admitModelRequest(_token, _digest, { expectedHarness }) {
      const controller = new AbortController();
      return {
        signal: controller.signal,
        binding: { bindingId: `b_${agentId}`, harness: expectedHarness ?? harness, accountRef, agentId, sessionId },
        claim: () => ({
          binding: { bindingId: `b_${agentId}`, harness: expectedHarness ?? harness, accountRef, agentId, sessionId },
        }),
        release: () => {},
      };
    },
  };
}

function postJson(port, path, body, extraHeaders = {}) {
  return new Promise((resolve, reject) => {
    const payload = Buffer.from(typeof body === "string" ? body : JSON.stringify(body), "utf8");
    const req = httpRequest(
      {
        host: "127.0.0.1",
        port,
        path,
        method: "POST",
        headers: {
          "content-type": "application/json",
          "content-length": String(payload.length),
          ...extraHeaders,
        },
      },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.once("end", () => resolve({
          status: res.statusCode,
          headers: res.headers,
          body: Buffer.concat(chunks),
        }));
      },
    );
    req.once("error", reject);
    req.end(payload);
  });
}

test("CLIProxyAPI unit math: exponential backoff, jitter ceiling, TPU micro-retry, and duration parsing", () => {
  assert.equal(CLIPROXYAPI_UPSTREAM_COMMIT, "bdfbde680ea9ab11d8d8565cf4dc451234caea05");

  // nextQuotaCooldown: 1s -> 2s -> 4s -> 8s ... capped at 30m
  const s0 = nextQuotaCooldownMs(0);
  assert.deepEqual(s0, { cooldownMs: QUOTA_BACKOFF_BASE_MS, nextLevel: 1 });
  const s1 = nextQuotaCooldownMs(s0.nextLevel);
  assert.deepEqual(s1, { cooldownMs: 2_000, nextLevel: 2 });
  const s2 = nextQuotaCooldownMs(s1.nextLevel);
  assert.deepEqual(s2, { cooldownMs: 4_000, nextLevel: 3 });
  const sCap = nextQuotaCooldownMs(15);
  assert.equal(sCap.cooldownMs, QUOTA_BACKOFF_MAX_MS);

  // jitteredCooldownWait: wait + [0, min(wait/4, 2000, maxWait - wait))
  assert.equal(jitteredCooldownWaitMs(4_000, 30_000, (n) => n - 1), 4_000 + 999);
  assert.equal(jitteredCooldownWaitMs(20_000, 30_000, (n) => n - 1), 20_000 + COOLDOWN_WAIT_JITTER_CAP_MS - 1);
  // Never exceeds maxWait ceiling
  assert.equal(jitteredCooldownWaitMs(29_500, 30_000, (n) => n - 1), 29_999);
  assert.equal(jitteredCooldownWaitMs(30_000, 30_000, () => 999), 30_000);

  // Antigravity TPU micro-retry backoff: 100ms, 200ms, 400ms (or smaller explicit hint)
  assert.equal(antigravityTpuRetryBackoffMs(0, null), 100);
  assert.equal(antigravityTpuRetryBackoffMs(1, null), 200);
  assert.equal(antigravityTpuRetryBackoffMs(2, null), 400);
  assert.equal(antigravityTpuRetryBackoffMs(2, 50), 50);
  assert.equal(antigravityTpuRetryBackoffMs(0, 0), 0);

  // Go duration & Retry-After parsing (preserves explicit 0)
  assert.equal(parseGoDurationMs("0s"), 0);
  assert.equal(parseGoDurationMs("1.5s"), 1500);
  assert.equal(parseGoDurationMs("1m30s"), 90_000);
  assert.equal(parseGoDurationMs("250ms"), 250);
  assert.equal(parseRetryAfterHeaderMs("0"), 0);
  assert.equal(parseRetryAfterHeaderMs("3"), 3_000);
  const nowMs = 1_700_000_000_000;
  assert.equal(parseRetryAfterHeaderMs(new Date(nowMs + 5_000).toUTCString(), nowMs), 5_000);
});

test("CLIProxyAPI provider signal parsing across Google/Antigravity, Anthropic, and Codex/OpenAI", () => {
  const nowMs = 1_700_000_000_000;

  // Google array-wrapped RetryInfo.retryDelay
  const g1 = parseProviderRetrySignal({
    provider: "google",
    harness: "agy",
    statusCode: 429,
    headers: {},
    bodyBuffer: Buffer.from(JSON.stringify([{
      error: {
        code: 429,
        status: "RESOURCE_EXHAUSTED",
        details: [{ "@type": "type.googleapis.com/google.rpc.RetryInfo", retryDelay: "3.5s" }],
      },
    }])),
    nowMs,
  });
  assert.equal(g1.retryable, true);
  assert.equal(g1.retryAfterMs, 3_500);
  assert.equal(g1.source, "google.retryDelay");

  // Google ErrorInfo quotaResetDelay exceeding 240s ceiling -> not retried inline
  const gTooLong = parseProviderRetrySignal({
    provider: "google",
    harness: "agy",
    statusCode: 429,
    headers: {},
    bodyBuffer: Buffer.from(JSON.stringify({
      error: {
        details: [{
          "@type": "type.googleapis.com/google.rpc.ErrorInfo",
          reason: "QUOTA_EXHAUSTED",
          metadata: { quotaResetDelay: "5m" },
        }],
      },
    })),
    nowMs,
  });
  assert.equal(gTooLong.retryable, false);
  assert.ok(gTooLong.retryAfterMs > ANTIGRAVITY_RETRY_DELAY_CEILING_MS);

  // Google hard billing / TOS denial -> terminalQuota, never retried
  const gHard = parseProviderRetrySignal({
    provider: "google",
    harness: "agy",
    statusCode: 429,
    headers: {},
    bodyBuffer: Buffer.from(JSON.stringify({
      error: {
        message: "Daily quota exceeded for project",
        details: [{ "@type": "type.googleapis.com/google.rpc.ErrorInfo", reason: "BILLING_DISABLED" }],
      },
    })),
    nowMs,
  });
  assert.equal(gHard.retryable, false);
  assert.equal(gHard.terminalQuota, true);

  // Google TPU transient marker on 503 -> tpuMicroRetry
  const gTpu = parseProviderRetrySignal({
    provider: "google",
    harness: "agy",
    statusCode: 503,
    headers: {},
    bodyBuffer: Buffer.from('{"error":{"message":"PREFILL_QUEUE_OVERLOADED"}}'),
    nowMs,
  });
  assert.equal(gTpu.retryable, true);
  assert.equal(gTpu.tpuMicroRetry, true);

  // Anthropic explicit per-minute rate limit honors Retry-After without unified reset stretch
  const cRpm = parseProviderRetrySignal({
    provider: "anthropic",
    harness: "claude",
    statusCode: 429,
    headers: {
      "retry-after": "2",
      "anthropic-ratelimit-unified-reset": String(Math.floor((nowMs + 3_600_000) / 1000)),
    },
    bodyBuffer: Buffer.from(JSON.stringify({
      error: {
        type: "rate_limit_error",
        message: "This request would exceed the requests per minute rate limit. Please try again later.",
      },
    })),
    nowMs,
  });
  assert.equal(cRpm.retryable, true);
  assert.equal(cRpm.accountWide, false);
  assert.equal(cRpm.retryAfterMs, 2_000);

  // Anthropic unified 5h rejection marks accountWide
  const c5h = parseProviderRetrySignal({
    provider: "anthropic",
    harness: "claude",
    statusCode: 429,
    headers: {
      "anthropic-ratelimit-unified-5h-status": "rejected",
      "anthropic-ratelimit-unified-5h-reset": String(Math.floor((nowMs + 10_000) / 1000)),
    },
    bodyBuffer: Buffer.from('{"error":{"type":"rate_limit_error","message":"limit"}}'),
    nowMs,
  });
  assert.equal(c5h.retryable, true);
  assert.equal(c5h.accountWide, true);
  assert.equal(c5h.retryAfterMs, 10_000);

  // Codex usage_limit_reached resets_in_seconds
  const codex = parseProviderRetrySignal({
    provider: "openai",
    harness: "codex",
    statusCode: 429,
    headers: {},
    bodyBuffer: Buffer.from(JSON.stringify({
      error: { type: "usage_limit_reached", resets_in_seconds: 12 },
    })),
    nowMs,
  });
  assert.equal(codex.retryable, true);
  assert.equal(codex.retryAfterMs, 12_000);
  assert.equal(codex.source, "codex.resets_in_seconds");
});

test("CLIProxyAPI burst protection: concurrent 429s in open window do not double-escalate backoff, 2xx resets", () => {
  let clock = 10_000;
  const coord = createAccountRateLimitCoordinator({ now: () => clock });
  const firstLimit = coord.recordRateLimit({ accountKey: "account:google:acc_1", modelKey: "gemini-2.5-pro", statusCode: 429 });
  assert.equal(firstLimit.waitMs, 1_000);
  assert.equal(firstLimit.backoffLevel, 1);

  // Second concurrent failure 200ms later while window is still open -> reuses window, backoffLevel stays 1
  clock += 200;
  const secondLimit = coord.recordRateLimit({ accountKey: "account:google:acc_1", modelKey: "gemini-2.5-pro", statusCode: 429 });
  assert.equal(secondLimit.waitMs, 800);
  assert.equal(secondLimit.backoffLevel, 1);

  // After window expires, next failure advances to level 2 (2s)
  clock += 900;
  const thirdLimit = coord.recordRateLimit({ accountKey: "account:google:acc_1", modelKey: "gemini-2.5-pro", statusCode: 429 });
  assert.equal(thirdLimit.waitMs, 2_000);
  assert.equal(thirdLimit.backoffLevel, 2);

  // Success resets backoff back to level 0 (1s)
  coord.recordSuccess("account:google:acc_1", "gemini-2.5-pro");
  const resetLimit = coord.recordRateLimit({ accountKey: "account:google:acc_1", modelKey: "gemini-2.5-pro", statusCode: 429 });
  assert.equal(resetLimit.waitMs, 1_000);
  assert.equal(resetLimit.backoffLevel, 1);
});

test("E2E: 429 + Retry-After waits transparently, emits 'rate limited, waiting Ns' (no proxy_error), retries to 200, and logs trace_id", async (t) => {
  let attempts = 0;
  const upstream = createServer((_req, res) => {
    attempts += 1;
    if (attempts === 1) {
      res.writeHead(429, { "content-type": "application/json", "retry-after": "0.06" });
      res.end('{"error":{"type":"rate_limit_error","message":"slow down"}}');
      return;
    }
    res.writeHead(200, { "content-type": "application/json" });
    res.end('{"id":"msg_ok","ok":true}');
  });
  upstream.listen(0, "127.0.0.1");
  await once(upstream, "listening");
  t.after(() => upstream.close());

  const events = [];
  const logs = [];
  const model = createModelServer({
    state: makeState({ harness: "claude", accountRef: "acc_claude_1", agentId: "a_c1", sessionId: "s_c1" }),
    upstreams: { "anthropic.messages": { origin: `http://127.0.0.1:${upstream.address().port}`, basePath: "" } },
    allowLoopbackHttpForTests: true,
    onEvent: (e) => events.push(e),
    onLog: (r) => logs.push(r),
    rateLimit: { enabled: true, maxRetries: 3, maxWaitMs: 5_000, minSpacingMs: 0, randomIntFn: () => 0 },
  });
  model.listen(0, "127.0.0.1");
  await once(model, "listening");
  t.after(async () => { await model.closeModel(); model.close(); });

  const resp = await postJson(
    model.address().port,
    `/a/${TOKEN_A}/claude/v1/messages`,
    { model: "claude-sonnet-4-6", messages: [{ role: "user", content: "hello" }] },
    { "x-nexus-trace-id": "tr_retry_ok", "authorization": `Bearer ${SECRET_TOKEN}` },
  );

  assert.equal(resp.status, 200);
  assert.equal(attempts, 2);
  assert.deepEqual(JSON.parse(resp.body.toString("utf8")), { id: "msg_ok", ok: true });

  const waitEvt = events.find((e) => e.kind === "rate_limit_wait");
  assert.ok(waitEvt, "expected rate_limit_wait event");
  assert.equal(laneForEvent(waitEvt), "delivery");
  assert.equal(waitEvt.reason, "rate limited, waiting 1s");
  assert.equal(waitEvt.accountRef, "acc_claude_1");
  assert.equal(waitEvt.provider, "anthropic");
  assert.equal(waitEvt.retryCount, 1);
  assert.equal(waitEvt.traceId, "tr_retry_ok");
  assert.equal(events.filter((e) => e.kind === "proxy_error").length, 0, "recovered retry must not emit proxy_error");

  const reqLog = logs.find((l) => l.event === "proxy.model.request");
  assert.ok(reqLog, "expected proxy.model.request structured log");
  assert.equal(reqLog.trace_id, "tr_retry_ok");
  assert.equal(reqLog.account, "acc_claude_1");
  assert.equal(reqLog.provider, "anthropic");
  assert.equal(reqLog.retry_count, 1);
  assert.ok(reqLog.wait_ms >= 50, `expected wait_ms >= 50, got ${reqLog.wait_ms}`);
  assert.equal(reqLog.status, 200);
  assert.equal(reqLog.outcome, "ok");
  assert.ok(!JSON.stringify(logs).includes(SECRET_TOKEN), "logs must never leak tokens");
});

test("E2E: Antigravity gzipped 429 with Google RetryInfo.retryDelay retries transparently to 200", async (t) => {
  let attempts = 0;
  const upstream = createServer((_req, res) => {
    attempts += 1;
    if (attempts === 1) {
      const gz = gzipSync(Buffer.from(JSON.stringify([{
        error: {
          code: 429,
          status: "RESOURCE_EXHAUSTED",
          details: [{ "@type": "type.googleapis.com/google.rpc.RetryInfo", retryDelay: "60ms" }],
        },
      }])));
      res.writeHead(429, {
        "content-type": "application/json",
        "content-encoding": "gzip",
        "content-length": String(gz.length),
      });
      res.end(gz);
      return;
    }
    res.writeHead(200, { "content-type": "application/json" });
    res.end('{"response":{"candidates":[]}}');
  });
  upstream.listen(0, "127.0.0.1");
  await once(upstream, "listening");
  t.after(() => upstream.close());

  const logs = [];
  const model = createModelServer({
    state: makeState({ harness: "agy", accountRef: "acc_agy_shared", agentId: "a_agy_1", sessionId: "s_agy_1" }),
    upstreams: { "google.cloudcode": { origin: `http://127.0.0.1:${upstream.address().port}`, basePath: "" } },
    allowLoopbackHttpForTests: true,
    onLog: (r) => logs.push(r),
    rateLimit: { enabled: true, maxRetries: 3, maxWaitMs: 5_000, minSpacingMs: 0, randomIntFn: () => 0 },
  });
  model.listen(0, "127.0.0.1");
  await once(model, "listening");
  t.after(async () => { await model.closeModel(); model.close(); });

  const resp = await postJson(
    model.address().port,
    `/a/${TOKEN_A}/antigravity/v1internal:generateContent`,
    { model: "gemini-2.5-pro", request: { contents: [{ role: "user", parts: [{ text: "hi" }] }] } },
    { "x-nexus-trace-id": "tr_agy_gz" },
  );

  assert.equal(resp.status, 200);
  assert.equal(attempts, 2);
  const reqLog = logs.find((l) => l.event === "proxy.model.request");
  assert.equal(reqLog.account, "acc_agy_shared");
  assert.equal(reqLog.provider, "google");
  assert.equal(reqLog.retry_count, 1);
  assert.ok(reqLog.wait_ms >= 50);
});

test("E2E: Anthropic 529 overload retries twice and succeeds with 200", async (t) => {
  let attempts = 0;
  const upstream = createServer((_req, res) => {
    attempts += 1;
    if (attempts <= 2) {
      res.writeHead(529, { "content-type": "application/json", "retry-after": "0.05" });
      res.end('{"error":{"type":"overloaded_error","message":"Overloaded"}}');
      return;
    }
    res.writeHead(200, { "content-type": "application/json" });
    res.end('{"ok":true}');
  });
  upstream.listen(0, "127.0.0.1");
  await once(upstream, "listening");
  t.after(() => upstream.close());

  const model = createModelServer({
    state: makeState({ harness: "claude", accountRef: "acc_claude_529" }),
    upstreams: { "anthropic.messages": { origin: `http://127.0.0.1:${upstream.address().port}`, basePath: "" } },
    allowLoopbackHttpForTests: true,
    rateLimit: { enabled: true, maxRetries: 3, maxWaitMs: 5_000, minSpacingMs: 0, randomIntFn: () => 0 },
  });
  model.listen(0, "127.0.0.1");
  await once(model, "listening");
  t.after(async () => { await model.closeModel(); model.close(); });

  const resp = await postJson(
    model.address().port,
    `/a/${TOKEN_A}/claude/v1/messages`,
    { model: "claude-opus-4-6", messages: [{ role: "user", content: "hi" }] },
  );
  assert.equal(resp.status, 200);
  assert.equal(attempts, 3);
});

test("E2E: wait budget exhausted passes provider's exact 429, Retry-After, and error body through (NEVER 503)", async (t) => {
  const providerBody = '{"error":{"type":"rate_limit_error","message":"exceeded budget exact body"}}';
  let attempts = 0;
  const upstream = createServer((_req, res) => {
    attempts += 1;
    res.writeHead(429, { "content-type": "application/json", "retry-after": "120" });
    res.end(providerBody);
  });
  upstream.listen(0, "127.0.0.1");
  await once(upstream, "listening");
  t.after(() => upstream.close());

  const events = [];
  const model = createModelServer({
    state: makeState({ harness: "claude", accountRef: "acc_budget_1" }),
    upstreams: { "anthropic.messages": { origin: `http://127.0.0.1:${upstream.address().port}`, basePath: "" } },
    allowLoopbackHttpForTests: true,
    onEvent: (e) => events.push(e),
    rateLimit: { enabled: true, maxRetries: 3, maxWaitMs: 5_000, minSpacingMs: 0 },
  });
  model.listen(0, "127.0.0.1");
  await once(model, "listening");
  t.after(async () => { await model.closeModel(); model.close(); });

  const resp = await postJson(
    model.address().port,
    `/a/${TOKEN_A}/claude/v1/messages`,
    { model: "claude-sonnet-4-6", messages: [{ role: "user", content: "hi" }] },
  );
  assert.equal(resp.status, 429, "must pass provider 429 through, never 503");
  assert.equal(resp.headers["retry-after"], "120");
  assert.equal(resp.body.toString("utf8"), providerBody);
  assert.equal(attempts, 1, "120s Retry-After exceeds 5s budget so do not waste time sleeping");
  assert.ok(events.some((e) => e.kind === "proxy_error" && e.status === 429 && e.retryAfterMs === 120_000));
});

test("E2E: internal timeout returns 504 (never 503), and timeout during 429 wait returns provider 429 + Retry-After", async (t) => {
  // Case 1: proxyRequestEvaluator IPC timeout -> 504 (never 503)
  const upstream1 = createServer((_req, res) => { res.writeHead(200); res.end("{}"); });
  upstream1.listen(0, "127.0.0.1");
  await once(upstream1, "listening");
  t.after(() => upstream1.close());

  const model1 = createModelServer({
    state: makeState({ harness: "agy", accountRef: "acc_timeout_1" }),
    upstreams: { "google.cloudcode": { origin: `http://127.0.0.1:${upstream1.address().port}`, basePath: "" } },
    allowLoopbackHttpForTests: true,
    proxyRequestEvaluator: async () => {
      throw Object.assign(new Error("daemon IPC timed out"), { code: "proxy_timeout", isTimeout: true });
    },
    rateLimit: { enabled: true, minSpacingMs: 0 },
  });
  model1.listen(0, "127.0.0.1");
  await once(model1, "listening");
  t.after(async () => { await model1.closeModel(); model1.close(); });

  const resp1 = await postJson(
    model1.address().port,
    `/a/${TOKEN_A}/antigravity/v1internal:generateContent`,
    { model: "gemini-2.5-pro", request: { contents: [] } },
  );
  assert.equal(resp1.status, 504, "internal timeout must return 504, never 503");
  assert.equal(JSON.parse(resp1.body.toString("utf8")).error.code, "proxy_timeout");

  // Case 2: requestTimeoutMs fires while sleeping on 429 Retry-After -> returns provider's 429 + Retry-After
  const provider429Body = '{"error":{"message":"slow down during timeout"}}';
  const upstream2 = createServer((_req, res) => {
    res.writeHead(429, { "content-type": "application/json", "retry-after": "2" });
    res.end(provider429Body);
  });
  upstream2.listen(0, "127.0.0.1");
  await once(upstream2, "listening");
  t.after(() => upstream2.close());

  const model2 = createModelServer({
    state: makeState({ harness: "claude", accountRef: "acc_timeout_429" }),
    upstreams: { "anthropic.messages": { origin: `http://127.0.0.1:${upstream2.address().port}`, basePath: "" } },
    allowLoopbackHttpForTests: true,
    requestTimeoutMs: 120,
    rateLimit: { enabled: true, maxRetries: 3, maxWaitMs: 10_000, minSpacingMs: 0, randomIntFn: () => 0 },
  });
  model2.listen(0, "127.0.0.1");
  await once(model2, "listening");
  t.after(async () => { await model2.closeModel(); model2.close(); });

  const resp2 = await postJson(
    model2.address().port,
    `/a/${TOKEN_A}/claude/v1/messages`,
    { model: "claude-sonnet-4-6", messages: [{ role: "user", content: "hi" }] },
  );
  assert.equal(resp2.status, 429, "timeout during 429 wait must return provider 429, never 503");
  assert.equal(resp2.headers["retry-after"], "2");
  assert.equal(resp2.body.toString("utf8"), provider429Body);
});

test("E2E: per-account concurrency & pacing caps shared Antigravity account and prevents stampede", async (t) => {
  let inFlight = 0;
  let peakInFlight = 0;
  const startTimes = [];
  const upstream = createServer((_req, res) => {
    inFlight += 1;
    peakInFlight = Math.max(peakInFlight, inFlight);
    startTimes.push(Date.now());
    setTimeout(() => {
      inFlight -= 1;
      res.writeHead(200, { "content-type": "application/json" });
      res.end('{"ok":true}');
    }, 80);
  });
  upstream.listen(0, "127.0.0.1");
  await once(upstream, "listening");
  t.after(() => upstream.close());

  let reqIdx = 0;
  const sharedState = {
    async admitModelRequest(_token, _digest, { expectedHarness }) {
      const idx = ++reqIdx;
      const controller = new AbortController();
      return {
        signal: controller.signal,
        binding: {
          bindingId: `b_agy_${idx}`,
          harness: expectedHarness ?? "agy",
          accountRef: "acc_shared_antigravity_team",
          agentId: `a_agy_${idx}`,
          sessionId: `s_agy_${idx}`,
        },
        claim: () => ({
          binding: {
            bindingId: `b_agy_${idx}`,
            harness: expectedHarness ?? "agy",
            accountRef: "acc_shared_antigravity_team",
            agentId: `a_agy_${idx}`,
            sessionId: `s_agy_${idx}`,
          },
        }),
        release: () => {},
      };
    },
  };

  const model = createModelServer({
    state: sharedState,
    upstreams: { "google.cloudcode": { origin: `http://127.0.0.1:${upstream.address().port}`, basePath: "" } },
    allowLoopbackHttpForTests: true,
    rateLimit: { enabled: true, maxConcurrencyPerAccount: 2, minSpacingMs: 30, maxRetries: 2, maxWaitMs: 5_000 },
  });
  model.listen(0, "127.0.0.1");
  await once(model, "listening");
  t.after(async () => { await model.closeModel(); model.close(); });

  const responses = await Promise.all(
    Array.from({ length: 5 }, (_, i) => postJson(
      model.address().port,
      `/a/${TOKEN_A}/antigravity/v1internal:generateContent`,
      { model: "gemini-2.5-pro", request: { contents: [{ role: "user", parts: [{ text: `msg-${i}` }] }] } },
    )),
  );

  for (const r of responses) assert.equal(r.status, 200);
  assert.ok(peakInFlight <= 2, `expected peak in-flight <= 2 on shared account, got ${peakInFlight}`);
  assert.equal(startTimes.length, 5);
  assert.ok(startTimes[1] - startTimes[0] >= 20, "expected start pacing between first two dispatches");
});

test("E2E: client disconnect during rate-limit wait aborts immediately, releases slot, and skips retry", async (t) => {
  let upstreamCalls = 0;
  const upstream = createServer((_req, res) => {
    upstreamCalls += 1;
    if (upstreamCalls === 1) {
      res.writeHead(429, { "content-type": "application/json", "retry-after": "5" });
      res.end('{"error":"rate_limited"}');
      return;
    }
    res.writeHead(200, { "content-type": "application/json" });
    res.end('{"ok":true}');
  });
  upstream.listen(0, "127.0.0.1");
  await once(upstream, "listening");
  t.after(() => upstream.close());

  let waitSeenResolve;
  const waitPromise = new Promise((resolve) => { waitSeenResolve = resolve; });

  const model = createModelServer({
    state: makeState({ harness: "claude", accountRef: "acc_abort_1" }),
    upstreams: { "anthropic.messages": { origin: `http://127.0.0.1:${upstream.address().port}`, basePath: "" } },
    allowLoopbackHttpForTests: true,
    onEvent: (e) => {
      if (e.kind === "rate_limit_wait") waitSeenResolve?.();
    },
    rateLimit: { enabled: true, maxConcurrencyPerAccount: 1, minSpacingMs: 0, maxRetries: 3, maxWaitMs: 10_000, randomIntFn: () => 0 },
  });
  model.listen(0, "127.0.0.1");
  await once(model, "listening");
  t.after(async () => { await model.closeModel(); model.close(); });

  const payload = Buffer.from(JSON.stringify({ model: "claude-sonnet-4-6", messages: [{ role: "user", content: "hi" }] }));
  const req = httpRequest({
    host: "127.0.0.1",
    port: model.address().port,
    path: `/a/${TOKEN_A}/claude/v1/messages`,
    method: "POST",
    headers: { "content-type": "application/json", "content-length": String(payload.length) },
  });
  req.on("error", () => {});
  req.end(payload);

  await waitPromise;
  req.destroy();
  await new Promise((r) => setTimeout(r, 120));
  assert.equal(upstreamCalls, 1, "aborted client must not trigger a retry upstream call");

  // Different model on the same account must immediately acquire the released slot (zero leak!)
  const followUp = await postJson(
    model.address().port,
    `/a/${TOKEN_A}/claude/v1/messages`,
    { model: "claude-haiku-4-5", messages: [{ role: "user", content: "follow-up" }] },
  );
  assert.equal(followUp.status, 200);
  assert.equal(upstreamCalls, 2);
});

test("E2E: shared account cooldown pauses second agent until recovery and emits rate_limit_wait", async (t) => {
  const hitTimes = [];
  let calls = 0;
  const upstream = createServer((_req, res) => {
    calls += 1;
    hitTimes.push(Date.now());
    if (calls === 1) {
      res.writeHead(429, { "content-type": "application/json", "retry-after": "0.14" });
      res.end('{"error":"rate_limited"}');
      return;
    }
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ ok: true, call: calls }));
  });
  upstream.listen(0, "127.0.0.1");
  await once(upstream, "listening");
  t.after(() => upstream.close());

  let idx = 0;
  const events = [];
  const model = createModelServer({
    state: {
      async admitModelRequest(_token, _digest, { expectedHarness }) {
        const id = ++idx;
        const controller = new AbortController();
        return {
          signal: controller.signal,
          binding: { bindingId: `b_s_${id}`, harness: expectedHarness ?? "agy", accountRef: "acc_shared_cool", agentId: `a_${id}`, sessionId: `s_${id}` },
          claim: () => ({ binding: { bindingId: `b_s_${id}`, harness: expectedHarness ?? "agy", accountRef: "acc_shared_cool", agentId: `a_${id}`, sessionId: `s_${id}` } }),
          release: () => {},
        };
      },
    },
    upstreams: { "google.cloudcode": { origin: `http://127.0.0.1:${upstream.address().port}`, basePath: "" } },
    allowLoopbackHttpForTests: true,
    onEvent: (e) => events.push(e),
    rateLimit: { enabled: true, maxConcurrencyPerAccount: 2, minSpacingMs: 0, maxRetries: 3, maxWaitMs: 5_000, randomIntFn: () => 0 },
  });
  model.listen(0, "127.0.0.1");
  await once(model, "listening");
  t.after(async () => { await model.closeModel(); model.close(); });

  const p1 = postJson(
    model.address().port,
    `/a/${TOKEN_A}/antigravity/v1internal:generateContent`,
    { model: "gemini-2.5-pro", request: { contents: [{ role: "user", parts: [{ text: "agent1" }] }] } },
  );
  await new Promise((r) => setTimeout(r, 30));
  const p2 = postJson(
    model.address().port,
    `/a/${TOKEN_A}/antigravity/v1internal:generateContent`,
    { model: "gemini-2.5-pro", request: { contents: [{ role: "user", parts: [{ text: "agent2" }] }] } },
  );
  const [firstAgentResponse, secondAgentResponse] = await Promise.all([p1, p2]);
  assert.equal(firstAgentResponse.status, 200);
  assert.equal(secondAgentResponse.status, 200);
  assert.equal(calls, 3);
  assert.ok(hitTimes[1] - hitTimes[0] >= 120, "second agent must wait for shared cooldown instead of hammering upstream");
  const waitEvents = events.filter((e) => e.kind === "rate_limit_wait");
  assert.ok(waitEvents.length >= 2, `expected rate_limit_wait events for both waiting agents, got ${waitEvents.length}`);
});

test("E2E: NEXUS_HOME structured spool logs account, provider, retry_count, wait_ms, and trace_id without secrets", async (t) => {
  const { mkdtempSync, readFileSync, rmSync } = await import("node:fs");
  const { join } = await import("node:path");
  const { tmpdir } = await import("node:os");
  const fakeHome = mkdtempSync(join(tmpdir(), "rate-limit-spool-"));
  const prevHome = process.env.NEXUS_HOME;
  process.env.NEXUS_HOME = fakeHome;
  t.after(() => {
    if (prevHome === undefined) delete process.env.NEXUS_HOME;
    else process.env.NEXUS_HOME = prevHome;
    rmSync(fakeHome, { recursive: true, force: true });
  });

  let attempts = 0;
  const upstream = createServer((_req, res) => {
    attempts += 1;
    if (attempts === 1) {
      res.writeHead(429, { "content-type": "application/json", "retry-after": "0.05" });
      res.end('{"error":"rate_limited"}');
      return;
    }
    res.writeHead(200, { "content-type": "application/json" });
    res.end('{"ok":true}');
  });
  upstream.listen(0, "127.0.0.1");
  await once(upstream, "listening");
  t.after(() => upstream.close());

  const model = createModelServer({
    state: makeState({ harness: "agy", accountRef: "acc_spool_agy" }),
    upstreams: { "google.cloudcode": { origin: `http://127.0.0.1:${upstream.address().port}`, basePath: "" } },
    allowLoopbackHttpForTests: true,
    rateLimit: { enabled: true, maxRetries: 2, maxWaitMs: 5_000, minSpacingMs: 0, randomIntFn: () => 0 },
  });
  model.listen(0, "127.0.0.1");
  await once(model, "listening");
  t.after(async () => { await model.closeModel(); model.close(); });

  const resp = await postJson(
    model.address().port,
    `/a/${TOKEN_A}/antigravity/v1internal:generateContent`,
    { model: "gemini-2.5-pro", request: { contents: [{ role: "user", parts: [{ text: "spool check" }] }] } },
    { "x-nexus-trace-id": "tr_spool_1", "authorization": `Bearer ${SECRET_TOKEN}` },
  );
  assert.equal(resp.status, 200);

  const raw = readFileSync(join(fakeHome, "logs", "spool-proxy.jsonl"), "utf8");
  assert.ok(!raw.includes(SECRET_TOKEN), "spool log must never contain auth tokens");
  const lines = raw.trim().split("\n").map((l) => JSON.parse(l));
  const waitRec = lines.find((l) => l.event === "proxy.rate_limit.wait");
  const reqRec = lines.find((l) => l.event === "proxy.model.request");
  assert.ok(waitRec, "expected proxy.rate_limit.wait in spool-proxy.jsonl");
  assert.ok(reqRec, "expected proxy.model.request in spool-proxy.jsonl");
  assert.equal(reqRec.trace_id, "tr_spool_1");
  assert.equal(reqRec.account, "acc_spool_agy");
  assert.equal(reqRec.provider, "google");
  assert.equal(reqRec.retry_count, 1);
  assert.ok(reqRec.wait_ms >= 40);
});

test("regression: woken waiter exiting on cooldown > budget hands off immediately to queued sibling model (no starvation)", async () => {
  const coord = createAccountRateLimitCoordinator({
    maxConcurrencyPerAccount: 1,
    minSpacingMs: 0,
    maxWaitMs: 2_000,
    randomIntFn: () => 0,
  });
  const accountKey = "account:google:acc_handoff_1";

  // R1 acquires the sole slot on model A.
  const holderLease = await coord.acquire({ accountKey, modelKey: "model-a", remainingBudgetMs: 2_000 });
  assert.equal(holderLease.acquired, true);

  // R2 (model A) and R3 (model B) queue behind R1.
  const p2 = coord.acquire({ accountKey, modelKey: "model-a", remainingBudgetMs: 2_000 });
  const p3 = coord.acquire({ accountKey, modelKey: "model-b", remainingBudgetMs: 2_000 });

  // Model A enters a 60s cooldown (> R2's 2s budget), then R1 releases.
  coord.recordRateLimit({ accountKey, modelKey: "model-a", statusCode: 429, retryAfterMs: 60_000 });
  const startedAt = Date.now();
  holderLease.release();

  const [res2, res3] = await Promise.all([p2, p3]);
  const elapsedMs = Date.now() - startedAt;

  assert.equal(res2.acquired, false);
  assert.equal(res2.blockedByCooldown, true);
  assert.equal(res3.acquired, true, "R3 (model B) must acquire immediately after R2 exits");
  assert.ok(elapsedMs < 500, `R3 must not wait for its 2s budget; elapsed=${elapsedMs}ms`);
  res3.release();
});

test("regression: 429 retry followed by permit revocation or 401 refresh failure never replays stale 429 or double-emits proxy_error", async (t) => {
  // Case A: Attempt 0 gets 429 -> permit revoked during sleep -> returns 503 proxy_unavailable, NOT stale 429.
  const upstreamA = createServer((_req, res) => {
    res.writeHead(429, { "content-type": "application/json", "retry-after": "5" });
    res.end('{"error":"stale_429"}');
  });
  upstreamA.listen(0, "127.0.0.1");
  await once(upstreamA, "listening");
  t.after(() => upstreamA.close());

  let permitController = null;
  let waitResolveA = null;
  const waitSeenA = new Promise((r) => { waitResolveA = r; });
  const modelA = createModelServer({
    state: {
      async admitModelRequest(_token, _digest, { expectedHarness }) {
        permitController = new AbortController();
        return {
          signal: permitController.signal,
          binding: { bindingId: "b_rev", harness: expectedHarness, accountRef: "acc_rev", agentId: "a_rev", sessionId: "s_rev" },
          claim: () => ({ binding: { bindingId: "b_rev", harness: expectedHarness, accountRef: "acc_rev", agentId: "a_rev", sessionId: "s_rev" } }),
          release: () => {},
        };
      },
    },
    upstreams: { "anthropic.messages": { origin: `http://127.0.0.1:${upstreamA.address().port}`, basePath: "" } },
    allowLoopbackHttpForTests: true,
    onEvent: (e) => { if (e.kind === "rate_limit_wait") waitResolveA?.(); },
    rateLimit: { enabled: true, maxRetries: 3, maxWaitMs: 10_000, minSpacingMs: 0, randomIntFn: () => 0 },
  });
  modelA.listen(0, "127.0.0.1");
  await once(modelA, "listening");
  t.after(async () => { await modelA.closeModel(); modelA.close(); });

  const pendingA = postJson(
    modelA.address().port,
    `/a/${TOKEN_A}/claude/v1/messages`,
    { model: "claude-sonnet-4-6", messages: [{ role: "user", content: "revoke test" }] },
  );
  await waitSeenA;
  permitController.abort();
  const respA = await pendingA;
  assert.equal(respA.status, 503, "permit revocation must return 503 proxy_unavailable, not stale 429");
  assert.equal(JSON.parse(respA.body.toString("utf8")).error.code, "proxy_unavailable");

  // Case B: Attempt 0 gets 429 -> Attempt 1 gets 401 and reactive refresh throws -> returns 503 (NOT stale 429)
  // and emits EXACTLY ONE proxy_error (401 auth), never double-emitting.
  let attemptsB = 0;
  const upstreamB = createServer((_req, res) => {
    attemptsB += 1;
    if (attemptsB === 1) {
      res.writeHead(429, { "content-type": "application/json", "retry-after": "0.05" });
      res.end('{"error":"attempt0_429"}');
      return;
    }
    res.writeHead(401, { "content-type": "application/json" });
    res.end('{"error":"expired_token"}');
  });
  upstreamB.listen(0, "127.0.0.1");
  await once(upstreamB, "listening");
  t.after(() => upstreamB.close());

  const eventsB = [];
  const modelB = createModelServer({
    state: makeState({ harness: "claude", accountRef: "acc_401_after_429", agentId: "a_b", sessionId: "s_b" }),
    upstreams: { "anthropic.messages": { origin: `http://127.0.0.1:${upstreamB.address().port}`, basePath: "" } },
    allowLoopbackHttpForTests: true,
    onEvent: (e) => eventsB.push(e),
    proxyRequestEvaluator: async (ctx) => {
      if (ctx.forceRefreshAfter401) {
        throw new Error("accounts worker unavailable");
      }
      return { allow: true, accountRef: "acc_401_after_429", headersSet: { Authorization: "Bearer tok" } };
    },
    rateLimit: { enabled: true, maxRetries: 3, maxWaitMs: 5_000, minSpacingMs: 0, randomIntFn: () => 0 },
  });
  modelB.listen(0, "127.0.0.1");
  await once(modelB, "listening");
  t.after(async () => { await modelB.closeModel(); modelB.close(); });

  const respB = await postJson(
    modelB.address().port,
    `/a/${TOKEN_A}/claude/v1/messages`,
    { model: "claude-sonnet-4-6", messages: [{ role: "user", content: "401 after 429" }] },
  );
  assert.equal(attemptsB, 2);
  assert.equal(respB.status, 503, "401 refresh failure after 429 must not replay stale 429");
  const proxyErrorsB = eventsB.filter((e) => e.kind === "proxy_error");
  assert.equal(proxyErrorsB.length, 1, `expected exactly 1 proxy_error, got ${proxyErrorsB.length}`);
  assert.equal(proxyErrorsB[0].status, 401);
  assert.equal(proxyErrorsB[0].errorKind, "auth");
});

test("E2E: local concurrency-slot timeout emits local_contention (never upstream proxy_error 429)", async (t) => {
  let upstreamCalls = 0;
  let releaseFirstUpstream;
  const firstEntered = new Promise((resolve) => {
    releaseFirstUpstream = resolve;
  });
  let finishFirstUpstream;
  const holdFirstUpstream = new Promise((resolve) => {
    finishFirstUpstream = resolve;
  });

  const upstream = createServer(async (_req, res) => {
    upstreamCalls += 1;
    releaseFirstUpstream();
    await holdFirstUpstream;
    res.writeHead(200, { "content-type": "application/json" });
    res.end('{"id":"msg_slot_holder","ok":true}');
  });
  upstream.listen(0, "127.0.0.1");
  await once(upstream, "listening");
  t.after(() => upstream.close());

  let admitIdx = 0;
  const events = [];
  const logs = [];
  const model = createModelServer({
    state: {
      async admitModelRequest(_token, _digest, { expectedHarness }) {
        const idx = ++admitIdx;
        const controller = new AbortController();
        return {
          signal: controller.signal,
          binding: {
            bindingId: `b_slot_${idx}`,
            harness: expectedHarness ?? "claude",
            accountRef: "acc_shared_claude_slot",
            agentId: `a_slot_${idx}`,
            sessionId: `s_slot_${idx}`,
          },
          claim: () => ({
            binding: {
              bindingId: `b_slot_${idx}`,
              harness: expectedHarness ?? "claude",
              accountRef: "acc_shared_claude_slot",
              agentId: `a_slot_${idx}`,
              sessionId: `s_slot_${idx}`,
            },
          }),
          release: () => {},
        };
      },
    },
    upstreams: { "anthropic.messages": { origin: `http://127.0.0.1:${upstream.address().port}`, basePath: "" } },
    allowLoopbackHttpForTests: true,
    onEvent: (e) => events.push(e),
    onLog: (r) => logs.push(r),
    rateLimit: { enabled: true, maxConcurrencyPerAccount: 1, maxWaitMs: 80, minSpacingMs: 0, maxRetries: 2, randomIntFn: () => 0 },
  });
  model.listen(0, "127.0.0.1");
  await once(model, "listening");
  t.after(async () => {
    finishFirstUpstream?.();
    await model.closeModel();
    model.close();
  });

  const p1 = postJson(
    model.address().port,
    `/a/${TOKEN_A}/claude/v1/messages`,
    { model: "claude-opus-4-6", messages: [{ role: "user", content: "hold slot" }] },
    { "x-nexus-trace-id": "tr_slot_holder" },
  );
  await firstEntered;

  const waiterResponse = await postJson(
    model.address().port,
    `/a/${TOKEN_A}/claude/v1/messages`,
    { model: "claude-opus-4-6", messages: [{ role: "user", content: "wait for slot" }] },
    { "x-nexus-trace-id": "tr_slot_waiter" },
  );
  finishFirstUpstream();
  const holderResponse = await p1;

  assert.equal(holderResponse.status, 200);
  assert.equal(upstreamCalls, 1, "contending waiter timed out locally before reaching upstream");
  assert.equal(waiterResponse.status, 429, "client still receives HTTP 429 + Retry-After so CLI backs off cleanly");
  assert.equal(waiterResponse.headers["retry-after"], "1");
  const waiterBody = JSON.parse(waiterResponse.body.toString("utf8"));
  assert.equal(waiterBody.error.code, "local_slot_contention");

  const proxyErrors = events.filter((e) => e.kind === "proxy_error");
  assert.equal(proxyErrors.length, 0, "local slot timeout must NEVER emit upstream proxy_error");

  const contentionEvt = events.find(
    (e) => e.kind === "rate_limit_wait" && e.errorKind === "local_contention" && e.localContention === true,
  );
  assert.ok(contentionEvt, "expected rate_limit_wait event marked as local_contention");
  assert.equal(laneForEvent(contentionEvt), "delivery");
  assert.equal(contentionEvt.status, null);
  assert.equal(contentionEvt.retryCount, 0);
  assert.equal(contentionEvt.retryAfterMs, 1_000);
  assert.ok(contentionEvt.waitMs >= 60, `expected waitMs >= 60, got ${contentionEvt.waitMs}`);
  assert.equal(contentionEvt.traceId, "tr_slot_waiter");

  const contentionLog = logs.find((l) => l.event === "proxy.slot.contention");
  assert.ok(contentionLog, "expected proxy.slot.contention structured log");
  assert.equal(contentionLog.trace_id, "tr_slot_waiter");
  assert.equal(contentionLog.error_kind, "local_contention");

  const waiterReqLog = logs.find((l) => l.event === "proxy.model.request" && l.trace_id === "tr_slot_waiter");
  assert.ok(waiterReqLog, "expected proxy.model.request log for waiter");
  assert.equal(waiterReqLog.outcome, "local_contention");
});

test("per-provider concurrency defaults: anthropic 6, openai 6, google 4; 3rd & 6th admitted without wait, 7th waits, invalid/zero falls back to default", async () => {
  assert.equal(DEFAULT_ACCOUNT_MAX_CONCURRENCY, 6);
  assert.deepEqual(DEFAULT_PROVIDER_MAX_CONCURRENCY, { anthropic: 6, openai: 6, google: 4 });

  // Invalid/zero values in config or env must always fall back to built-in defaults (never unlimited).
  const sanitized = resolveRateLimitConfig({
    configRateLimit: {
      maxConcurrencyPerAccount: 0,
      maxConcurrencyByProvider: { anthropic: -3, google: 0, openai: Number.NaN },
    },
    env: {
      NEXUS_PROXY_MAX_CONCURRENCY: "0",
      NEXUS_PROXY_MAX_CONCURRENCY_ANTHROPIC: "-1",
      NEXUS_PROXY_MAX_CONCURRENCY_OPENAI: "abc",
      NEXUS_PROXY_MAX_CONCURRENCY_GOOGLE: "9999",
    },
  });
  assert.equal(sanitized.maxConcurrencyPerAccount, 6);
  assert.deepEqual(sanitized.maxConcurrencyByProvider, { anthropic: 6, openai: 6, google: 4 });

  // Config + env precedence: env overrides config file.
  const overridden = resolveRateLimitConfig({
    configRateLimit: { maxConcurrencyByProvider: { anthropic: 8, google: 5 } },
    env: { NEXUS_PROXY_MAX_CONCURRENCY_ANTHROPIC: "10" },
  });
  assert.equal(overridden.maxConcurrencyByProvider.anthropic, 10);
  assert.equal(overridden.maxConcurrencyByProvider.google, 5);
  assert.equal(overridden.maxConcurrencyByProvider.openai, 6);

  // Anthropic default = 6: slots 1..6 acquire immediately (including 3rd and 6th), 7th waits.
  const coord = createAccountRateLimitCoordinator({ minSpacingMs: 0, maxWaitMs: 2_000, randomIntFn: () => 0 });
  const anthKey = "account:anthropic:acc_anth_cap";
  const acquiredAnth = [];
  for (let i = 0; i < 6; i++) {
    const res = await coord.acquire({ accountKey: anthKey, provider: "anthropic", modelKey: "claude-opus-4-6" });
    assert.equal(res.acquired, true, `anthropic stream #${i + 1} must acquire immediately`);
    assert.equal(res.slotWaitedMs, 0, `anthropic stream #${i + 1} must not wait`);
    acquiredAnth.push(res);
  }
  let seventhSettled = false;
  const seventhPromise = coord.acquire({ accountKey: anthKey, provider: "anthropic", modelKey: "claude-opus-4-6" })
    .then((r) => { seventhSettled = true; return r; });
  await new Promise((r) => setTimeout(r, 35));
  assert.equal(seventhSettled, false, "7th concurrent anthropic stream must wait");
  acquiredAnth[0].release();
  const seventh = await seventhPromise;
  assert.equal(seventh.acquired, true);
  assert.ok(seventh.slotWaitedMs >= 20, `expected 7th stream slotWaitedMs >= 20, got ${seventh.slotWaitedMs}`);
  seventh.release();
  for (let i = 1; i < acquiredAnth.length; i++) acquiredAnth[i].release();

  // Google default = 4: slots 1..4 acquire immediately, 5th waits.
  const googKey = "account:google:acc_goog_cap";
  const acquiredGoog = [];
  for (let i = 0; i < 4; i++) {
    const res = await coord.acquire({ accountKey: googKey, provider: "google", modelKey: "gemini-2.5-pro" });
    assert.equal(res.acquired, true, `google stream #${i + 1} must acquire immediately`);
    assert.equal(res.slotWaitedMs, 0);
    acquiredGoog.push(res);
  }
  let fifthSettled = false;
  const fifthPromise = coord.acquire({ accountKey: googKey, provider: "google", modelKey: "gemini-2.5-pro" })
    .then((r) => { fifthSettled = true; return r; });
  await new Promise((r) => setTimeout(r, 35));
  assert.equal(fifthSettled, false, "5th concurrent google stream must wait");
  acquiredGoog[0].release();
  const fifth = await fifthPromise;
  assert.equal(fifth.acquired, true);
  assert.ok(fifth.slotWaitedMs >= 20);
  fifth.release();
  for (let i = 1; i < acquiredGoog.length; i++) acquiredGoog[i].release();

  // Invalid coordinator argument (0) still falls back to default (never unlimited).
  const zeroCoord = createAccountRateLimitCoordinator({ maxConcurrencyPerAccount: 0 });
  assert.equal(zeroCoord.maxConcurrencyForProvider("anthropic"), 6);
  assert.equal(zeroCoord.maxConcurrencyForProvider("google"), 4);
});

test("E2E: anthropic default cap admits 6 concurrent streams, 7th waits and logs proxy.slot.wait_summary, and upstream 429 cooldown still pauses siblings", async (t) => {
  let active = 0;
  let peakActive = 0;
  let heldCount = 0;
  const releaseHolders = [];
  let trigger429 = false;
  let callsAfter429 = 0;
  const hitTimesAfter429 = [];

  const upstream = createServer(async (_req, res) => {
    if (trigger429) {
      callsAfter429 += 1;
      hitTimesAfter429.push(Date.now());
      if (callsAfter429 === 1) {
        res.writeHead(429, { "content-type": "application/json", "retry-after": "0.14" });
        res.end('{"error":{"type":"rate_limit_error","message":"slow down"}}');
        return;
      }
      res.writeHead(200, { "content-type": "application/json" });
      res.end('{"ok":true}');
      return;
    }
    active += 1;
    peakActive = Math.max(peakActive, active);
    if (heldCount < 6) {
      heldCount += 1;
      await new Promise((resolve) => releaseHolders.push(resolve));
    }
    active -= 1;
    res.writeHead(200, { "content-type": "application/json" });
    res.end('{"ok":true}');
  });
  upstream.listen(0, "127.0.0.1");
  await once(upstream, "listening");
  t.after(() => upstream.close());

  let idx = 0;
  const logs = [];
  const model = createModelServer({
    state: {
      async admitModelRequest(_token, _digest, { expectedHarness }) {
        const id = ++idx;
        const controller = new AbortController();
        return {
          signal: controller.signal,
          binding: { bindingId: `b_cap_${id}`, harness: expectedHarness ?? "claude", accountRef: "acc_anth_e2e_6", agentId: `a_${id}`, sessionId: `s_${id}` },
          claim: () => ({ binding: { bindingId: `b_cap_${id}`, harness: expectedHarness ?? "claude", accountRef: "acc_anth_e2e_6", agentId: `a_${id}`, sessionId: `s_${id}` } }),
          release: () => {},
        };
      },
    },
    upstreams: { "anthropic.messages": { origin: `http://127.0.0.1:${upstream.address().port}`, basePath: "" } },
    allowLoopbackHttpForTests: true,
    onLog: (r) => logs.push(r),
    rateLimit: { enabled: true, minSpacingMs: 0, maxWaitMs: 5_000, randomIntFn: () => 0 },
    slotWaitSummaryBatchSize: 1,
  });
  model.listen(0, "127.0.0.1");
  await once(model, "listening");
  t.after(async () => { await model.closeModel(); model.close(); });

  const six = Array.from({ length: 6 }, (_, i) => postJson(
    model.address().port,
    `/a/${TOKEN_A}/claude/v1/messages`,
    { model: "claude-opus-4-6", messages: [{ role: "user", content: `stream-${i}` }] },
  ));
  for (let i = 0; i < 50 && releaseHolders.length < 6; i++) {
    await new Promise((r) => setTimeout(r, 10));
  }
  assert.equal(releaseHolders.length, 6, "all 6 concurrent anthropic streams must reach upstream immediately");
  assert.equal(peakActive, 6);

  // 7th stream must wait until one of the 6 releases.
  let seventhDone = false;
  const seventhP = postJson(
    model.address().port,
    `/a/${TOKEN_A}/claude/v1/messages`,
    { model: "claude-opus-4-6", messages: [{ role: "user", content: "stream-7" }] },
    { "x-nexus-trace-id": "tr_anth_7th" },
  ).then((r) => { seventhDone = true; return r; });
  await new Promise((r) => setTimeout(r, 45));
  assert.equal(seventhDone, false, "7th stream must wait behind 6 active streams");

  releaseHolders.shift()();
  const seventhResponse = await seventhP;
  assert.equal(seventhResponse.status, 200);
  while (releaseHolders.length > 0) releaseHolders.shift()();
  const rSix = await Promise.all(six);
  for (const r of rSix) assert.equal(r.status, 200);

  const summaryLog = logs.find((l) => l.event === "proxy.slot.wait_summary");
  assert.ok(summaryLog, "expected proxy.slot.wait_summary for successful slot wait");
  assert.equal(summaryLog.provider, "anthropic");
  assert.equal(summaryLog.account, "acc_anth_e2e_6");
  assert.equal(summaryLog.wait_count, 1);
  assert.ok(summaryLog.total_wait_ms >= 30, `expected total_wait_ms >= 30, got ${summaryLog.total_wait_ms}`);

  const req7 = logs.find((l) => l.event === "proxy.model.request" && l.trace_id === "tr_anth_7th");
  assert.ok(req7 && req7.slot_wait_ms >= 30, "expected slot_wait_ms on proxy.model.request");

  // Upstream 429 cooldown still pauses sibling requests even with cap=6.
  trigger429 = true;
  const c1 = postJson(model.address().port, `/a/${TOKEN_A}/claude/v1/messages`, { model: "claude-opus-4-6", messages: [{ role: "user", content: "cool-1" }] });
  await new Promise((r) => setTimeout(r, 25));
  const c2 = postJson(model.address().port, `/a/${TOKEN_A}/claude/v1/messages`, { model: "claude-opus-4-6", messages: [{ role: "user", content: "cool-2" }] });
  const [rc1, rc2] = await Promise.all([c1, c2]);
  assert.equal(rc1.status, 200);
  assert.equal(rc2.status, 200);
  assert.ok(hitTimesAfter429[1] - hitTimesAfter429[0] >= 100, "sibling must wait for shared 429 cooldown");
});
