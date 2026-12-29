import test from "node:test";
import assert from "node:assert/strict";
import { createServer, request as httpRequest } from "node:http";
import { once } from "node:events";

import { createModelServer } from "../src/model-http.mjs";
import { createAccountRateLimitCoordinator } from "../src/rate-limit.mjs";

const TOKEN_AGY = "a".repeat(64);
const TOKEN_CLAUDE = "c".repeat(64);
const TOKEN_CODEX = "d".repeat(64);

function makeState() {
  const bindings = new Map([
    [TOKEN_AGY, {
      bindingId: "1".repeat(32),
      agentId: "agent-bypass-agy",
      sessionId: "sess-bypass-agy",
      runtimeId: "rt-bypass-agy",
      incarnation: 1,
      launchGeneration: 1,
      harness: "agy",
      accountRef: "acc_shared",
    }],
    [TOKEN_CLAUDE, {
      bindingId: "2".repeat(32),
      agentId: "agent-bypass-claude",
      sessionId: "sess-bypass-claude",
      runtimeId: "rt-bypass-claude",
      incarnation: 1,
      launchGeneration: 1,
      harness: "claude",
      accountRef: "acc_shared",
    }],
    [TOKEN_CODEX, {
      bindingId: "3".repeat(32),
      agentId: "agent-bypass-codex",
      sessionId: "sess-bypass-codex",
      runtimeId: "rt-bypass-codex",
      incarnation: 1,
      launchGeneration: 1,
      harness: "codex",
      accountRef: "acc_shared",
    }],
  ]);
  return {
    async admitModelRequest(token, _bodyHash, { expectedHarness }) {
      const binding = bindings.get(token);
      assert.ok(binding, "expected known route token");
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

function sendReq(port, method, path, body = null) {
  return new Promise((resolve, reject) => {
    const payload = body === null ? null : Buffer.from(JSON.stringify(body), "utf8");
    const headers = { authorization: "Bearer ya29.test_tok" };
    if (payload !== null) {
      headers["content-type"] = "application/json";
      headers["content-length"] = String(payload.length);
    }
    const started = performance.now();
    const req = httpRequest({ hostname: "127.0.0.1", port, method, path, headers }, (res) => {
      const chunks = [];
      res.on("data", (c) => chunks.push(c));
      res.on("end", () => resolve({
        status: res.statusCode,
        elapsedMs: performance.now() - started,
        body: Buffer.concat(chunks).toString("utf8"),
      }));
    });
    req.on("error", reject);
    if (payload !== null) req.end(payload);
    else req.end();
  });
}

test("auxiliary-call bypass: agy control/auth/metadata/quota calls bypass 250ms/concurrency-2 pacing even while generation slots are saturated", async (t) => {
  let releaseBlockedGens;
  const gensBlocked = new Promise((r) => { releaseBlockedGens = r; });
  let inFlightGens = 0;
  let twoGensInFlightResolve;
  const twoGensInFlight = new Promise((r) => { twoGensInFlightResolve = r; });

  const upstream = createServer((req, res) => {
    req.resume();
    req.on("end", async () => {
      if (req.url.includes("streamGenerateContent") || req.url.includes("generateContent")) {
        inFlightGens += 1;
        if (inFlightGens === 2) twoGensInFlightResolve();
        await gensBlocked;
      }
      const ok = JSON.stringify({ ok: true, url: req.url });
      res.writeHead(200, { "content-type": "application/json", "content-length": String(Buffer.byteLength(ok)) });
      res.end(ok);
    });
  });
  upstream.listen(0, "127.0.0.1");
  await once(upstream, "listening");
  t.after(() => upstream.close());
  const upPort = upstream.address().port;

  const baseCoordinator = createAccountRateLimitCoordinator({
    maxConcurrency: 2,
    minSpacingMs: 250,
    maxWaitMs: 5_000,
  });
  let acquireCount = 0;
  const wrappedCoordinator = {
    ...baseCoordinator,
    async acquire(opts) {
      acquireCount += 1;
      return baseCoordinator.acquire(opts);
    },
    recordSuccess: (...args) => baseCoordinator.recordSuccess(...args),
    recordRateLimit: (...args) => baseCoordinator.recordRateLimit(...args),
    jitteredWait: (...args) => baseCoordinator.jitteredWait(...args),
    sleep: (...args) => baseCoordinator.sleep(...args),
  };

  const emittedEvents = [];
  const server = createModelServer({
    state: makeState(),
    upstreams: {
      "google.cloudcode": { origin: `http://127.0.0.1:${upPort}`, basePath: "" },
      "anthropic.messages": { origin: `http://127.0.0.1:${upPort}`, basePath: "" },
      "openai.responses": { origin: `http://127.0.0.1:${upPort}`, basePath: "" },
    },
    allowLoopbackHttpForTests: true,
    rateLimit: wrappedCoordinator,
    onEvent: (ev) => emittedEvents.push(ev),
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => server.close());
  const proxyPort = server.address().port;

  // Saturate BOTH generation concurrency slots on `acc_shared`!
  const gen1 = sendReq(proxyPort, "POST", `/a/${TOKEN_AGY}/antigravity/v1internal:streamGenerateContent`, { model: "gemini" });
  const gen2 = sendReq(proxyPort, "POST", `/a/${TOKEN_AGY}/antigravity/v1internal:generateContent`, { model: "gemini" });
  await twoGensInFlight;
  assert.equal(acquireCount, 2, "both generation calls must acquire pacer slots");

  // Also put `acc_shared` into an active 10s cooldown to prove auxiliary calls never stall on cooldown either!
  baseCoordinator.recordRateLimit({ accountKey: "acc_shared", modelKey: "gemini", statusCode: 429, retryAfterMs: 10_000 });

  // Fire a burst of 10 concurrent auxiliary calls across agy, claude, and codex while both slots are held + cooldown active.
  const auxEndpoints = [
    ["POST", `/a/${TOKEN_AGY}/antigravity/v1internal:loadCodeAssist`, {}],
    ["POST", `/a/${TOKEN_AGY}/antigravity/v1internal:fetchAvailableModels`, {}],
    ["POST", `/a/${TOKEN_AGY}/antigravity/v1internal:fetchAdminControls`, {}],
    ["POST", `/a/${TOKEN_AGY}/antigravity/v1internal:listExperiments`, {}],
    ["POST", `/a/${TOKEN_AGY}/antigravity/v1internal:fetchUserInfo`, {}],
    ["POST", `/a/${TOKEN_AGY}/antigravity/v1internal:retrieveUserQuotaSummary`, {}],
    ["POST", `/a/${TOKEN_AGY}/antigravity/v1internal:onboardUser`, {}],
    ["POST", `/a/${TOKEN_AGY}/antigravity/v1internal:countTokens`, {}],
    ["GET", `/a/${TOKEN_CLAUDE}/claude/api/oauth/usage`, null],
    ["GET", `/a/${TOKEN_CODEX}/codex/v1/models`, null],
    ["GET", `/a/${TOKEN_CODEX}/codex/v1/wham/usage`, null],
  ];

  const burstStart = performance.now();
  const auxResults = await Promise.all(auxEndpoints.map(([m, p, b]) => sendReq(proxyPort, m, p, b)));
  const burstElapsedMs = performance.now() - burstStart;

  for (const r of auxResults) {
    assert.equal(r.status, 200);
  }
  assert.equal(acquireCount, 2, "0 auxiliary calls may enter rateLimitCoordinator.acquire()");
  assert.ok(burstElapsedMs < 200, `11 concurrent auxiliary calls should bypass 250ms pacing & 10s cooldown, took ${burstElapsedMs.toFixed(1)}ms`);

  // Release the two generation calls cleanly.
  releaseBlockedGens();
  const [r1, r2] = await Promise.all([gen1, gen2]);
  assert.equal(r1.status, 200);
  assert.equal(r2.status, 200);

  const inputSeenEvents = emittedEvents.filter((ev) => ev?.kind === "input_seen");
  assert.equal(
    inputSeenEvents.length,
    2,
    `only the 2 generation calls may emit input_seen (0 from the 11 auxiliary calls), got ${inputSeenEvents.length}`,
  );
});
