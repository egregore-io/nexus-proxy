import assert from "node:assert/strict";
import { createServer, request as httpRequest } from "node:http";
import { once } from "node:events";
import test from "node:test";
import { createModelServer } from "./model-server.mjs";
import { ProxyControlError } from "../src/control-auth.mjs";

const TOKEN = "cd".repeat(32);

async function listen(server) {
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  return `http://127.0.0.1:${server.address().port}`;
}

async function close(server) {
  await server.closeModel?.();
  server.closeAllConnections();
  if (server.listening) await new Promise((resolve) => server.close(resolve));
}

function send(origin, method, path, body = null, headers = {}) {
  return new Promise((resolve, reject) => {
    const buf = body === null ? null : Buffer.from(body, "utf8");
    const req = httpRequest(
      origin + path,
      {
        method,
        agent: false,
        headers: {
          ...(buf !== null
            ? { "content-type": "application/json", "content-length": String(buf.length) }
            : {}),
          ...headers,
        },
      },
      (res) => {
        const chunks = [];
        res.on("data", (chunk) => chunks.push(chunk));
        res.once("error", reject);
        res.once("end", () =>
          resolve({
            status: res.statusCode,
            headers: res.headers,
            body: Buffer.concat(chunks),
          }),
        );
      },
    );
    req.once("error", reject);
    if (buf !== null) req.end(buf);
    else req.end();
  });
}

function fakeState({ harness, accountRef, bindingId = "33".repeat(16) }) {
  return {
    async admitModelRequest(_value, _digest, { signal }) {
      const controller = new AbortController();
      const abort = () => controller.abort();
      signal.addEventListener("abort", abort, { once: true });
      let claimed = false;
      return {
        requestId: "44".repeat(16),
        signal: controller.signal,
        claim() {
          if (claimed || controller.signal.aborted) {
            throw new ProxyControlError("proxy_unavailable");
          }
          claimed = true;
          return {
            binding: {
              bindingId,
              agentId: "agt_quota",
              sessionId: "s_quota",
              harness,
              accountRef,
            },
          };
        },
        release() {
          signal.removeEventListener("abort", abort);
        },
      };
    },
  };
}

test("Antigravity fetchAvailableModels populates contextWindowTokens on usage_observed and retrieveUserQuotaSummary emits quota_observed", async (t) => {
  const upstream = createServer((req, res) => {
    req.resume();
    req.once("end", () => {
      if (req.url === "/v1internal:fetchAvailableModels") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            models: {
              "gemini-3.1-pro-high": {
                maxTokens: 1_048_576,
                description: "SENSITIVE-DESCRIPTION-NEVER-STORED",
              },
              "claude-opus-4-6-thinking": {
                inputTokenLimit: 200_000,
              },
            },
          }),
        );
        return;
      }
      if (req.url === "/v1internal:retrieveUserQuotaSummary") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            groups: [
              {
                groupId: "group-a",
                name: "Gemini 3 Pro",
                buckets: [
                  {
                    window: "5h",
                    remainingFraction: 0.72,
                    resetTime: "2026-12-18T00:00:00Z",
                  },
                  { window: "weekly", remainingFraction: 0.6 },
                ],
              },
              {
                name: "Claude and GPT",
                buckets: [
                  { window: "weekly", remainingFraction: 0.4 },
                  { window: "5h", remainingFraction: 0.2 },
                ],
              },
            ],
          }),
        );
        return;
      }
      res.writeHead(200, { "content-type": "application/json" });
      res.end(
        JSON.stringify({
          response: {
            modelVersion: "gemini-3.1-pro-high",
            candidates: [{ content: { parts: [{ text: "SECRET-MODEL-OUTPUT" }] } }],
            usageMetadata: {
              promptTokenCount: 120_000,
              cachedContentTokenCount: 30_000,
              candidatesTokenCount: 1_500,
            },
          },
        }),
      );
    });
  });
  const upstreamOrigin = await listen(upstream);
  t.after(() => close(upstream));

  const events = [];
  const proxy = createModelServer({
    state: fakeState({ harness: "agy", accountRef: "acc_agy_quota" }),
    upstreams: { "google.cloudcode": { origin: upstreamOrigin, basePath: "" } },
    allowLoopbackHttpForTests: true,
    onEvent: (ev) => events.push(ev),
  });
  const proxyOrigin = await listen(proxy);
  t.after(() => close(proxy));

  const modelsRes = await send(
    proxyOrigin,
    "POST",
    `/a/${TOKEN}/antigravity/v1internal:fetchAvailableModels`,
    JSON.stringify({}),
    { authorization: "Bearer SECRET-GOOGLE-OAUTH-TOKEN" },
  );
  assert.equal(modelsRes.status, 200);

  const quotaRes = await send(
    proxyOrigin,
    "POST",
    `/a/${TOKEN}/antigravity/v1internal:retrieveUserQuotaSummary`,
    JSON.stringify({}),
    { authorization: "Bearer SECRET-GOOGLE-OAUTH-TOKEN" },
  );
  assert.equal(quotaRes.status, 200);

  const genRes = await send(
    proxyOrigin,
    "POST",
    `/a/${TOKEN}/antigravity/v1internal:generateContent`,
    JSON.stringify({ model: "gemini-3.1-pro-high", request: { contents: [{ role: "user", parts: [{ text: "SECRET-PROMPT" }] }] } }),
    { authorization: "Bearer SECRET-GOOGLE-OAUTH-TOKEN" },
  );
  assert.equal(genRes.status, 200);

  const quotaEv = events.find((e) => e.kind === "quota_observed");
  assert.ok(quotaEv, "expected quota_observed from retrieveUserQuotaSummary");
  assert.equal(quotaEv.accountRef, "acc_agy_quota");
  assert.deepEqual(quotaEv.windows.map((w) => [w.window, w.usedPercent]), [
    ["Gemini 3 Pro · 5h", 28],
    ["Gemini 3 Pro · weekly", 40],
    ["Claude and GPT · weekly", 60],
    ["Claude and GPT · 5h", 80],
  ]);

  const usageEv = events.find((e) => e.kind === "usage_observed");
  assert.ok(usageEv, "expected usage_observed from generateContent");
  assert.equal(usageEv.model, "gemini-3.1-pro-high");
  assert.equal(usageEv.contextWindowTokens, 1_048_576);
  assert.equal(usageEv.inputTokens, 120_000);
  assert.equal(usageEv.cacheReadTokens, 30_000);

  const serialized = JSON.stringify(events);
  assert.ok(!serialized.includes("SECRET-PROMPT"));
  assert.ok(!serialized.includes("SECRET-MODEL-OUTPUT"));
  assert.ok(!serialized.includes("SECRET-GOOGLE-OAUTH-TOKEN"));
  assert.ok(!serialized.includes("SENSITIVE-DESCRIPTION"));
});

test("Claude GET /api/oauth/usage emits normalized quota_observed and rejects non-allowlisted paths", async (t) => {
  const seenUrls = [];
  const upstream = createServer((req, res) => {
    seenUrls.push(`${req.method} ${req.url}`);
    req.resume();
    req.once("end", () => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(
        JSON.stringify({
          five_hour: { utilization: 37.5, resets_at: "2026-12-17T15:00:00Z" },
          seven_day: { utilization: 61.0, resets_at: "2026-12-24T00:00:00Z" },
          seven_day_sonnet: { utilization: 12.0, resets_at: "2026-12-24T00:00:00Z" },
          extra_usage: { is_enabled: true, utilization: 15.0 },
        }),
      );
    });
  });
  const upstreamOrigin = await listen(upstream);
  t.after(() => close(upstream));

  const events = [];
  const proxy = createModelServer({
    state: fakeState({ harness: "claude", accountRef: "acc_claude_quota" }),
    upstreams: { "anthropic.messages": { origin: upstreamOrigin, basePath: "" } },
    allowLoopbackHttpForTests: true,
    onEvent: (ev) => events.push(ev),
  });
  const proxyOrigin = await listen(proxy);
  t.after(() => close(proxy));

  const okRes = await send(
    proxyOrigin,
    "GET",
    `/a/${TOKEN}/claude/api/oauth/usage?skip_spend=1`,
    null,
    { authorization: "Bearer SECRET-CLAUDE-OAUTH-TOKEN", "anthropic-beta": "oauth-2025-04-20" },
  );
  assert.equal(okRes.status, 200);
  assert.deepEqual(seenUrls, ["GET /api/oauth/usage?skip_spend=1"]);

  // POST to /api/oauth/usage and arbitrary unallowlisted paths must fail closed.
  const badMethod = await send(proxyOrigin, "POST", `/a/${TOKEN}/claude/api/oauth/usage`, "{}");
  assert.equal(badMethod.status, 400);
  const badPath = await send(proxyOrigin, "GET", `/a/${TOKEN}/claude/api/oauth/profile`);
  assert.equal(badPath.status, 400);

  const quotaEv = events.find((e) => e.kind === "quota_observed");
  assert.ok(quotaEv, "expected quota_observed from /api/oauth/usage");
  assert.equal(quotaEv.accountRef, "acc_claude_quota");
  assert.deepEqual(
    quotaEv.windows.map((w) => [w.window, w.usedPercent]),
    [
      ["5h", 37.5],
      ["7d", 61],
      ["7d_sonnet", 12],
      ["extra_usage", 15],
    ],
  );
  assert.ok(!JSON.stringify(events).includes("SECRET-CLAUDE-OAUTH-TOKEN"));
});

test("Codex GET /wham/usage emits quota_observed and GET /v1/models populates contextWindowTokens", async (t) => {
  const seenUrls = [];
  const upstream = createServer((req, res) => {
    seenUrls.push(`${req.method} ${req.url}`);
    req.resume();
    req.once("end", () => {
      if (req.url === "/backend-api/wham/usage") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            email: "user@example.com",
            rate_limit: {
              primary_window: {
                used_percent: 24,
                limit_window_seconds: 18_000,
                reset_at: 1_800_003_600,
              },
              secondary_window: {
                used_percent: 52,
                limit_window_seconds: 604_800,
                reset_at: 1_800_600_000,
              },
            },
          }),
        );
        return;
      }
      if (req.url === "/backend-api/codex/models") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            models: [{ slug: "gpt-5.4", context_window: 272_000 }],
          }),
        );
        return;
      }
      res.writeHead(200, { "content-type": "application/json" });
      res.end(
        JSON.stringify({
          model: "gpt-5.4",
          usage: {
            input_tokens: 45_000,
            output_tokens: 900,
            input_tokens_details: { cached_tokens: 12_000 },
          },
        }),
      );
    });
  });
  const upstreamOrigin = await listen(upstream);
  t.after(() => close(upstream));

  const events = [];
  const proxy = createModelServer({
    state: fakeState({ harness: "codex", accountRef: "acc_codex_quota" }),
    upstreams: { "openai.responses": { origin: upstreamOrigin, basePath: "/v1" } },
    codexChatgptUpstream: { origin: upstreamOrigin, basePath: "/backend-api/codex" },
    allowLoopbackHttpForTests: true,
    onEvent: (ev) => events.push(ev),
  });
  const proxyOrigin = await listen(proxy);
  t.after(() => close(proxy));

  const chatgptHeaders = {
    authorization: "Bearer SECRET-CHATGPT-OAUTH-JWT",
    "chatgpt-account-id": "acct_secret_123",
  };
  const whamRes = await send(proxyOrigin, "GET", `/a/${TOKEN}/codex/v1/wham/usage`, null, chatgptHeaders);
  assert.equal(whamRes.status, 200);
  const modelsRes = await send(proxyOrigin, "GET", `/a/${TOKEN}/codex/v1/models`, null, chatgptHeaders);
  assert.equal(modelsRes.status, 200);
  const respRes = await send(
    proxyOrigin,
    "POST",
    `/a/${TOKEN}/codex/v1/responses`,
    JSON.stringify({ model: "gpt-5.4", input: [] }),
    chatgptHeaders,
  );
  assert.equal(respRes.status, 200);

  assert.deepEqual(seenUrls, [
    "GET /backend-api/wham/usage",
    "GET /backend-api/codex/models",
    "POST /backend-api/codex/responses",
  ]);

  const quotaEv = events.find((e) => e.kind === "quota_observed");
  assert.ok(quotaEv, "expected quota_observed from /wham/usage");
  assert.equal(quotaEv.accountRef, "acc_codex_quota");
  assert.deepEqual(
    quotaEv.windows.map((w) => [w.window, w.usedPercent, w.windowSeconds]),
    [
      ["primary", 24, 18_000],
      ["secondary", 52, 604_800],
    ],
  );

  const usageEv = events.find((e) => e.kind === "usage_observed");
  assert.ok(usageEv, "expected usage_observed from /responses");
  assert.equal(usageEv.model, "gpt-5.4");
  assert.equal(usageEv.contextWindowTokens, 272_000);

  const serialized = JSON.stringify(events);
  assert.ok(!serialized.includes("SECRET-CHATGPT-OAUTH-JWT"));
  assert.ok(!serialized.includes("user@example.com"));
});

test("working agents share one stale quota refresh per account with the selected Google sign-in", async (t) => {
  const reads = [];
  const upstream = createServer((req, res) => {
    req.resume();
    res.setHeader("content-type", "application/json");
    if (req.url === "/v1internal:retrieveUserQuotaSummary") {
      reads.push(req.headers.authorization);
      res.end(JSON.stringify({ groups: [{ name: "Gemini", buckets: [{ window: "weekly", remainingFraction: 0.41 }] }] }));
    } else {
      res.end(JSON.stringify({ response: { modelVersion: "gemini", candidates: [] } }));
    }
  });
  const origin = await listen(upstream);
  t.after(() => close(upstream));
  const events = [];
  let clock = Date.now();
  const proxy = createModelServer({
    now: () => clock,
    state: {
      async admitModelRequest(token, digest, options) {
        const agentId = token[0];
        const accountRef = agentId === "c" ? "acc_work" : "acc_personal";
        const permit = await fakeState({ harness: "agy", accountRef, bindingId: token.slice(0, 32) })
          .admitModelRequest(token, digest, options);
        const binding = { ...permit.claim().binding, agentId, sessionId: "session_" + agentId };
        return { ...permit, binding, claim: () => ({ binding }) };
      },
    },
    upstreams: { "google.cloudcode": { origin, basePath: "" } },
    allowLoopbackHttpForTests: true,
    proxyRequestEvaluator: async ({ agentId }) => agentId === "c"
      ? { allow: true, accountRef: "acc_work", headersSet: { Authorization: "Bearer work" } }
      : { allow: true, accountRef: "acc_personal" },
    onEvent: event => { if (event.kind === "quota_observed") events.push(event); },
  });
  const local = await listen(proxy);
  t.after(() => close(proxy));
  const post = (agent, call = "generateContent") => send(local, "POST",
    `/a/${agent.repeat(64)}/antigravity/v1internal:${call}`,
    JSON.stringify({ model: "gemini", request: {} }), { authorization: "Bearer personal" });
  await post("a", "retrieveUserQuotaSummary");
  await post("c", "retrieveUserQuotaSummary");
  clock += 600_000;
  await post("b");
  assert.deepEqual(reads, ["Bearer personal", "Bearer work"]);
  clock++;
  await Promise.all([post("a"), post("b")]);
  await post("c");
  await t.waitFor(() => events.length >= 4, { timeout: 2000 });
  await post("b");
  assert.deepEqual(reads, ["Bearer personal", "Bearer work", "Bearer personal", "Bearer work"]);
  assert.deepEqual(events.slice(2).map(e => e.accountRef).sort(), ["acc_personal", "acc_work"]);
  assert.equal(events[2].windows[0].window, "Gemini · weekly");
});
