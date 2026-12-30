import test from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { gzipSync } from "node:zlib";
import { once } from "node:events";

import { createModelServer } from "../src/model-http.mjs";
import { createModelHookEngine } from "../src/model-hooks.mjs";
import { createMetricsCollector, createQuotaObserver } from "../src/quota-signals.mjs";
import {
  extractAntigravityQuotaSummary,
  extractAntigravityUsage,
  isAntigravityGenerationEndpoint,
  isAntigravityQuotaEndpoint,
} from "../src/antigravity-executor.mjs";

const TOKEN_A = "a".repeat(64);

function makeState(binding) {
  return {
    async admitModelRequest(token, _bodyHash, { expectedHarness }) {
      if (token !== TOKEN_A) {
        const err = new Error("proxy_route_unknown");
        err.code = "proxy_route_unknown";
        throw err;
      }
      if (expectedHarness !== binding.harness) {
        const err = new Error("proxy_binding_conflict");
        err.code = "proxy_binding_conflict";
        throw err;
      }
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

test("Antigravity CloudCode streamGenerateContent hooks, turn-boundary injection, gzip usage metering, and native auth passthrough", async () => {
  const observed = [];
  const upstream = createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      observed.push({
        method: req.method,
        url: req.url,
        auth: req.headers.authorization,
        body: JSON.parse(Buffer.concat(chunks).toString("utf8")),
      });
      const sse = [
        `data: ${JSON.stringify({ response: { candidates: [{ content: { parts: [{ text: "OK" }] } }] } })}\n\n`,
        `data: ${JSON.stringify({
          response: {
            candidates: [{ finishReason: "STOP" }],
            usageMetadata: {
              promptTokenCount: 120,
              candidatesTokenCount: 30,
              thoughtsTokenCount: 15,
              cachedContentTokenCount: 40,
            },
          },
        })}\n\n`,
      ].join("");
      const gz = gzipSync(Buffer.from(sse, "utf8"));
      res.writeHead(200, {
        "content-type": "text/event-stream",
        "content-encoding": "gzip",
        "content-length": String(gz.length),
      });
      res.end(gz);
    });
  });
  upstream.listen(0, "127.0.0.1");
  await once(upstream, "listening");
  const upstreamPort = upstream.address().port;

  const binding = {
    bindingId: "1".repeat(32),
    agentId: "agent-agy-1",
    sessionId: "sess-agy-1",
    runtimeId: "rt-agy-1",
    incarnation: 1,
    launchGeneration: 1,
    harness: "agy",
  };
  const hookEngine = createModelHookEngine({ enableMutations: true });
  hookEngine.setTurnBoundary({
    bindingId: binding.bindingId,
    runtimeId: binding.runtimeId,
    incarnation: binding.incarnation,
    turnId: "turn-1",
    phase: "start",
  });
  hookEngine.queueTurnBoundaryInjection({
    editId: "rag-1",
    bindingId: binding.bindingId,
    turnId: "turn-1",
    content: "[PASSIVE_RAG_AGY]",
  });
  hookEngine.registerBeforeRequestHook({
    hookId: "agy-prefix",
    required: true,
    handler: ({ protocol, textParts }) => {
      assert.equal(protocol, "google.cloudcode");
      assert.equal(textParts.length, 1);
      assert.equal(textParts[0].partId, "request.contents[0].parts[0].text");
      return {
        decision: "edit",
        edits: [
          {
            kind: "replace_text",
            partId: textParts[0].partId,
            expectedSha256: textParts[0].sha256,
            content: { kind: "text", text: "[EDITED] " + textParts[0].content.text },
          },
        ],
      };
    },
  });

  const quotaObserver = createQuotaObserver();
  const metricsCollector = createMetricsCollector({ quotaObserver });
  const proxy = createModelServer({
    state: makeState(binding),
    upstreams: {
      "google.cloudcode": { origin: `http://127.0.0.1:${upstreamPort}`, basePath: "" },
    },
    allowLoopbackHttpForTests: true,
    hookEngine,
    quotaObserver,
    metricsCollector,
  });
  proxy.listen(0, "127.0.0.1");
  await once(proxy, "listening");
  const proxyPort = proxy.address().port;

  try {
    const reqBody = {
      project: "projects/test",
      model: "gemini-3.1-pro-preview",
      request: {
        systemInstruction: { parts: [{ text: "Base system." }] },
        contents: [
          {
            role: "user",
            parts: [
              { text: "Hello agy" },
              { thought: true, text: "opaque thought", thoughtSignature: "sig-xyz" },
              { functionResponse: { name: "read_file", response: { ok: true } } },
            ],
          },
        ],
      },
    };
    const res = await fetch(
      `http://127.0.0.1:${proxyPort}/a/${TOKEN_A}/antigravity/v1internal:streamGenerateContent?alt=sse`,
      {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: "Bearer native-google-oauth-token",
        },
        body: JSON.stringify(reqBody),
      },
    );
    assert.equal(res.status, 200);
    const bodyText = await res.text();
    assert.match(bodyText, /"finishReason":"STOP"/);

    assert.equal(observed.length, 1);
    assert.equal(observed[0].url, "/v1internal:streamGenerateContent?alt=sse");
    assert.equal(observed[0].auth, "Bearer native-google-oauth-token");
    // systemInstruction untouched; turn-boundary injection prepended as user part
    assert.deepEqual(observed[0].body.request.systemInstruction.parts, [
      { text: "Base system." },
    ]);
    assert.match(observed[0].body.request.contents[0].parts[0].text, /\[PASSIVE_RAG_AGY\]/);
    // User text edited, while thought + signature + functionResponse untouched
    assert.equal(observed[0].body.request.contents[0].parts[1].text, "[EDITED] Hello agy");
    assert.deepEqual(observed[0].body.request.contents[0].parts[2], {
      thought: true,
      text: "opaque thought",
      thoughtSignature: "sig-xyz",
    });
    assert.deepEqual(observed[0].body.request.contents[0].parts[3], {
      functionResponse: { name: "read_file", response: { ok: true } },
    });

    const m = metricsCollector.getAgentMetrics("agy", "agent-agy-1");
    assert.ok(m);
    assert.equal(m.requestsTotal, 1);
    assert.equal(m.inputTokensTotal, 120);
    assert.equal(m.outputTokensTotal, 45); // 30 candidates + 15 thoughts
    assert.equal(m.cacheReadTokensTotal, 40);
  } finally {
    await proxy.closeModel();
    proxy.close();
    upstream.close();
  }
});

test("auxiliary CloudCode endpoints bypass hooks & retrieveUserQuotaSummary passively populates quotaObserver", async () => {
  let hookCalled = 0;
  const upstream = createServer((req, res) => {
    if (req.url === "/v1internal:retrieveUserQuotaSummary") {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(
        JSON.stringify({
          groups: [
            {
              groupId: "gemini-pro",
              buckets: [
                {
                  window: "5h",
                  remainingFraction: 0.75,
                  resetTime: "2026-12-13T12:00:00Z",
                },
              ],
            },
          ],
        }),
      );
      return;
    }
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ cloudaicompanionProject: "projects/demo" }));
  });
  upstream.listen(0, "127.0.0.1");
  await once(upstream, "listening");
  const upstreamPort = upstream.address().port;

  const binding = {
    bindingId: "2".repeat(32),
    agentId: "agent-agy-2",
    sessionId: "sess-agy-2",
    runtimeId: "rt-agy-2",
    incarnation: 1,
    launchGeneration: 1,
    harness: "agy",
  };
  const hookEngine = createModelHookEngine({ enableMutations: true });
  hookEngine.registerBeforeRequestHook({
    hookId: "must-not-run-on-aux",
    required: true,
    handler: () => {
      hookCalled += 1;
      throw new Error("should not run on auxiliary endpoints");
    },
  });

  const quotaObserver = createQuotaObserver();
  const metricsCollector = createMetricsCollector({ quotaObserver });
  const proxy = createModelServer({
    state: makeState(binding),
    upstreams: {
      "google.cloudcode": { origin: `http://127.0.0.1:${upstreamPort}`, basePath: "" },
    },
    allowLoopbackHttpForTests: true,
    hookEngine,
    quotaObserver,
    metricsCollector,
  });
  proxy.listen(0, "127.0.0.1");
  await once(proxy, "listening");
  const proxyPort = proxy.address().port;

  try {
    const loadRes = await fetch(
      `http://127.0.0.1:${proxyPort}/a/${TOKEN_A}/antigravity/v1internal:loadCodeAssist`,
      { method: "POST", headers: { "content-type": "application/json" }, body: "{}" },
    );
    assert.equal(loadRes.status, 200);
    assert.equal(hookCalled, 0);

    const quotaRes = await fetch(
      `http://127.0.0.1:${proxyPort}/a/${TOKEN_A}/antigravity/v1internal:retrieveUserQuotaSummary`,
      { method: "POST", headers: { "content-type": "application/json" }, body: "{}" },
    );
    assert.equal(quotaRes.status, 200);
    assert.equal(hookCalled, 0);

    const snap = quotaObserver.snapshot();
    assert.equal(snap.length, 1);
    assert.equal(snap[0].harness, "agy");
    assert.equal(snap[0].windows[0].window, "gemini-pro · 5h");
    assert.equal(snap[0].windows[0].usedPercent, 25);
    assert.equal(snap[0].windows[0].resetsAtUnixSec, Math.floor(Date.parse("2026-12-13T12:00:00Z") / 1000));
  } finally {
    await proxy.closeModel();
    proxy.close();
    upstream.close();
  }
});

test("Antigravity helper unit checks (endpoint classification, usage & quota extraction)", () => {
  assert.equal(isAntigravityGenerationEndpoint("/v1internal:streamGenerateContent?alt=sse"), true);
  assert.equal(isAntigravityGenerationEndpoint("/v1internal:generateContent"), true);
  assert.equal(isAntigravityGenerationEndpoint("/v1internal:loadCodeAssist"), false);
  assert.equal(isAntigravityQuotaEndpoint("/v1internal:retrieveUserQuotaSummary"), true);
  assert.equal(isAntigravityQuotaEndpoint("/v1internal:retrieveUserQuota"), true);
  assert.equal(isAntigravityQuotaEndpoint("/v1internal:countTokens"), false);

  assert.deepEqual(
    extractAntigravityUsage({
      usageMetadata: { promptTokenCount: 10, candidatesTokenCount: 5, thoughtsTokenCount: 2, cachedContentTokenCount: 3 },
    }),
    { inputTokens: 10, outputTokens: 7, cacheReadTokens: 3, cacheCreationTokens: 0 },
  );
  assert.equal(extractAntigravityUsage({ usageMetadata: {} }), null);
  assert.equal(extractAntigravityQuotaSummary({}).length, 0);
});
