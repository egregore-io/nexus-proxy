import test from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { gzipSync } from "node:zlib";
import { once } from "node:events";

import { createModelServer } from "../src/model-http.mjs";
import { createModelHookEngine } from "../src/model-hooks.mjs";
import { createMetricsCollector, createQuotaObserver } from "../src/quota-signals.mjs";
import { extractOpenAiChatUsage } from "../src/opencode-executor.mjs";

const TOKEN_A = "b".repeat(64);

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

test("OpenCode /chat/completions and /responses hooks, turn-boundary injection, gzip usage metering, and GET /models passthrough", async () => {
  const observed = [];
  const upstream = createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const bodyStr = Buffer.concat(chunks).toString("utf8");
      observed.push({
        method: req.method,
        url: req.url,
        auth: req.headers.authorization,
        body: bodyStr ? JSON.parse(bodyStr) : null,
      });
      if (req.url === "/v1/models") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ data: [{ id: "gpt-4o-mini" }] }));
        return;
      }
      if (req.url === "/v1/chat/completions") {
        const sse = [
          `data: ${JSON.stringify({ choices: [{ delta: { content: "ok" } }] })}\n\n`,
          `data: ${JSON.stringify({
            choices: [],
            usage: { prompt_tokens: 90, completion_tokens: 18, prompt_tokens_details: { cached_tokens: 20 } },
          })}\n\n`,
          `data: [DONE]\n\n`,
        ].join("");
        const gz = gzipSync(Buffer.from(sse, "utf8"));
        res.writeHead(200, {
          "content-type": "text/event-stream",
          "content-encoding": "gzip",
          "content-length": String(gz.length),
          "x-ratelimit-remaining-requests": "99",
          "x-ratelimit-remaining-tokens": "50000",
        });
        res.end(gz);
        return;
      }
      // /v1/responses
      const sse = [
        `data: ${JSON.stringify({
          type: "response.completed",
          response: { usage: { input_tokens: 110, output_tokens: 25, input_tokens_details: { cached_tokens: 30 } } },
        })}\n\n`,
      ].join("");
      res.writeHead(200, { "content-type": "text/event-stream" });
      res.end(sse);
    });
  });
  upstream.listen(0, "127.0.0.1");
  await once(upstream, "listening");
  const upstreamPort = upstream.address().port;

  const binding = {
    bindingId: "3".repeat(32),
    agentId: "agent-oc-1",
    sessionId: "sess-oc-1",
    runtimeId: "rt-oc-1",
    incarnation: 1,
    launchGeneration: 1,
    harness: "opencode",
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
    editId: "rag-oc-1",
    bindingId: binding.bindingId,
    turnId: "turn-1",
    content: "[PASSIVE_RAG_OC]",
  });
  hookEngine.registerBeforeRequestHook({
    hookId: "oc-prefix",
    required: true,
    handler: ({ protocol, textParts }) => {
      assert.equal(protocol, "openai.chat");
      assert.equal(textParts.length, 1);
      return {
        decision: "edit",
        edits: [
          {
            kind: "replace_text",
            partId: textParts[0].partId,
            expectedSha256: textParts[0].sha256,
            content: { kind: "text", text: "[OC_EDITED] " + textParts[0].content.text },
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
      "openai.chat": { origin: `http://127.0.0.1:${upstreamPort}`, basePath: "/v1" },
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
    // 1) Chat Completions
    const chatRes = await fetch(
      `http://127.0.0.1:${proxyPort}/a/${TOKEN_A}/opencode/v1/chat/completions`,
      {
        method: "POST",
        headers: { "content-type": "application/json", authorization: "Bearer native-oc-key" },
        body: JSON.stringify({
          model: "gpt-4o-mini",
          messages: [
            { role: "system", content: "Base system." },
            { role: "user", content: "Hello chat" },
            { role: "assistant", tool_calls: [{ id: "tc1", type: "function", function: { name: "read", arguments: "{}" } }] },
          ],
        }),
      },
    );
    assert.equal(chatRes.status, 200);
    await chatRes.text();

    // 2) Responses API
    const respRes = await fetch(
      `http://127.0.0.1:${proxyPort}/a/${TOKEN_A}/opencode/v1/responses`,
      {
        method: "POST",
        headers: { "content-type": "application/json", authorization: "Bearer native-oc-key" },
        body: JSON.stringify({
          model: "gpt-4o-mini",
          instructions: "Base inst.",
          input: [{ role: "user", content: [{ type: "input_text", text: "Hello responses" }] }],
        }),
      },
    );
    assert.equal(respRes.status, 200);
    await respRes.text();

    // 3) GET /models bypasses hooks
    const modelsRes = await fetch(`http://127.0.0.1:${proxyPort}/a/${TOKEN_A}/opencode/v1/models`);
    assert.equal(modelsRes.status, 200);
    await modelsRes.text();

    assert.equal(observed.length, 3);
    assert.equal(observed[0].auth, "Bearer native-oc-key");
    assert.equal(observed[0].body.messages[0].content, "Base system.");
    assert.deepEqual(observed[0].body.messages[1], { role: "user", content: "[PASSIVE_RAG_OC]" });
    assert.equal(observed[0].body.messages[2].content, "[OC_EDITED] Hello chat");
    assert.equal(observed[0].body.messages[3].tool_calls[0].id, "tc1");

    assert.equal(observed[1].body.instructions, "Base inst.");
    assert.equal(observed[1].body.input[0].role, "user");
    assert.equal(observed[1].body.input[0].content[0].text, "[PASSIVE_RAG_OC]");
    assert.equal(observed[1].body.input[1].content[0].text, "[OC_EDITED] Hello responses");

    const m = metricsCollector.getAgentMetrics("opencode", "agent-oc-1");
    assert.ok(m);
    assert.equal(m.requestsTotal, 3);
    assert.equal(m.inputTokensTotal, 200); // 90 + 110
    assert.equal(m.outputTokensTotal, 43); // 18 + 25
    assert.equal(m.cacheReadTokensTotal, 50); // 20 + 30

    const snap = quotaObserver.snapshot();
    assert.equal(snap.length, 1);
    assert.equal(snap[0].harness, "opencode");
    assert.equal(snap[0].windows[0].remainingRequests, 99);
    assert.equal(snap[0].windows[0].remainingTokens, 50000);
  } finally {
    await proxy.closeModel();
    proxy.close();
    upstream.close();
  }
});

test("fixed per-provider-id upstream map routes opencode-go and zai-coding-plan to separate upstreams and refuses unknown providers", async () => {
  const hitsA = [];
  const hitsB = [];
  const srvA = createServer((req, res) => {
    hitsA.push(req.url);
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ id: "a", usage: { prompt_tokens: 10, completion_tokens: 5 } }));
  });
  const srvB = createServer((req, res) => {
    hitsB.push(req.url);
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ id: "b", usage: { prompt_tokens: 20, completion_tokens: 7 } }));
  });
  srvA.listen(0, "127.0.0.1");
  srvB.listen(0, "127.0.0.1");
  await Promise.all([once(srvA, "listening"), once(srvB, "listening")]);

  const binding = {
    bindingId: "4".repeat(32),
    agentId: "agent-oc-multi",
    sessionId: "sess-oc-multi",
    runtimeId: "rt-oc-multi",
    incarnation: 1,
    launchGeneration: 1,
    harness: "opencode",
  };
  const proxy = createModelServer({
    state: makeState(binding),
    upstreams: {
      "openai.chat": { origin: `http://127.0.0.1:${srvA.address().port}`, basePath: "/default" },
    },
    opencodeProviderUpstreams: {
      "opencode-go": { origin: `http://127.0.0.1:${srvA.address().port}`, basePath: "/zen/go/v1" },
      "zai-coding-plan": { origin: `http://127.0.0.1:${srvB.address().port}`, basePath: "/api/coding/paas/v4" },
    },
    allowLoopbackHttpForTests: true,
  });
  proxy.listen(0, "127.0.0.1");
  await once(proxy, "listening");
  const proxyPort = proxy.address().port;

  try {
    const resGo = await fetch(
      `http://127.0.0.1:${proxyPort}/a/${TOKEN_A}/opencode/v1/opencode-go/chat/completions`,
      { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ model: "m", messages: [] }) },
    );
    assert.equal(resGo.status, 200);
    assert.equal((await resGo.json()).id, "a");

    const resZai = await fetch(
      `http://127.0.0.1:${proxyPort}/a/${TOKEN_A}/opencode/v1/zai-coding-plan/chat/completions`,
      { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ model: "m", messages: [] }) },
    );
    assert.equal(resZai.status, 200);
    assert.equal((await resZai.json()).id, "b");

    // Unknown/caller-steered provider ID fails closed
    const resEvil = await fetch(
      `http://127.0.0.1:${proxyPort}/a/${TOKEN_A}/opencode/v1/evil-host/chat/completions`,
      { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ model: "m", messages: [] }) },
    );
    assert.equal(resEvil.status, 400);
    assert.equal((await resEvil.json()).error.code, "proxy_protocol_invalid");

    // Known provider ID not configured in map fails closed (proxy_route_unenforceable -> 503)
    const resUnconf = await fetch(
      `http://127.0.0.1:${proxyPort}/a/${TOKEN_A}/opencode/v1/zai/chat/completions`,
      { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ model: "m", messages: [] }) },
    );
    assert.equal(resUnconf.status, 503);
    assert.equal((await resUnconf.json()).error.code, "proxy_route_unenforceable");

    assert.deepEqual(hitsA, ["/zen/go/v1/chat/completions"]);
    assert.deepEqual(hitsB, ["/api/coding/paas/v4/chat/completions"]);
  } finally {
    await proxy.closeModel();
    proxy.close();
    srvA.close();
    srvB.close();
  }
});

test("extractOpenAiChatUsage unit checks", () => {
  assert.deepEqual(
    extractOpenAiChatUsage({ usage: { prompt_tokens: 12, completion_tokens: 4, prompt_tokens_details: { cached_tokens: 5 } } }),
    { inputTokens: 12, outputTokens: 4, cacheReadTokens: 5, cacheCreationTokens: 0 },
  );
  assert.equal(extractOpenAiChatUsage({ usage: {} }), null);
});
