import test from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { once } from "node:events";

import { createModelServer } from "../src/model-http.mjs";
import { createModelHookEngine } from "../src/model-hooks.mjs";
import { createMetricsCollector, createQuotaObserver } from "../src/quota-signals.mjs";
import { validateRequest } from "../src/protocol.mjs";
import {
  DEFAULT_HERMES_PROVIDER_UPSTREAMS,
  isHermesProviderProtocolAllowed,
  isKnownHermesProvider,
  resolveHermesUpstream,
} from "../src/hermes-executor.mjs";

const TOKEN_H = "c".repeat(64);

function makeState(binding) {
  return {
    async admitModelRequest(token, _bodyHash, { expectedHarness }) {
      if (token !== TOKEN_H) {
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

test("Hermes multi-provider routing across openai.chat, anthropic.messages, and openai.responses with hooks, metrics, and passive quota", async () => {
  const hitsOpenRouter = [];
  const hitsAnthropic = [];
  const hitsCodex = [];
  const hitsOpencodeZen = [];

  const makeMockUpstream = (sink, handler) =>
    createServer((req, res) => {
      const chunks = [];
      req.on("data", (c) => chunks.push(c));
      req.on("end", () => {
        const raw = Buffer.concat(chunks).toString("utf8");
        const body = raw ? JSON.parse(raw) : null;
        sink.push({ method: req.method, url: req.url, body });
        handler(req, res, body);
      });
    });

  const srvOpenRouter = makeMockUpstream(hitsOpenRouter, (_req, res) => {
    const sse = [
      `data: ${JSON.stringify({ choices: [{ delta: { content: "hi" } }] })}\n\n`,
      `data: ${JSON.stringify({ choices: [], usage: { prompt_tokens: 100, completion_tokens: 20, prompt_tokens_details: { cached_tokens: 10 } } })}\n\n`,
      `data: [DONE]\n\n`,
    ].join("");
    res.writeHead(200, {
      "content-type": "text/event-stream",
      "x-ratelimit-remaining-requests": "42",
      "x-ratelimit-remaining-tokens": "9000",
    });
    res.end(sse);
  });

  const srvAnthropic = makeMockUpstream(hitsAnthropic, (_req, res) => {
    const sse = [
      `event: message_start\ndata: ${JSON.stringify({ type: "message_start", message: { usage: { input_tokens: 60, cache_read_input_tokens: 15, cache_creation_input_tokens: 5 } } })}\n\n`,
      `event: message_delta\ndata: ${JSON.stringify({ type: "message_delta", usage: { output_tokens: 12 } })}\n\n`,
    ].join("");
    res.writeHead(200, {
      "content-type": "text/event-stream",
      "anthropic-ratelimit-unified-5h-utilization": "0.25",
      "anthropic-ratelimit-unified-5h-status": "allowed",
    });
    res.end(sse);
  });

  const srvCodex = makeMockUpstream(hitsCodex, (_req, res) => {
    const sse = `data: ${JSON.stringify({
      type: "response.completed",
      response: { usage: { input_tokens: 80, output_tokens: 14, input_tokens_details: { cached_tokens: 25 } } },
    })}\n\n`;
    res.writeHead(200, {
      "content-type": "text/event-stream",
      "x-codex-primary-used-percent": "33",
    });
    res.end(sse);
  });

  const srvOpencodeZen = makeMockUpstream(hitsOpencodeZen, (_req, res) => {
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ id: "msg_zen", usage: { input_tokens: 10, output_tokens: 4 } }));
  });

  for (const s of [srvOpenRouter, srvAnthropic, srvCodex, srvOpencodeZen]) {
    s.listen(0, "127.0.0.1");
    await once(s, "listening");
  }

  const binding = {
    bindingId: "4".repeat(32),
    agentId: "agent-hermes-1",
    sessionId: "s_hermes_1",
    runtimeId: "rt_hermes_1",
    incarnation: 1,
    launchGeneration: 1,
    harness: "hermes",
  };

  const hookEngine = createModelHookEngine({ enableMutations: true });
  hookEngine.registerBeforeRequestHook({
    hookId: "hermes-inject",
    required: true,
    handler: ({ protocol, textParts }) => {
      if (!textParts.length) return { decision: "pass" };
      const target = textParts[textParts.length - 1];
      return {
        decision: "edit",
        edits: [{
          kind: "replace_text",
          partId: target.partId,
          expectedSha256: target.sha256,
          content: { kind: "text", text: `[INJECT:${protocol}] ${target.content.text}` },
        }],
      };
    },
  });

  const quotaObserver = createQuotaObserver();
  const metricsCollector = createMetricsCollector({ quotaObserver });

  let server = null;
  try {
    server = createModelServer({
      state: makeState(binding),
      allowLoopbackHttpForTests: true,
      upstreams: {
        "openai.chat": { origin: `http://127.0.0.1:${srvOpenRouter.address().port}`, basePath: "/api/v1" },
        "anthropic.messages": { origin: `http://127.0.0.1:${srvAnthropic.address().port}`, basePath: "" },
        "openai.responses": { origin: `http://127.0.0.1:${srvCodex.address().port}`, basePath: "/backend-api/codex" },
      },
      hermesProviderUpstreams: {
        openrouter: { origin: `http://127.0.0.1:${srvOpenRouter.address().port}`, basePath: "/api/v1" },
        anthropic: { origin: `http://127.0.0.1:${srvAnthropic.address().port}`, basePath: "" },
        "openai-codex": { origin: `http://127.0.0.1:${srvCodex.address().port}`, basePath: "/backend-api/codex" },
        "opencode-zen": { origin: `http://127.0.0.1:${srvOpencodeZen.address().port}`, basePath: "/zen/v1" },
      },
      hookEngine,
      quotaObserver,
      metricsCollector,
    });
    server.listen(0, "127.0.0.1");
    await once(server, "listening");
    const base = `http://127.0.0.1:${server.address().port}/a/${TOKEN_H}/hermes`;
    // 1. OpenRouter (openai.chat)
    const openRouterResponse = await fetch(`${base}/openrouter/chat/completions`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ model: "openai/gpt-4o", messages: [{ role: "user", content: "hello or" }] }),
    });
    assert.equal(openRouterResponse.status, 200);
    await openRouterResponse.text();
    assert.equal(hitsOpenRouter.length, 1);
    assert.equal(hitsOpenRouter[0].url, "/api/v1/chat/completions");
    assert.equal(hitsOpenRouter[0].body.messages[0].content, "[INJECT:openai.chat] hello or");

    // 2. Anthropic (anthropic.messages)
    const anthropicResponse = await fetch(`${base}/anthropic/v1/messages`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ model: "claude-sonnet-4-6", messages: [{ role: "user", content: "hello claude" }] }),
    });
    assert.equal(anthropicResponse.status, 200);
    await anthropicResponse.text();
    assert.equal(hitsAnthropic.length, 1);
    assert.equal(hitsAnthropic[0].url, "/v1/messages");
    assert.equal(hitsAnthropic[0].body.messages[0].content, "[INJECT:anthropic.messages] hello claude");

    // 3. OpenAI Codex (openai.responses)
    const codexResponse = await fetch(`${base}/openai-codex/responses`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ model: "gpt-5.3-codex", input: [{ role: "user", content: [{ type: "input_text", text: "hello codex" }] }] }),
    });
    assert.equal(codexResponse.status, 200);
    await codexResponse.text();
    assert.equal(hitsCodex.length, 1);
    assert.equal(hitsCodex[0].url, "/backend-api/codex/responses");
    assert.equal(hitsCodex[0].body.input[0].content[0].text, "[INJECT:openai.responses] hello codex");

    // 4. opencode-zen Anthropic path dedup (`/zen/v1` + `/v1/messages` -> `/zen/v1/messages`)
    const opencodeZenResponse = await fetch(`${base}/opencode-zen/v1/messages`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ model: "minimax-m2.7", messages: [{ role: "user", content: "hello zen" }] }),
    });
    assert.equal(opencodeZenResponse.status, 200);
    await opencodeZenResponse.text();
    assert.equal(hitsOpencodeZen.length, 1);
    assert.equal(hitsOpencodeZen[0].url, "/zen/v1/messages");

    // Verify accumulated metrics across all 4 requests
    const m = metricsCollector.getAgentMetrics("hermes", "agent-hermes-1");
    assert.ok(m);
    assert.equal(m.requestsTotal, 4);
    assert.equal(m.errorsTotal, 0);
    assert.equal(m.inputTokensTotal, 100 + 60 + 80 + 10);
    assert.equal(m.outputTokensTotal, 20 + 12 + 14 + 4);
    assert.equal(m.cacheReadTokensTotal, 10 + 15 + 25);
    assert.equal(m.cacheCreationTokensTotal, 5);

    // Verify passive quota observed
    const quotas = quotaObserver.snapshot();
    assert.ok(quotas.some((q) => q.harness === "hermes" && q.windows.some((w) => w.window === "primary" && w.usedPercent === 33)));

    // 5. Security: unknown provider rejected with 400
    const badProvider = await fetch(`${base}/evil-host/chat/completions`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ messages: [] }),
    });
    assert.equal(badProvider.status, 400);
    assert.equal((await badProvider.json()).error.code, "proxy_protocol_invalid");

    // 6. Security: disallowed protocol for provider rejected with 400
    const badProto = await fetch(`${base}/openrouter/v1/messages`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ messages: [] }),
    });
    assert.equal(badProto.status, 400);
    assert.equal((await badProto.json()).error.code, "proxy_protocol_invalid");

    // 7. Security: known provider missing from configured upstreams fails closed with 503
    const unconfigured = await fetch(`${base}/zai/chat/completions`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ messages: [] }),
    });
    assert.equal(unconfigured.status, 503);
    assert.equal((await unconfigured.json()).error.code, "proxy_route_unenforceable");
  } finally {
    if (server) {
      await server.closeModel();
      server.closeAllConnections?.();
      await new Promise((r) => server.close(r));
    }
    for (const s of [srvOpenRouter, srvAnthropic, srvCodex, srvOpencodeZen]) {
      s.closeAllConnections?.();
    }
    await Promise.all([srvOpenRouter, srvAnthropic, srvCodex, srvOpencodeZen].map((s) => new Promise((r) => s.close(r))));
  }
});

test("Hermes control schema accepts binding.hermes and executor rejects unknown providers", () => {
  assert.equal(isKnownHermesProvider("openrouter"), true);
  assert.equal(isKnownHermesProvider("openai-codex"), true);
  assert.equal(isKnownHermesProvider("evil"), false);
  assert.equal(isHermesProviderProtocolAllowed("openrouter", "openai.chat"), true);
  assert.equal(isHermesProviderProtocolAllowed("openrouter", "anthropic.messages"), false);
  assert.equal(resolveHermesUpstream({ providerId: "evil", protocol: "openai.chat", providerDestinations: DEFAULT_HERMES_PROVIDER_UPSTREAMS }), null);

  validateRequest("launch", {
    binding: {
      bindingId: "5".repeat(32),
      agentId: "agent-hermes-schema",
      sessionId: "s_hermes_schema",
      runtimeId: "rt_hermes_schema",
      incarnation: 1,
      launchGeneration: 1,
      harness: "hermes",
    },
    routeToken: "d".repeat(64),
    ownershipRevision: 1,
    leaseExpiresAtMs: Date.now() + 60_000,
    nativeInstanceDigest: null,
    protocol: "openai.chat",
    routeSuffix: "hermes",
  });
});
