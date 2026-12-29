import test from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { once } from "node:events";

import { createModelServer } from "../src/model-http.mjs";
import { createModelHookEngine } from "../src/model-hooks.mjs";
import { createMetricsCollector, createQuotaObserver } from "../src/quota-signals.mjs";
import { validateRequest } from "../src/protocol.mjs";
import {
  DEFAULT_PI_PROVIDER_UPSTREAMS,
  isKnownPiProvider,
  isPiProviderProtocolAllowed,
  resolvePiUpstream,
} from "../src/pi-executor.mjs";

const TOKEN_P = "e".repeat(64);

function makeState(binding) {
  return {
    async admitModelRequest(token, _bodyHash, { expectedHarness }) {
      if (token !== TOKEN_P) {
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

test("Pi multi-provider routing across anthropic.messages, openai.chat, and openai.responses with hooks, metrics, and passive quota", async () => {
  const hitsAnthropic = [];
  const hitsOpenAI = [];
  const hitsCodex = [];
  const hitsOpencode = [];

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

  const srvAnthropic = makeMockUpstream(hitsAnthropic, (_req, res) => {
    const sse = [
      `event: message_start\ndata: ${JSON.stringify({ type: "message_start", message: { usage: { input_tokens: 55, cache_read_input_tokens: 12, cache_creation_input_tokens: 4 } } })}\n\n`,
      `event: message_delta\ndata: ${JSON.stringify({ type: "message_delta", usage: { output_tokens: 11 } })}\n\n`,
    ].join("");
    res.writeHead(200, {
      "content-type": "text/event-stream",
      "anthropic-ratelimit-unified-5h-utilization": "0.18",
      "anthropic-ratelimit-unified-5h-status": "allowed",
    });
    res.end(sse);
  });

  const srvOpenAI = makeMockUpstream(hitsOpenAI, (_req, res) => {
    const sse = [
      `data: ${JSON.stringify({ choices: [{ delta: { content: "hi" } }] })}\n\n`,
      `data: ${JSON.stringify({ choices: [], usage: { prompt_tokens: 90, completion_tokens: 15, prompt_tokens_details: { cached_tokens: 20 } } })}\n\n`,
      `data: [DONE]\n\n`,
    ].join("");
    res.writeHead(200, {
      "content-type": "text/event-stream",
      "x-ratelimit-remaining-requests": "88",
      "x-ratelimit-remaining-tokens": "40000",
    });
    res.end(sse);
  });

  const srvCodex = makeMockUpstream(hitsCodex, (_req, res) => {
    const sse = `data: ${JSON.stringify({
      type: "response.completed",
      response: { usage: { input_tokens: 75, output_tokens: 13, input_tokens_details: { cached_tokens: 18 } } },
    })}\n\n`;
    res.writeHead(200, {
      "content-type": "text/event-stream",
      "x-codex-primary-used-percent": "29",
    });
    res.end(sse);
  });

  const srvOpencode = makeMockUpstream(hitsOpencode, (_req, res) => {
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ id: "msg_oc", usage: { input_tokens: 9, output_tokens: 3 } }));
  });

  for (const s of [srvAnthropic, srvOpenAI, srvCodex, srvOpencode]) {
    s.listen(0, "127.0.0.1");
    await once(s, "listening");
  }

  const binding = {
    bindingId: "6".repeat(32),
    agentId: "agent-pi-1",
    sessionId: "s_pi_1",
    runtimeId: "rt_pi_1",
    incarnation: 1,
    launchGeneration: 1,
    harness: "pi",
  };

  const hookEngine = createModelHookEngine({ enableMutations: true });
  hookEngine.registerBeforeRequestHook({
    hookId: "pi-inject",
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
          content: { kind: "text", text: `[PI:${protocol}] ${target.content.text}` },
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
        "anthropic.messages": { origin: `http://127.0.0.1:${srvAnthropic.address().port}`, basePath: "" },
        "openai.chat": { origin: `http://127.0.0.1:${srvOpenAI.address().port}`, basePath: "/v1" },
        "openai.responses": { origin: `http://127.0.0.1:${srvCodex.address().port}`, basePath: "/backend-api/codex" },
      },
      piProviderUpstreams: {
        anthropic: { origin: `http://127.0.0.1:${srvAnthropic.address().port}`, basePath: "" },
        openai: { origin: `http://127.0.0.1:${srvOpenAI.address().port}`, basePath: "/v1" },
        "openai-codex": { origin: `http://127.0.0.1:${srvCodex.address().port}`, basePath: "/backend-api/codex" },
        opencode: { origin: `http://127.0.0.1:${srvOpencode.address().port}`, basePath: "/zen/v1" },
      },
      hookEngine,
      quotaObserver,
      metricsCollector,
    });
    server.listen(0, "127.0.0.1");
    await once(server, "listening");
    const base = `http://127.0.0.1:${server.address().port}/a/${TOKEN_P}/pi`;

    // 1. Anthropic
    const anthropicResponse = await fetch(`${base}/anthropic/v1/messages`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ model: "claude-sonnet-4-6", messages: [{ role: "user", content: "hello ant" }] }),
    });
    assert.equal(anthropicResponse.status, 200);
    await anthropicResponse.text();
    assert.equal(hitsAnthropic.length, 1);
    assert.equal(hitsAnthropic[0].url, "/v1/messages");
    assert.equal(hitsAnthropic[0].body.messages[0].content, "[PI:anthropic.messages] hello ant");

    // 2. OpenAI Chat Completions
    const openaiResponse = await fetch(`${base}/openai/chat/completions`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ model: "gpt-4o", messages: [{ role: "user", content: "hello oai" }] }),
    });
    assert.equal(openaiResponse.status, 200);
    await openaiResponse.text();
    assert.equal(hitsOpenAI.length, 1);
    assert.equal(hitsOpenAI[0].url, "/v1/chat/completions");
    assert.equal(hitsOpenAI[0].body.messages[0].content, "[PI:openai.chat] hello oai");

    // 3. OpenAI Codex Responses
    const codexResponse = await fetch(`${base}/openai-codex/responses`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ model: "gpt-5.3-codex", input: [{ role: "user", content: [{ type: "input_text", text: "hello cx" }] }] }),
    });
    assert.equal(codexResponse.status, 200);
    await codexResponse.text();
    assert.equal(hitsCodex.length, 1);
    assert.equal(hitsCodex[0].url, "/backend-api/codex/responses");
    assert.equal(hitsCodex[0].body.input[0].content[0].text, "[PI:openai.responses] hello cx");

    // 4. opencode Anthropic path dedup
    const opencodeResponse = await fetch(`${base}/opencode/v1/messages`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ model: "minimax-m2.7", messages: [{ role: "user", content: "hello oc" }] }),
    });
    assert.equal(opencodeResponse.status, 200);
    await opencodeResponse.text();
    assert.equal(hitsOpencode.length, 1);
    assert.equal(hitsOpencode[0].url, "/zen/v1/messages");

    const m = metricsCollector.getAgentMetrics("pi", "agent-pi-1");
    assert.ok(m);
    assert.equal(m.requestsTotal, 4);
    assert.equal(m.errorsTotal, 0);
    assert.equal(m.inputTokensTotal, 55 + 90 + 75 + 9);
    assert.equal(m.outputTokensTotal, 11 + 15 + 13 + 3);
    assert.equal(m.cacheReadTokensTotal, 12 + 20 + 18);
    assert.equal(m.cacheCreationTokensTotal, 4);

    const quotas = quotaObserver.snapshot();
    assert.ok(quotas.some((q) => q.harness === "pi" && q.windows.some((w) => w.window === "primary" && w.usedPercent === 29)));

    // 5. Security: unknown provider rejected with 400
    const badProvider = await fetch(`${base}/evil/chat/completions`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ messages: [] }),
    });
    assert.equal(badProvider.status, 400);
    assert.equal((await badProvider.json()).error.code, "proxy_protocol_invalid");

    // 6. Security: disallowed protocol for provider rejected with 400
    const badProto = await fetch(`${base}/anthropic/chat/completions`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ messages: [] }),
    });
    assert.equal(badProto.status, 400);
    assert.equal((await badProto.json()).error.code, "proxy_protocol_invalid");

    // 7. Security: unconfigured known provider fails closed with 503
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
    for (const s of [srvAnthropic, srvOpenAI, srvCodex, srvOpencode]) {
      s.closeAllConnections?.();
    }
    await Promise.all([srvAnthropic, srvOpenAI, srvCodex, srvOpencode].map((s) => new Promise((r) => s.close(r))));
  }
});

test("Pi control schema accepts binding.pi and executor rejects unknown providers", () => {
  assert.equal(isKnownPiProvider("anthropic"), true);
  assert.equal(isKnownPiProvider("openai-codex"), true);
  assert.equal(isKnownPiProvider("evil"), false);
  assert.equal(isPiProviderProtocolAllowed("anthropic", "anthropic.messages"), true);
  assert.equal(isPiProviderProtocolAllowed("anthropic", "openai.chat"), false);
  assert.equal(resolvePiUpstream({ providerId: "evil", protocol: "openai.chat", providerDestinations: DEFAULT_PI_PROVIDER_UPSTREAMS }), null);

  validateRequest("launch", {
    binding: {
      bindingId: "7".repeat(32),
      agentId: "agent-pi-schema",
      sessionId: "s_pi_schema",
      runtimeId: "rt_pi_schema",
      incarnation: 1,
      launchGeneration: 1,
      harness: "pi",
    },
    routeToken: "f".repeat(64),
    ownershipRevision: 1,
    leaseExpiresAtMs: Date.now() + 60_000,
    nativeInstanceDigest: null,
    protocol: "openai.chat",
    routeSuffix: "pi",
  });
});
