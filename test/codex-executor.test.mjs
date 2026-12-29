import test from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { once } from "node:events";
import { gzipSync, zstdCompressSync } from "node:zlib";
import { createModelServer } from "../src/model-http.mjs";
import { createModelHookEngine } from "../src/model-hooks.mjs";
import { createMetricsCollector, createQuotaObserver } from "../src/quota-signals.mjs";
import {
  extractCodexResponsesUsage,
  isChatGptCodexAuth,
  resolveCodexUpstream,
} from "../src/codex-executor.mjs";

const TOKEN = "c".repeat(64);
const BINDING = Object.freeze({
  bindingId: "11".repeat(16),
  agentId: "agent_codex_1",
  sessionId: "sess_codex_1",
  runtimeId: "rt_codex_1",
  incarnation: 1,
  harness: "codex",
  protocol: "openai.responses",
});

function makeState(binding = BINDING) {
  return {
    async admitModelRequest(token, _digest, { expectedHarness }) {
      if (token !== TOKEN) throw Object.assign(new Error("unknown"), { code: "proxy_route_unknown" });
      if (expectedHarness !== binding.harness) throw Object.assign(new Error("mismatch"), { code: "proxy_binding_conflict" });
      const controller = new AbortController();
      return {
        requestId: "req_1",
        signal: controller.signal,
        binding,
        claim: () => ({ binding, coreEpoch: 1, ownershipRevision: 1, nativeInstanceDigest: "22".repeat(32) }),
        release: () => {},
      };
    },
  };
}

async function listenServer(server) {
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  return server.address().port;
}

test("codex-executor: classifies ChatGPT OAuth vs OpenAI API-key auth without touching credentials", () => {
  assert.equal(isChatGptCodexAuth(["Authorization", "Bearer sk-proj-12345"]), false);
  assert.equal(isChatGptCodexAuth(["Authorization", "Bearer eyJhbGciOiJSUzI1NiJ9.payload.sig"]), true);
  assert.equal(
    isChatGptCodexAuth(["Authorization", "Bearer sk-proj-12345", "ChatGPT-Account-ID", "acct_123"]),
    true,
  );

  const apiDest = { origin: "https://api.openai.com", basePath: "/v1", tls: true };
  const cgDest = { origin: "https://chatgpt.com", basePath: "/backend-api/codex", tls: true };
  assert.equal(
    resolveCodexUpstream({ defaultDestination: apiDest, chatgptDestination: cgDest, rawHeaders: ["Authorization", "Bearer sk-1"] }),
    apiDest,
  );
  assert.equal(
    resolveCodexUpstream({ defaultDestination: apiDest, chatgptDestination: cgDest, rawHeaders: ["ChatGPT-Account-ID", "acct_9"] }),
    cgDest,
  );
});

test("codex-executor: extracts Responses API usage including cached_tokens", () => {
  const usage = extractCodexResponsesUsage({
    type: "response.completed",
    response: {
      usage: {
        input_tokens: 420,
        output_tokens: 55,
        input_tokens_details: { cached_tokens: 300 },
      },
    },
  });
  assert.deepEqual(usage, {
    inputTokens: 420,
    outputTokens: 55,
    cacheReadTokens: 300,
    cacheCreationTokens: 0,
  });
});

test("model-http: routes ChatGPT-auth Codex /responses, /responses/compact, and GET /models with hooks, zstd/gzip usage, and X-Codex quota headers", async (t) => {
  const seenChatgpt = [];
  const seenApi = [];

  const chatgptUpstream = createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      seenChatgpt.push({ method: req.method, url: req.url, headers: req.headers, body: Buffer.concat(chunks).toString("utf8") });
      if (req.method === "GET" && req.url === "/backend-api/codex/models") {
        const json = JSON.stringify({ data: [{ id: "gpt-5.4" }] });
        res.writeHead(200, { "content-type": "application/json", "content-length": Buffer.byteLength(json) });
        res.end(json);
        return;
      }
      if (req.url === "/backend-api/codex/responses/compact") {
        const json = JSON.stringify({ id: "cmp_1", output: [] });
        res.writeHead(200, { "content-type": "application/json", "content-length": Buffer.byteLength(json) });
        res.end(json);
        return;
      }
      const sse = [
        'event: response.output_text.delta\ndata: {"type":"response.output_text.delta","delta":"CANARY_OK"}\n\n',
        'event: response.completed\ndata: {"type":"response.completed","response":{"id":"resp_1","usage":{"input_tokens":321,"output_tokens":44,"input_tokens_details":{"cached_tokens":200}}}}\n\n',
      ].join("");
      const useZstd = typeof zstdCompressSync === "function";
      const encoded = useZstd ? zstdCompressSync(Buffer.from(sse)) : gzipSync(Buffer.from(sse));
      res.writeHead(200, {
        "content-type": "text/event-stream",
        "content-encoding": useZstd ? "zstd" : "gzip",
        "x-codex-primary-used-percent": "12",
        "x-codex-primary-reset-at": "1800000000",
        "x-codex-secondary-used-percent": "38",
        "x-codex-secondary-reset-at": "1800500000",
      });
      res.end(encoded);
    });
  });

  const apiUpstream = createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      seenApi.push({ method: req.method, url: req.url, headers: req.headers, body: Buffer.concat(chunks).toString("utf8") });
      const json = JSON.stringify({ id: "resp_api", usage: { input_tokens: 10, output_tokens: 5 } });
      res.writeHead(200, { "content-type": "application/json", "content-length": Buffer.byteLength(json) });
      res.end(json);
    });
  });

  const cgPort = await listenServer(chatgptUpstream);
  const apiPort = await listenServer(apiUpstream);
  t.after(() => { chatgptUpstream.close(); apiUpstream.close(); });

  const hookEngine = createModelHookEngine({ enableMutations: true });
  const quotaObserver = createQuotaObserver();
  const metricsCollector = createMetricsCollector({ quotaObserver });

  hookEngine.registerBeforeRequestHook({
    hookId: "codex-inject",
    required: true,
    handler: ({ protocol, textParts }) => {
      assert.equal(protocol, "openai.responses");
      const last = textParts[textParts.length - 1];
      return {
        decision: "edit",
        edits: [{
          kind: "replace_text",
          partId: last.partId,
          expectedSha256: last.sha256,
          content: { kind: "text", text: `[INJECTED] ${last.content.text}` },
        }],
      };
    },
  });

  const model = createModelServer({
    state: makeState(),
    allowLoopbackHttpForTests: true,
    upstreams: { "openai.responses": { origin: `http://127.0.0.1:${apiPort}`, basePath: "/v1" } },
    codexChatgptUpstream: { origin: `http://127.0.0.1:${cgPort}`, basePath: "/backend-api/codex" },
    hookEngine,
    quotaObserver,
    metricsCollector,
  });
  const modelPort = await listenServer(model);
  t.after(async () => { await model.closeModel(); model.close(); });

  // 1) ChatGPT-subscription /responses -> hits chatgptUpstream with injected text & preserves auth headers
  const responsesReply = await fetch(`http://127.0.0.1:${modelPort}/a/${TOKEN}/codex/v1/responses`, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      authorization: "Bearer eyJ.oauth.token",
      "chatgpt-account-id": "acct_sub_1",
      originator: "codex-tui",
    },
    body: JSON.stringify({
      model: "gpt-5.4",
      input: [
        { type: "function_call", call_id: "call_1", name: "read", arguments: "{}" },
        { type: "function_call_output", call_id: "call_1", output: "ok" },
        { type: "message", role: "user", content: [{ type: "input_text", text: "hello codex" }] },
      ],
    }),
  });
  assert.equal(responsesReply.status, 200);
  await responsesReply.arrayBuffer();
  assert.equal(seenChatgpt.length, 1);
  assert.equal(seenChatgpt[0].url, "/backend-api/codex/responses");
  assert.equal(seenChatgpt[0].headers["chatgpt-account-id"], "acct_sub_1");
  assert.equal(seenChatgpt[0].headers.authorization, "Bearer eyJ.oauth.token");
  const sentBody = JSON.parse(seenChatgpt[0].body);
  assert.equal(sentBody.input[0].call_id, "call_1");
  assert.equal(sentBody.input[2].content[0].text, "[INJECTED] hello codex");

  // 2) ChatGPT-subscription GET /models + POST /responses/compact (hooks bypassed)
  const rModels = await fetch(`http://127.0.0.1:${modelPort}/a/${TOKEN}/codex/v1/models`, {
    headers: { authorization: "Bearer eyJ.oauth.token", "chatgpt-account-id": "acct_sub_1" },
  });
  assert.equal(rModels.status, 200);
  assert.deepEqual(await rModels.json(), { data: [{ id: "gpt-5.4" }] });

  const rCompact = await fetch(`http://127.0.0.1:${modelPort}/a/${TOKEN}/codex/v1/responses/compact`, {
    method: "POST",
    headers: { "content-type": "application/json", authorization: "Bearer eyJ.oauth.token", "chatgpt-account-id": "acct_sub_1" },
    body: JSON.stringify({ model: "gpt-5.4", input: [] }),
  });
  assert.equal(rCompact.status, 200);
  assert.equal(seenChatgpt.length, 3);

  // 3) OpenAI API-key /responses -> hits apiUpstream (/v1/responses)
  const rApi = await fetch(`http://127.0.0.1:${modelPort}/a/${TOKEN}/codex/v1/responses`, {
    method: "POST",
    headers: { "content-type": "application/json", authorization: "Bearer sk-proj-secret" },
    body: JSON.stringify({
      model: "gpt-5.4",
      input: [{ type: "message", role: "user", content: [{ type: "input_text", text: "api key turn" }] }],
    }),
  });
  assert.equal(rApi.status, 200);
  await rApi.json();
  assert.equal(seenApi.length, 1);
  assert.equal(seenApi[0].url, "/v1/responses");

  // 4) Metrics & passive Codex quota populated from compressed SSE + JSON
  const m = metricsCollector.getAgentMetrics("codex", BINDING.agentId);
  assert.ok(m);
  assert.equal(m.requestsTotal, 4);
  assert.equal(m.inputTokensTotal, 331);
  assert.equal(m.outputTokensTotal, 49);
  assert.equal(m.cacheReadTokensTotal, 200);
  const quota = quotaObserver.snapshot();
  assert.equal(quota.length, 1);
  assert.equal(quota[0].windows[0].usedPercent, 12);
  assert.equal(quota[0].windows[1].usedPercent, 38);
});
