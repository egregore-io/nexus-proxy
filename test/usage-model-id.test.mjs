import assert from "node:assert/strict";
import { createServer, request as httpRequest } from "node:http";
import { once } from "node:events";
import test from "node:test";
import {
  extractRequestModelId,
  extractResponseModelId,
  sanitizeModelId,
} from "../src/model-http.mjs";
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

function send(origin, path, body) {
  return new Promise((resolve, reject) => {
    const req = httpRequest(
      origin + path,
      {
        method: "POST",
        agent: false,
        headers: {
          "content-type": "application/json",
          "content-length": String(body.length),
        },
      },
      (res) => {
        const chunks = [];
        res.on("data", (chunk) => chunks.push(chunk));
        res.once("error", reject);
        res.once("end", () =>
          resolve({ status: res.statusCode, body: Buffer.concat(chunks) }),
        );
      },
    );
    req.once("error", reject);
    req.end(body);
  });
}

function fakeState(harness) {
  return {
    async admitModelRequest(_value, _digest, { signal }) {
      const controller = new AbortController();
      const abort = () => controller.abort();
      signal.addEventListener("abort", abort, { once: true });
      let claimed = false;
      return {
        requestId: "33".repeat(16),
        signal: controller.signal,
        claim() {
          if (claimed || controller.signal.aborted) {
            throw new ProxyControlError("proxy_unavailable");
          }
          claimed = true;
          return {
            binding: {
              bindingId: "44".repeat(16),
              agentId: "agt_usage_model",
              sessionId: "s_usage_model",
              harness,
              accountRef: "acc_usage_model",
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

test("sanitizeModelId allows bounded provider model IDs and rejects body/secret text", () => {
  assert.equal(sanitizeModelId("claude-opus-4-6"), "claude-opus-4-6");
  assert.equal(sanitizeModelId("  gpt-5.4-2026-03-01  "), "gpt-5.4-2026-03-01");
  assert.equal(sanitizeModelId("anthropic/claude-sonnet-4-5@20250929"), "anthropic/claude-sonnet-4-5@20250929");
  assert.equal(sanitizeModelId("models/gemini-2.5-pro:generate"), "models/gemini-2.5-pro:generate");
  assert.equal(sanitizeModelId(""), null);
  assert.equal(sanitizeModelId("contains spaces and prompt text"), null);
  assert.equal(sanitizeModelId("line1\nline2"), null);
  assert.equal(sanitizeModelId("a".repeat(129)), null);
  assert.equal(sanitizeModelId("-leading-dash"), null);
});

test("extractRequestModelId handles standard, Antigravity nested, and >512KiB payloads safely", () => {
  assert.equal(
    extractRequestModelId(Buffer.from('{"model":"gpt-5.4","input":"secret prompt"}')),
    "gpt-5.4",
  );
  assert.equal(
    extractRequestModelId(Buffer.from('{"request":{"model":"gemini-2.5-pro","contents":[]}}')),
    "gemini-2.5-pro",
  );
  // >512 KiB payload with leading top-level model extracts cleanly without parsing the whole body
  const big = Buffer.from(`{"model":"claude-sonnet-4-6","messages":[{"role":"user","content":"${"x".repeat(600_000)}"}]}`);
  assert.equal(extractRequestModelId(big), "claude-sonnet-4-6");
  // >512 KiB payload where "model" only appears inside message text must NOT leak prompt content
  const bigFake = Buffer.from(`{"messages":[{"role":"user","content":"{\\"model\\":\\"prompt-leak\\"}${"x".repeat(600_000)}"}]}`);
  assert.equal(extractRequestModelId(bigFake), null);
});

test("extractResponseModelId reads Anthropic, OpenAI Responses, Chat, and Antigravity model fields", () => {
  assert.equal(extractResponseModelId({ message: { model: "claude-opus-4-6" } }), "claude-opus-4-6");
  assert.equal(extractResponseModelId({ response: { model: "gpt-5.4" } }), "gpt-5.4");
  assert.equal(extractResponseModelId({ response: { modelVersion: "gemini-2.5-pro" } }), "gemini-2.5-pro");
  assert.equal(extractResponseModelId({ modelVersion: "gemini-2.5-flash" }), "gemini-2.5-flash");
  assert.equal(extractResponseModelId({ model: "deepseek-v4-flash" }), "deepseek-v4-flash");
});

test("usage_observed prefers resolved response model over request alias and falls back to request model", async (t) => {
  const upstream = createServer((req, res) => {
    req.resume();
    req.once("end", () => {
      if (req.url === "/v1/messages") {
        // Anthropic SSE reporting exact resolved model snapshot in message_start
        res.writeHead(200, { "content-type": "text/event-stream" });
        res.write(
          `data: ${JSON.stringify({
            type: "message_start",
            message: {
              id: "msg_sse",
              model: "claude-sonnet-4-5-20250929",
              usage: { input_tokens: 90, cache_read_input_tokens: 20, cache_creation_input_tokens: 5 },
            },
          })}\n\n`,
        );
        res.write(
          `data: ${JSON.stringify({
            type: "message_delta",
            usage: { output_tokens: 33 },
          })}\n\n`,
        );
        res.end("data: [DONE]\n\n");
        return;
      }
      // Codex JSON omitting response.model -> should fall back to request model
      res.writeHead(200, { "content-type": "application/json" });
      res.end(
        JSON.stringify({
          id: "resp_no_model",
          usage: { input_tokens: 111, output_tokens: 22 },
        }),
      );
    });
  });
  const upstreamOrigin = await listen(upstream);
  t.after(async () => close(upstream));

  const events = [];
  const claudeServer = createModelServer({
    state: fakeState("claude"),
    allowLoopbackHttpForTests: true,
    upstreams: { "anthropic.messages": { origin: upstreamOrigin, basePath: "" } },
    onEvent: (ev) => events.push(ev),
  });
  const claudeOrigin = await listen(claudeServer);
  t.after(async () => close(claudeServer));

  const claudeResponse = await send(
    claudeOrigin,
    `/a/${TOKEN}/claude/v1/messages`,
    Buffer.from('{"model":"claude-sonnet","messages":[{"role":"user","content":"top-secret-text"}]}'),
  );
  assert.equal(claudeResponse.status, 200);

  const claudeUsage = events.find((e) => e.kind === "usage_observed" && e.harness === "claude");
  assert.ok(claudeUsage);
  assert.equal(claudeUsage.model, "claude-sonnet-4-5-20250929");
  assert.equal(claudeUsage.inputTokens, 90);
  assert.equal(claudeUsage.outputTokens, 33);

  const codexServer = createModelServer({
    state: fakeState("codex"),
    allowLoopbackHttpForTests: true,
    upstreams: { "openai.responses": { origin: upstreamOrigin, basePath: "/v1" } },
    onEvent: (ev) => events.push(ev),
  });
  const codexOrigin = await listen(codexServer);
  t.after(async () => close(codexServer));

  const codexResponse = await send(
    codexOrigin,
    `/a/${TOKEN}/codex/v1/responses`,
    Buffer.from('{"model":"gpt-5.4","input":"another-secret"}'),
  );
  assert.equal(codexResponse.status, 200);

  const codexUsage = events.find((e) => e.kind === "usage_observed" && e.harness === "codex");
  assert.ok(codexUsage);
  assert.equal(codexUsage.model, "gpt-5.4");
  assert.equal(codexUsage.inputTokens, 111);
  assert.equal(codexUsage.outputTokens, 22);

  const dumped = JSON.stringify(events);
  assert.ok(!dumped.includes("top-secret-text"));
  assert.ok(!dumped.includes("another-secret"));
});
