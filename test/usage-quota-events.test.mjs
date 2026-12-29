import assert from "node:assert/strict";
import { createServer, request as httpRequest } from "node:http";
import { once } from "node:events";
import test from "node:test";
import { createModelServer } from "./model-server.mjs";
import { createMetricsCollector, createQuotaObserver } from "../src/quota-signals.mjs";
import { laneForEvent } from "../src/daemon-events.mjs";
import { ProxyControlError } from "../src/control-auth.mjs";

const TOKEN = "ab".repeat(32);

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

function send(origin, path, body, headers = {}) {
  return new Promise((resolve, reject) => {
    const req = httpRequest(
      origin + path,
      {
        method: "POST",
        agent: false,
        headers: {
          "content-type": "application/json",
          "content-length": String(body.length),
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
    req.end(body);
  });
}

function fakeState({ harness, accountRef }) {
  return {
    async admitModelRequest(_value, _digest, { signal }) {
      const controller = new AbortController();
      const abort = () => controller.abort();
      signal.addEventListener("abort", abort, { once: true });
      let claimed = false;
      return {
        requestId: "11".repeat(16),
        signal: controller.signal,
        claim() {
          if (claimed || controller.signal.aborted) {
            throw new ProxyControlError("proxy_unavailable");
          }
          claimed = true;
          return {
            binding: {
              bindingId: "22".repeat(16),
              agentId: "agt_test_1602",
              sessionId: "s_test_1602",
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

test("emits body-free usage_observed and quota_observed analytics events with accountRef", async (t) => {
  const upstream = createServer((req, res) => {
    req.resume();
    req.once("end", () => {
      if (req.url === "/v1/messages") {
        res.writeHead(200, {
          "content-type": "application/json",
          "anthropic-ratelimit-unified-5h-utilization": "0.42",
          "anthropic-ratelimit-unified-5h-reset": "1800000000",
          "anthropic-ratelimit-unified-5h-status": "allowed",
        });
        res.end(
          JSON.stringify({
            id: "msg_1",
            type: "message",
            content: [{ type: "text", text: "secret-reply-body" }],
            usage: {
              input_tokens: 120,
              output_tokens: 45,
              cache_read_input_tokens: 30,
              cache_creation_input_tokens: 10,
            },
          }),
        );
        return;
      }
      res.writeHead(200, {
        "content-type": "application/json",
        "x-codex-primary-used-percent": "18.5",
        "x-codex-primary-reset-at": "1800003600",
      });
      res.end(
        JSON.stringify({
          id: "resp_1",
          usage: {
            input_tokens: 200,
            output_tokens: 80,
            input_tokens_details: { cached_tokens: 50 },
          },
        }),
      );
    });
  });
  const upstreamOrigin = await listen(upstream);
  t.after(async () => close(upstream));

  const events = [];
  const quotaObserver = createQuotaObserver();
  const metricsCollector = createMetricsCollector({ quotaObserver });

  // Claude path
  const claudeServer = createModelServer({
    state: fakeState({ harness: "claude", accountRef: "acc_claude_1602" }),
    allowLoopbackHttpForTests: true,
    upstreams: { "anthropic.messages": { origin: upstreamOrigin, basePath: "" } },
    quotaObserver,
    metricsCollector,
    onEvent: (ev) => events.push(ev),
  });
  const claudeOrigin = await listen(claudeServer);
  t.after(async () => close(claudeServer));

  const claudeResp = await send(
    claudeOrigin,
    `/a/${TOKEN}/claude/v1/messages`,
    Buffer.from('{"model":"claude-sonnet","messages":[{"role":"user","content":"secret-prompt"}]}'),
    { authorization: "Bearer sk-ant-secret-token" },
  );
  assert.equal(claudeResp.status, 200);

  const claudeQuota = events.find((e) => e.kind === "quota_observed" && e.harness === "claude");
  assert.ok(claudeQuota, "expected quota_observed event for claude");
  assert.equal(laneForEvent(claudeQuota), "analytics");
  assert.equal(claudeQuota.accountRef, "acc_claude_1602");
  assert.equal(claudeQuota.agentId, "agt_test_1602");
  assert.equal(claudeQuota.sessionId, "s_test_1602");
  assert.equal(claudeQuota.windows[0].window, "5h");
  assert.equal(Math.round(claudeQuota.windows[0].usedPercent), 42);

  const claudeUsage = events.find((e) => e.kind === "usage_observed" && e.harness === "claude");
  assert.ok(claudeUsage, "expected usage_observed event for claude");
  assert.equal(laneForEvent(claudeUsage), "analytics");
  assert.equal(claudeUsage.accountRef, "acc_claude_1602");
  assert.equal(claudeUsage.inputTokens, 120);
  assert.equal(claudeUsage.outputTokens, 45);
  assert.equal(claudeUsage.cacheReadTokens, 30);
  assert.equal(claudeUsage.cacheCreationTokens, 10);
  assert.equal(metricsCollector.getAccountMetrics("claude", "acc_claude_1602")?.inputTokensTotal, 120);

  // Codex path
  const codexServer = createModelServer({
    state: fakeState({ harness: "codex", accountRef: "acc_codex_1602" }),
    allowLoopbackHttpForTests: true,
    upstreams: { "openai.responses": { origin: upstreamOrigin, basePath: "/v1" } },
    quotaObserver,
    metricsCollector,
    onEvent: (ev) => events.push(ev),
  });
  const codexOrigin = await listen(codexServer);
  t.after(async () => close(codexServer));

  const codexResp = await send(
    codexOrigin,
    `/a/${TOKEN}/codex/v1/responses`,
    Buffer.from('{"model":"gpt-5","input":"secret-codex-prompt"}'),
    { authorization: "Bearer sk-openai-secret-token" },
  );
  assert.equal(codexResp.status, 200);

  const codexQuota = events.find((e) => e.kind === "quota_observed" && e.harness === "codex");
  assert.ok(codexQuota, "expected quota_observed event for codex");
  assert.equal(codexQuota.accountRef, "acc_codex_1602");
  assert.equal(codexQuota.windows[0].window, "primary");
  assert.equal(codexQuota.windows[0].usedPercent, 18.5);

  const codexUsage = events.find((e) => e.kind === "usage_observed" && e.harness === "codex");
  assert.ok(codexUsage, "expected usage_observed event for codex");
  assert.equal(codexUsage.accountRef, "acc_codex_1602");
  assert.equal(codexUsage.inputTokens, 200);
  assert.equal(codexUsage.outputTokens, 80);
  assert.equal(codexUsage.cacheReadTokens, 50);

  // Confirm no body or credential leakage across any emitted event
  const serialized = JSON.stringify(events);
  assert.ok(!serialized.includes("secret-reply-body"));
  assert.ok(!serialized.includes("secret-prompt"));
  assert.ok(!serialized.includes("secret-codex-prompt"));
  assert.ok(!serialized.includes("sk-ant-secret-token"));
  assert.ok(!serialized.includes("sk-openai-secret-token"));
});

test("PROXY_DAEMON_CALLER includes local-operator sessionId and runtimeId for daemon IPC", async () => {
  const { PROXY_DAEMON_CALLER } = await import("../src/daemon-events.mjs");
  assert.equal(PROXY_DAEMON_CALLER.sessionId, "local-operator");
  assert.equal(PROXY_DAEMON_CALLER.runtimeId, "local-operator");
  assert.equal(PROXY_DAEMON_CALLER.kind, "human");
  assert.equal(PROXY_DAEMON_CALLER.tier, "admin");
});
