import assert from "node:assert/strict";
import { createServer } from "node:http";
import test from "node:test";

import { createModelServer } from "../src/model-http.mjs";
import {
  createRedactedModelTrafficObserver,
  validateRedactorCanary,
} from "../src/model-traffic-observer.mjs";

function listen(server) {
  return new Promise(resolve => {
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      resolve(`http://127.0.0.1:${addr.port}`);
    });
  });
}

function closeServer(server) {
  server.closeAllConnections?.();
  return new Promise(resolve => server.close(() => resolve()));
}

function fakeState(bindingByToken) {
  return {
    admitModelRequest(token) {
      const binding = bindingByToken.get(token);
      if (!binding) return null;
      const ac = new AbortController();
      return {
        signal: ac.signal,
        binding,
        claim() {
          return { binding };
        },
        release() {},
      };
    },
  };
}

test("validateRedactorCanary passes across all four protocols with zero leakage", () => {
  const res = validateRedactorCanary();
  assert.deepEqual(res, { ok: true, attemptsChecked: 4 });
});

test("createModelServer wires passive redacted trafficObserver for SSE, Codex compact, and agy quota exclusion", async () => {
  const upstream = createServer((req, res) => {
    const chunks = [];
    req.on("data", c => chunks.push(c));
    req.on("end", () => {
      if (req.url === "/v1/messages") {
        res.writeHead(200, { "content-type": "text/event-stream" });
        res.write('data: {"type":"message_start","message":{"model":"claude-sonnet-4-6"}}\n\n');
        // Split a single SSE event across two TCP chunks to verify chunk-boundary decoding.
        res.write('data: {"type":"content_block_delta","delta":{"type":"text_delta","text":"SEG_ONE ');
        res.write('SECRET_TEXT_123"}}\n\n');
        res.write('data: {"type":"message_delta","delta":{"stop_reason":"end_turn"}}\n\n');
        res.write('data: {"type":"message_stop"}\n\n');
        res.end();
        return;
      }
      if (req.url === "/responses/compact") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({
          object: "response",
          model: "gpt-5.4",
          status: "completed",
          output: [{ type: "message", content: [{ type: "output_text", text: "COMPACT_SUMMARY_SECRET" }] }],
        }));
        return;
      }
      if (req.url === "/v1internal:retrieveUserQuota") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ buckets: [] }));
        return;
      }
      res.writeHead(404);
      res.end();
    });
  });

  const upstreamUrl = await listen(upstream);
  const observer = createRedactedModelTrafficObserver({
    markers: [{ alias: "m_seg1", token: "SEG_ONE" }, { alias: "m_user", token: "USER_MARK_A" }],
    modelAliases: { "claude-sonnet-4-6": "model_claude_primary", "gpt-5.4": "model_codex_primary" },
  });

  const tokClaude = "a".repeat(64);
  const tokCodex = "b".repeat(64);
  const tokAgy = "c".repeat(64);
  const tokens = new Map([
    [tokClaude, { bindingId: "bind_claude_secret", agentId: "agent_claude_secret", harness: "claude" }],
    [tokCodex, { bindingId: "bind_codex_secret", agentId: "agent_codex_secret", harness: "codex" }],
    [tokAgy, { bindingId: "bind_agy_secret", agentId: "agent_agy_secret", harness: "agy" }],
  ]);

  const proxy = createModelServer({
    state: fakeState(tokens),
    upstreams: {
      "anthropic.messages": { origin: upstreamUrl, basePath: "" },
      "openai.responses": { origin: upstreamUrl, basePath: "" },
      "google.cloudcode": { origin: upstreamUrl, basePath: "" },
    },
    allowLoopbackHttpForTests: true,
    trafficObserver: observer,
  });
  const proxyUrl = await listen(proxy);

  try {
    // 1. Claude Messages SSE
    const claudeResponse = await fetch(`${proxyUrl}/a/${tokClaude}/claude/v1/messages`, {
      method: "POST",
      headers: { "content-type": "application/json", "x-api-key": "sk-ant-secret-key" },
      body: JSON.stringify({
        model: "claude-sonnet-4-6",
        system: "SYS_SECRET",
        messages: [{ role: "user", content: "USER_MARK_A PROMPT_SECRET_456" }],
      }),
    });
    assert.equal(claudeResponse.status, 200);
    await claudeResponse.text();

    // 2. Codex /responses/compact (outside beforeRequest hook, still observed!)
    const compactResponse = await fetch(`${proxyUrl}/a/${tokCodex}/codex/v1/responses/compact`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: "Bearer sk-codex-secret" },
      body: JSON.stringify({
        model: "gpt-5.4",
        input: [{ role: "user", content: "USER_MARK_A COMPACT_INPUT_SECRET" }],
      }),
    });
    assert.equal(compactResponse.status, 200);
    await compactResponse.text();

    // 3. agy quota read MUST be excluded from generation evidence.
    const quotaResponse = await fetch(`${proxyUrl}/a/${tokAgy}/antigravity/v1internal:retrieveUserQuota`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({}),
    });
    assert.equal(quotaResponse.status, 200);
    await quotaResponse.text();

    const snap = observer.snapshot();
    assert.equal(snap.length, 2, "only generation + compact calls observed; agy quota read excluded");

    const claudeAttempt = snap[0];
    assert.equal(claudeAttempt.harness, "claude");
    assert.equal(claudeAttempt.protocol, "anthropic.messages");
    assert.equal(claudeAttempt.compactCall, false);
    assert.equal(claudeAttempt.requestModelAlias, "model_claude_primary");
    assert.equal(claudeAttempt.responseModelAlias, "model_claude_primary");
    assert.equal(claudeAttempt.hasSystemInstruction, true);
    assert.deepEqual(claudeAttempt.requestRoles, ["user"]);
    assert.deepEqual(claudeAttempt.requestMarkerOrder, ["m_user"]);
    assert.deepEqual(claudeAttempt.responseMarkerOrder, ["m_seg1"]);
    assert.equal(claudeAttempt.streamingObserved, true);
    assert.equal(claudeAttempt.finishReason, "stop");
    assert.equal(claudeAttempt.upstreamState, "complete");
    assert.equal(claudeAttempt.downstreamState, "complete");
    assert.equal(claudeAttempt.incompleteDecoding, false);
    assert.ok(claudeAttempt.writtenOffsetMs !== null);
    assert.ok(claudeAttempt.firstResponseOffsetMs !== null);
    assert.deepEqual(
      observer.compareVisibleOutput(claudeAttempt.attemptAlias, "SEG_ONE SECRET_TEXT_123"),
      { found: true, exactMatch: true, prefixMatch: true, actualChars: 23, expectedChars: 23 },
    );

    const codexCompact = snap[1];
    assert.equal(codexCompact.harness, "codex");
    assert.equal(codexCompact.protocol, "openai.responses");
    assert.equal(codexCompact.compactCall, true);
    assert.equal(codexCompact.requestModelAlias, "model_codex_primary");
    assert.equal(codexCompact.finishReason, "stop");

    // Verify zero raw secrets/text/IDs leaked anywhere in the serialized snapshot.
    const json = JSON.stringify(snap);
    for (const secret of [
      "SECRET_TEXT_123",
      "PROMPT_SECRET_456",
      "SYS_SECRET",
      "COMPACT_SUMMARY_SECRET",
      "COMPACT_INPUT_SECRET",
      "sk-ant-secret-key",
      "sk-codex-secret",
      "bind_claude_secret",
      "agent_claude_secret",
      "claude-sonnet-4-6",
      "gpt-5.4",
    ]) {
      assert.equal(json.includes(secret), false, `snapshot must never contain ${secret}`);
    }
  } finally {
    await proxy.closeModel();
    await closeServer(proxy);
    await closeServer(upstream);
  }
});
