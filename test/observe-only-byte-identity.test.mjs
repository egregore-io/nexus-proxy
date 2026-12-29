import test from "node:test";
import assert from "node:assert/strict";
import { createServer, request as httpRequest } from "node:http";
import { once } from "node:events";
import { zstdCompressSync } from "node:zlib";

import { createModelServer } from "./model-server.mjs";
import { createModelHookEngine } from "../src/model-hooks.mjs";

const TOKENS = {
  claude: "a".repeat(64),
  codex: "b".repeat(64),
  agy: "c".repeat(64),
};

const BINDINGS = {
  [TOKENS.claude]: { bindingId: "1".repeat(32), agentId: "a_c", sessionId: "s_c", runtimeId: "r_c", incarnation: 1, launchGeneration: 1, harness: "claude" },
  [TOKENS.codex]: { bindingId: "2".repeat(32), agentId: "a_x", sessionId: "s_x", runtimeId: "r_x", incarnation: 1, launchGeneration: 1, harness: "codex" },
  [TOKENS.agy]: { bindingId: "3".repeat(32), agentId: "a_a", sessionId: "s_a", runtimeId: "r_a", incarnation: 1, launchGeneration: 1, harness: "agy" },
};

function makeState() {
  return {
    async admitModelRequest(token, _bodyHash, { expectedHarness }) {
      const binding = BINDINGS[token];
      assert.ok(binding);
      assert.equal(expectedHarness, binding.harness);
      const controller = new AbortController();
      return { binding, signal: controller.signal, claim() { return { binding }; }, release() {} };
    },
  };
}

function postRaw(port, path, bodyBuf, headers = {}) {
  return new Promise((resolve, reject) => {
    const req = httpRequest(
      {
        hostname: "127.0.0.1",
        port,
        path,
        method: "POST",
        headers: {
          "content-type": "application/json",
          "content-length": String(bodyBuf.length),
          ...headers,
        },
      },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => resolve({ status: res.statusCode, body: Buffer.concat(chunks) }));
      },
    );
    req.on("error", reject);
    req.end(bodyBuf);
  });
}

test("observe-only proxy forwards exact request and response bytes unchanged for Claude, Codex (plain + zstd), and agy", async (t) => {
  const received = [];
  const cannedResponse = Buffer.from(JSON.stringify({ ok: true, id: "resp_unchanged" }), "utf8");

  const upstream = createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      received.push({
        url: req.url,
        contentEncoding: req.headers["content-encoding"] ?? null,
        body: Buffer.concat(chunks),
      });
      res.writeHead(200, {
        "content-type": "application/json",
        "content-length": String(cannedResponse.length),
      });
      res.end(cannedResponse);
    });
  });
  upstream.listen(0, "127.0.0.1");
  await once(upstream, "listening");
  t.after(() => {
    upstream.closeAllConnections?.();
    upstream.close();
  });
  const upOrigin = `http://127.0.0.1:${upstream.address().port}`;

  // Even if standing instructions, turn injections, and beforeRequest hooks are registered,
  // the observe-only proxy MUST forward bytes completely unchanged.
  const hookEngine = createModelHookEngine();
  for (const b of Object.values(BINDINGS)) {
    hookEngine.setStandingInstructions(b.bindingId, { text: "MUST_NEVER_BE_INJECTED", role: "builder" });
    hookEngine.setTurnBoundary({ bindingId: b.bindingId, runtimeId: b.runtimeId, incarnation: 1, turnId: "t1", phase: "start" });
    hookEngine.queueTurnBoundaryInjection({ editId: "e1", bindingId: b.bindingId, turnId: "t1", content: "MUST_NEVER_BE_INJECTED" });
  }
  hookEngine.registerBeforeRequestHook({
    hookId: "must-not-run",
    handler: () => { throw new Error("beforeRequest hook must never mutate or run"); },
  });

  const proxy = createModelServer({
    state: makeState(),
    upstreams: {
      "anthropic.messages": { origin: upOrigin, basePath: "" },
      "openai.responses": { origin: upOrigin, basePath: "/v1" },
      "google.cloudcode": { origin: upOrigin, basePath: "" },
    },
    allowLoopbackHttpForTests: true,
    hookEngine,
  });
  proxy.listen(0, "127.0.0.1");
  await once(proxy, "listening");
  t.after(async () => {
    await proxy.closeModel();
    proxy.close();
  });
  const port = proxy.address().port;

  const cases = [
    {
      name: "claude",
      path: `/a/${TOKENS.claude}/claude/v1/messages`,
      body: Buffer.from(JSON.stringify({
        model: "claude-sonnet-4-5-20250929",
        system: [{ type: "text", text: "You are Claude Code, Anthropic's official CLI for Claude." }],
        messages: [{ role: "user", content: [{ type: "text", text: "Hello Claude" }] }],
      }), "utf8"),
      headers: {},
    },
    {
      name: "codex-plain",
      path: `/a/${TOKENS.codex}/codex/v1/responses`,
      body: Buffer.from(JSON.stringify({
        model: "gpt-5.4",
        instructions: "Codex instructions",
        input: [{ type: "message", role: "user", content: [{ type: "input_text", text: "Hello Codex" }] }],
      }), "utf8"),
      headers: {},
    },
    {
      name: "codex-zstd",
      path: `/a/${TOKENS.codex}/codex/v1/responses`,
      body: zstdCompressSync(Buffer.from(JSON.stringify({
        model: "gpt-5.4",
        instructions: "Codex zstd instructions",
        input: [{ type: "message", role: "user", content: [{ type: "input_text", text: "Hello Codex zstd" }] }],
      }), "utf8")),
      headers: { "content-encoding": "zstd" },
    },
    {
      name: "agy",
      path: `/a/${TOKENS.agy}/antigravity/v1internal:streamGenerateContent?alt=sse`,
      body: Buffer.from(JSON.stringify({
        request: {
          systemInstruction: { parts: [{ text: "Original agy systemInstruction" }] },
          contents: [{ role: "user", parts: [{ text: "Hello agy" }] }],
        },
      }), "utf8"),
      headers: {},
    },
  ];

  for (let i = 0; i < cases.length; i++) {
    const c = cases[i];
    const res = await postRaw(port, c.path, c.body, c.headers);
    assert.equal(res.status, 200, `${c.name} must return 200`);
    assert.equal(Buffer.compare(res.body, cannedResponse), 0, `${c.name} response bytes must be unchanged`);
    assert.equal(Buffer.compare(received[i].body, c.body), 0, `${c.name} forwarded request bytes must equal received bytes byte-for-byte`);
    assert.equal(received[i].contentEncoding, c.headers["content-encoding"] ?? null, `${c.name} content-encoding must be preserved`);
  }
});
