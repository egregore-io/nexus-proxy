import test from "node:test";
import assert from "node:assert/strict";
import { zstdCompressSync, zstdDecompressSync } from "node:zlib";
import { createModelHookEngine } from "../src/model-hooks.mjs";

test("observe-only default: default hook engine passes Claude, Codex zstd, and opaque compressed bodies unchanged", async () => {
  const engine = createModelHookEngine();
  const binding = { bindingId: "b_user_context", agentId: "a_1", sessionId: "s_1", runtimeId: "rt_1", incarnation: 1 };
  engine.setStandingInstructions(binding.bindingId, { text: "NEVER_INJECT" });
  engine.setTurnBoundary({ bindingId: "b_user_context", runtimeId: "rt_1", incarnation: 1, turnId: "t1", phase: "start" });
  engine.queueTurnBoundaryInjection({ editId: "e1", bindingId: "b_user_context", turnId: "t1", content: "TRANSIENT_DISABLED_BY_DEFAULT" });

  const claudeRaw = Buffer.from(JSON.stringify({
    model: "claude-sonnet-4-6",
    system: [
      { type: "text", text: "x-anthropic-billing-header: cc_version=2.1" },
      { type: "text", text: "You are Claude Code, Anthropic's official CLI for Claude." },
    ],
    messages: [{ role: "user", content: [{ type: "text", text: "Hello" }] }],
  }), "utf8");
  const claudeRes = await engine.transformBeforeRequest({ protocol: "anthropic.messages", binding, bodyBuffer: claudeRaw });
  assert.equal(claudeRes.bodyBuffer, claudeRaw);
  assert.deepEqual(claudeRes.appliedEditIds, []);

  const codexZstd = zstdCompressSync(Buffer.from(JSON.stringify({
    model: "gpt-5.4",
    instructions: "Original",
    input: [{ role: "developer", content: "dev" }, { role: "user", content: "hi" }],
  }), "utf8"));
  const codexRes = await engine.transformBeforeRequest({
    protocol: "openai.responses",
    binding,
    bodyBuffer: codexZstd,
    contentEncoding: "zstd",
  });
  assert.equal(codexRes.bodyBuffer, codexZstd);
  assert.deepEqual(codexRes.appliedEditIds, []);
});

test("opt-in transient hook seam: preserves zstd compression and never mutates developer/instructions", async () => {
  const engine = createModelHookEngine({ enableMutations: true });
  const binding = { bindingId: "b_opt", agentId: "a_1", sessionId: "s_1", runtimeId: "rt_1", incarnation: 1 };
  engine.setTurnBoundary({ bindingId: "b_opt", runtimeId: "rt_1", incarnation: 1, turnId: "t1", phase: "start" });
  engine.queueTurnBoundaryInjection({ editId: "rag_once", bindingId: "b_opt", turnId: "t1", content: "[ONE_TURN_CONTEXT]", scope: "once" });

  const codexZstd = zstdCompressSync(Buffer.from(JSON.stringify({
    model: "gpt-5.4",
    instructions: "Original",
    input: [
      { type: "message", role: "developer", content: [{ type: "input_text", text: "dev" }] },
      { type: "message", role: "user", content: [{ type: "input_text", text: "hi" }] },
    ],
  }), "utf8"));
  const res = await engine.transformBeforeRequest({
    protocol: "openai.responses",
    binding,
    bodyBuffer: codexZstd,
    contentEncoding: "zstd",
  });
  const decoded = JSON.parse(zstdDecompressSync(res.bodyBuffer).toString("utf8"));
  assert.equal(decoded.instructions, "Original");
  assert.equal(decoded.input[0].role, "developer");
  assert.equal(decoded.input[1].role, "user");
  assert.equal(decoded.input[1].content[0].text, "[ONE_TURN_CONTEXT]");
  assert.equal(decoded.input[2].content[0].text, "hi");
});
