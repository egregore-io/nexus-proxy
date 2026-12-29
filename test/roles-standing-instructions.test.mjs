import test from "node:test";
import assert from "node:assert/strict";
import { createModelHookEngine } from "../src/model-hooks.mjs";

test("standing-instructions proxy injection is removed even when hook seam is enabled; default engine is observe-only", async () => {
  for (const enableMutations of [false, true]) {
    const engine = createModelHookEngine({ enableMutations });
    const binding = { bindingId: "b_si_1", agentId: "a_1", sessionId: "s_1", runtimeId: "rt_1", incarnation: 1 };
    engine.setStandingInstructions(binding.bindingId, {
      text: "MUST_NEVER_BE_INJECTED",
      roleId: "builder",
      projectId: "proj_1",
    });

    const cases = [
      ["anthropic.messages", { model: "claude-sonnet-4-6", system: [{ type: "text", text: "You are Claude Code, Anthropic's official CLI for Claude." }], messages: [{ role: "user", content: "hi" }] }],
      ["openai.responses", { model: "gpt-5.4", instructions: "base", input: [{ role: "user", content: [{ type: "input_text", text: "hi" }] }] }],
      ["google.cloudcode", { request: { systemInstruction: { parts: [{ text: "base" }] }, contents: [{ role: "user", parts: [{ text: "hi" }] }] } }],
      ["openai.chat", { model: "gpt-4o", messages: [{ role: "system", content: "base" }, { role: "user", content: "hi" }] }],
    ];

    for (const [protocol, payload] of cases) {
      const raw = Buffer.from(JSON.stringify(payload), "utf8");
      const res = await engine.transformBeforeRequest({ protocol, binding, bodyBuffer: raw });
      assert.equal(res.bodyBuffer, raw);
      assert.deepEqual(res.appliedEditIds, []);
    }
  }
});
