import assert from "node:assert/strict";
import test from "node:test";
import { gzipSync } from "node:zlib";
import {
  createProxyPositionTracker,
  extractRequestInputPosition,
  inspectRequestInputPosition,
} from "../src/model-http.mjs";

test("extractRequestInputPosition reads 0-based last user message index across Anthropic, OpenAI Responses, Chat, and Google", () => {
  const anthropic = Buffer.from(
    JSON.stringify({
      model: "claude-opus-4-6",
      messages: [
        { role: "user", content: "first" },
        { role: "assistant", content: "reply 1" },
        { role: "user", content: "second" },
      ],
    }),
  );
  assert.equal(extractRequestInputPosition(anthropic, "anthropic.messages"), 2);

  const openaiResponses = Buffer.from(
    JSON.stringify({
      model: "gpt-5.4",
      input: [
        { role: "developer", content: "sys" },
        { role: "user", content: "hi" },
        { role: "assistant", content: "hello" },
        { role: "user", content: "follow-up" },
      ],
    }),
  );
  assert.equal(extractRequestInputPosition(openaiResponses, "openai.responses"), 3);

  const google = Buffer.from(
    JSON.stringify({
      request: {
        contents: [
          { role: "user", parts: [{ text: "one" }] },
          { role: "model", parts: [{ text: "two" }] },
          { role: "user", parts: [{ text: "three" }] },
        ],
      },
    }),
  );
  assert.equal(extractRequestInputPosition(google, "google.cloudcode"), 2);

  const gzipped = gzipSync(anthropic);
  assert.equal(extractRequestInputPosition(gzipped, "anthropic.messages", "gzip"), 2);
  assert.equal(extractRequestInputPosition(Buffer.from("not-json"), "anthropic.messages"), null);
});

test("side requests (compaction, title generation, subagents, count_tokens) are ignored", () => {
  const compactReq = Buffer.from(
    JSON.stringify({ input: [{ role: "user", content: "compact me" }] }),
  );
  assert.deepEqual(
    inspectRequestInputPosition(compactReq, { protocol: "openai.responses", path: "/responses/compact" }),
    { sideRequest: true, index: null },
  );

  const titleReq = Buffer.from(
    JSON.stringify({
      system: "Write a concise title for this conversation.",
      max_tokens: 64,
      messages: [{ role: "user", content: "hello" }],
    }),
  );
  assert.deepEqual(
    inspectRequestInputPosition(titleReq, { protocol: "anthropic.messages", path: "/v1/messages" }),
    { sideRequest: true, index: null },
  );

  const subagentReq = Buffer.from(
    JSON.stringify({
      metadata: { subagent: true },
      messages: [{ role: "user", content: "subagent task" }],
    }),
  );
  assert.deepEqual(
    inspectRequestInputPosition(subagentReq, { protocol: "anthropic.messages", path: "/v1/messages" }),
    { sideRequest: true, index: null },
  );

  const countTokensReq = Buffer.from(
    JSON.stringify({ messages: [{ role: "user", content: "hello" }] }),
  );
  assert.deepEqual(
    inspectRequestInputPosition(countTokensReq, { protocol: "anthropic.messages", path: "/v1/messages/count_tokens" }),
    { sideRequest: true, index: null },
  );

  // Auxiliary CloudCode / Antigravity housekeeping calls must NEVER emit input_seen
  // (otherwise idle agy sessions flip back to presence=busy without an active turn).
  for (const auxPath of [
    "/v1internal:fetchAvailableModels",
    "/v1internal:loadCodeAssist",
    "/v1internal:fetchAdminControls",
    "/v1internal:listExperiments",
    "/v1internal:countTokens",
    "/v1internal:fetchUserInfo",
  ]) {
    assert.deepEqual(
      inspectRequestInputPosition(Buffer.from("{}"), {
        protocol: "google.cloudcode",
        path: auxPath,
        isGenerationRequest: false,
      }),
      { sideRequest: true, index: null },
      `expected sideRequest=true for ${auxPath}`,
    );
    // Also guarded by path even when isGenerationRequest is omitted.
    assert.deepEqual(
      inspectRequestInputPosition(Buffer.from("{}"), {
        protocol: "google.cloudcode",
        path: auxPath,
      }),
      { sideRequest: true, index: null },
      `expected sideRequest=true by path for ${auxPath}`,
    );
  }

  // Genuine Antigravity generation endpoints still report sideRequest=false + user index.
  const agyGenBody = Buffer.from(
    JSON.stringify({
      request: { contents: [{ role: "user", parts: [{ text: "hello" }] }] },
    }),
  );
  assert.deepEqual(
    inspectRequestInputPosition(agyGenBody, {
      protocol: "google.cloudcode",
      path: "/v1internal:streamGenerateContent?alt=sse",
      isGenerationRequest: true,
    }),
    { sideRequest: false, index: 0 },
  );
});

test("compaction shrinks the request, earlier positions are preserved and new turns stay strictly monotonic", () => {
  const tracker = createProxyPositionTracker();
  // Pre-compaction turns grow 0 -> 4 -> 19
  assert.equal(tracker.assign("s_main", 0, "cm_1"), 0);
  assert.equal(tracker.assign("s_main", 4, "cm_2"), 4);
  assert.equal(tracker.assign("s_main", 19, "cm_3"), 19);

  // Compaction shrinks the model request to [summary, user_turn_4] (raw index 1 < 19):
  // must stay strictly monotonic (> 19) and never collide with earlier positions.
  const postCompact1 = tracker.assign("s_main", 1, "cm_4");
  assert.equal(postCompact1, 20);
  const postCompact2 = tracker.assign("s_main", 3, "cm_5");
  assert.equal(postCompact2, 22);

  // Re-observing an earlier clientMessageId keeps its original assigned position (never recomputed).
  assert.equal(tracker.assign("s_main", 1, "cm_2"), 4);
  assert.equal(tracker.assign("s_main", 0, "cm_1"), 0);

  // Distinct clientMessageIds arriving at the same raw index (e.g. previous_response_id
  // single-turn input at 0, or consecutive compacted turns both at raw index 1) MUST get
  // strictly distinct monotonic positions, while !clientMessageId continuation holds high-water.
  assert.equal(tracker.assign("s_resp", 0, "cm_r1"), 0);
  assert.equal(tracker.assign("s_resp", 0, null), 0); // tool-loop continuation without new id
  assert.equal(tracker.assign("s_resp", 0, "cm_r2"), 1);
  assert.equal(tracker.assign("s_resp", 0, "cm_r3"), 2);
  assert.equal(tracker.assign("s_resp", 0, "cm_r2"), 1); // repeat still returns cached 1
});
