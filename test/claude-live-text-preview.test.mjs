import test from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { mkdtempSync, readFileSync, rmSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { createDaemonEventForwarder, laneForEvent } from "../src/daemon-events.mjs";
import { createClaudeRootThreadTracker } from "../src/model-http.mjs";
import { createModelServer } from "./model-server.mjs";

function listen(server) {
  return new Promise(resolve => {
    server.listen({ host: "127.0.0.1", port: 0 }, () => resolve(server.address().port));
  });
}

function close(server) {
  return new Promise(resolve => server.close(() => resolve()));
}

function sseFrame(event, data) {
  return `event: ${event}\ndata: ${JSON.stringify(data)}\n\n`;
}

function makeFakeState(binding) {
  return {
    async admitModelRequest(_token, _digest, opts) {
      assert.equal(opts.expectedHarness, "claude");
      const ac = new AbortController();
      return {
        binding,
        signal: ac.signal,
        claim() {
          return { binding };
        },
        release() {},
      };
    },
  };
}

const VALID_TOKEN = "a".repeat(64);

test("daemon-events preview lane is memory-only, coalesced, lowest priority, and drops on IPC error", async () => {
  const dir = mkdtempSync(join(tmpdir(), "nx-preview-lane-"));
  const queuePath = join(dir, "daemon-events.queue.jsonl");
  try {
    assert.equal(laneForEvent({ kind: "text_preview" }), "preview");
    assert.equal(laneForEvent({ kind: "text_preview_clear" }), "preview");

    const delivered = [];
    let failPreviewOnce = true;
    const forwarder = createDaemonEventForwarder({
      socketPath: "/tmp/fake-daemon.sock",
      token: "tok_test",
      queuePath,
      autoStart: false,
      sendFrame: async (_socketPath, frame) => {
        const parsed = JSON.parse(frame.subarray(4).toString("utf8"));
        const params = parsed.call.params;
        if (params.kind === "text_preview" && failPreviewOnce) {
          failPreviewOnce = false;
          throw new Error("simulated preview ipc congestion");
        }
        delivered.push(params);
      },
    });

    forwarder({ kind: "text_preview", lane: "preview", sessionId: "s_1", previewId: "msg_1", seq: 0, offset: 0, delta: "Hel", done: false });
    forwarder({ kind: "text_preview", lane: "preview", sessionId: "s_1", previewId: "msg_1", seq: 1, offset: 3, delta: "lo", done: false });
    forwarder({ kind: "input_seen", lane: "delivery", sessionId: "s_1" });
    forwarder({ kind: "pact_recorded", lane: "recording", sessionId: "s_1" });

    // Coalesced into a single pending preview frame preserving offset 0 and never written to disk!
    assert.equal(forwarder.stats().pendingByLane.preview, 1);
    const persisted = existsSync(queuePath) ? readFileSync(queuePath, "utf8") : "";
    assert.ok(!persisted.includes("text_preview"), "preview lane must never persist to disk");
    assert.ok(persisted.includes("pact_recorded"));
    assert.ok(persisted.includes("input_seen"));

    // Drain order: recording > delivery > preview; preview IPC error drops without blocking or backing off.
    await forwarder.flush();
    assert.deepEqual(
      delivered.map(e => e.kind),
      ["pact_recorded", "input_seen"],
    );
    assert.equal(forwarder.stats().dropped.preview, 1);
    assert.equal(forwarder.stats().pendingByLane.preview, 0);

    // Next preview succeeds and preserves coalesced offset.
    forwarder({ kind: "text_preview", lane: "preview", sessionId: "s_1", previewId: "msg_2", seq: 0, offset: 0, delta: "A🚀", done: false });
    forwarder({ kind: "text_preview", lane: "preview", sessionId: "s_1", previewId: "msg_2", seq: 1, offset: 2, delta: "B", done: true });
    await forwarder.flush();
    const last = delivered.at(-1);
    assert.equal(last.kind, "text_preview");
    assert.equal(last.offset, 0);
    assert.equal(last.delta, "A🚀B");
    assert.equal(last.done, true);

    forwarder.close();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("daemon-events preview coalescing does not resend in-flight delta, drops cleanly on overlap failure, and respects 48 KiB cap", async () => {
  const delivered = [];
  let releaseFirst;
  const firstInFlight = new Promise(r => { releaseFirst = r; });
  let callIndex = 0;

  const forwarder = createDaemonEventForwarder({
    socketPath: "/tmp/fake-daemon.sock",
    token: "tok_test",
    autoStart: false,
    sendFrame: async (_socketPath, frame) => {
      const parsed = JSON.parse(frame.subarray(4).toString("utf8"));
      const params = parsed.call.params;
      callIndex += 1;
      if (callIndex === 1) {
        // Hold first preview IPC send open while new deltas arrive mid-flight!
        await firstInFlight;
        delivered.push(params);
        return;
      }
      if (callIndex === 3) {
        // Simulate IPC error while another delta is queued.
        throw new Error("mid-flight ipc error");
      }
      delivered.push(params);
    },
  });

  // Enqueue delta 0 and start draining (holds inside sendFrame #1).
  forwarder({ kind: "text_preview", lane: "preview", sessionId: "s_1", previewId: "msg_1", seq: 0, offset: 0, delta: "A", done: false });
  const drainPromise = forwarder.flush();
  await new Promise(r => setTimeout(r, 10));

  // Deltas 1 & 2 arrive WHILE delta 0 is in flight -> must coalesce together at offset 1, NOT merge into delta 0!
  forwarder({ kind: "text_preview", lane: "preview", sessionId: "s_1", previewId: "msg_1", seq: 1, offset: 1, delta: "B", done: false });
  forwarder({ kind: "text_preview", lane: "preview", sessionId: "s_1", previewId: "msg_1", seq: 2, offset: 2, delta: "C", done: false });
  assert.equal(forwarder.stats().pendingByLane.preview, 1);

  releaseFirst();
  await drainPromise;

  assert.equal(delivered.length, 2);
  assert.equal(delivered[0].offset, 0);
  assert.equal(delivered[0].delta, "A");
  assert.equal(delivered[1].offset, 1);
  assert.equal(delivered[1].delta, "BC");

  // 48 KiB coalescing cap: two 30 KiB chunks stay as two separate frames, never exceeding daemon's 64 KiB limit.
  const big = "x".repeat(30 * 1024);
  forwarder({ kind: "text_preview", lane: "preview", sessionId: "s_1", previewId: "msg_big", seq: 0, offset: 0, delta: big, done: false });
  forwarder({ kind: "text_preview", lane: "preview", sessionId: "s_1", previewId: "msg_big", seq: 1, offset: 30 * 1024, delta: big, done: true });
  assert.equal(forwarder.stats().pendingByLane.preview, 2);
  await forwarder.flush();
  // Call #3 failed (dropped cleanly without looping), call #4 delivered the second 30 KiB chunk!
  assert.equal(forwarder.stats().dropped.preview, 1);
  assert.equal(forwarder.stats().pendingByLane.preview, 0);
  assert.equal(delivered.at(-1).offset, 30 * 1024);
  assert.equal(delivered.at(-1).delta.length, 30 * 1024);

  forwarder.close();
});

test("root-thread guard allows root & compaction continuation, suppresses overlapping & sequential subagents", () => {
  const tracker = createClaudeRootThreadTracker();
  const rootInfo = { firstUserFp: "fp_root", systemHeadFp: "sys_root", messagesLen: 1, isCompactionContinuation: false };
  const g1 = tracker.begin("b_1", rootInfo);
  assert.equal(g1.allowPreview, true);

  // Overlapping non-side request fails closed.
  const gOverlap = tracker.begin("b_1", rootInfo);
  assert.equal(gOverlap.allowPreview, false);
  gOverlap.release();
  g1.release();

  // Sequential root continuation (same messages[0], more messages) passes.
  const g2 = tracker.begin("b_1", { ...rootInfo, messagesLen: 3 });
  assert.equal(g2.allowPreview, true);
  g2.release();

  // Sequential in-process Claude Agent/Task subagent (different messages[0]) fails closed!
  const gSubagent = tracker.begin("b_1", {
    firstUserFp: "fp_subagent",
    systemHeadFp: "sys_subagent",
    messagesLen: 1,
    isCompactionContinuation: false,
  });
  assert.equal(gSubagent.allowPreview, false);
  gSubagent.release();

  // Authentic Claude compaction continuation (matching systemHeadFp + compaction marker) re-anchors root.
  const gCompact = tracker.begin("b_1", {
    firstUserFp: "fp_compacted",
    systemHeadFp: "sys_root",
    messagesLen: 1,
    isCompactionContinuation: true,
  });
  assert.equal(gCompact.allowPreview, true);
  gCompact.release();

  // Subsequent turn after compaction matches the re-anchored root.
  const gPostCompact = tracker.begin("b_1", {
    firstUserFp: "fp_compacted",
    systemHeadFp: "sys_root",
    messagesLen: 3,
    isCompactionContinuation: false,
  });
  assert.equal(gPostCompact.allowPreview, true);
  gPostCompact.release();
});

test("model-http taps Claude text_delta only with Unicode code-point offsets, byte-identical SSE, and stream_abort clear", async () => {
  const sseChunks = [
    sseFrame("message_start", { type: "message_start", message: { id: "msg_live_1", model: "claude-opus-4-6", usage: { input_tokens: 10 } } }),
    sseFrame("content_block_start", { type: "content_block_start", index: 0, content_block: { type: "thinking", thinking: "" } }),
    sseFrame("content_block_delta", { type: "content_block_delta", index: 0, delta: { type: "thinking_delta", thinking: "secret thought" } }),
    sseFrame("content_block_stop", { type: "content_block_stop", index: 0 }),
    sseFrame("content_block_start", { type: "content_block_start", index: 1, content_block: { type: "text", text: "" } }),
    sseFrame("content_block_delta", { type: "content_block_delta", index: 1, delta: { type: "text_delta", text: "Hi 🚀" } }),
    sseFrame("content_block_delta", { type: "content_block_delta", index: 1, delta: { type: "text_delta", text: " world" } }),
    sseFrame("content_block_stop", { type: "content_block_stop", index: 1 }),
    sseFrame("content_block_start", { type: "content_block_start", index: 2, content_block: { type: "tool_use", id: "tu_1", name: "Bash" } }),
    sseFrame("content_block_delta", { type: "content_block_delta", index: 2, delta: { type: "input_json_delta", partial_json: "{\"command\":\"ls\"}" } }),
    sseFrame("content_block_stop", { type: "content_block_stop", index: 2 }),
    sseFrame("message_stop", { type: "message_stop" }),
  ];
  const expectedRawSse = sseChunks.join("");

  let requestCount = 0;
  const upstreamServer = createServer((req, res) => {
    requestCount += 1;
    req.resume();
    if (requestCount === 3) {
      // Simulate mid-stream abort after emitting one preview delta.
      res.writeHead(200, { "content-type": "text/event-stream" });
      res.write(sseFrame("message_start", { type: "message_start", message: { id: "msg_abort_1" } }));
      res.write(sseFrame("content_block_start", { type: "content_block_start", index: 0, content_block: { type: "text", text: "" } }));
      res.write(sseFrame("content_block_delta", { type: "content_block_delta", index: 0, delta: { type: "text_delta", text: "Partial..." } }));
      setTimeout(() => res.socket.destroy(), 30);
      return;
    }
    res.writeHead(200, { "content-type": "text/event-stream" });
    res.end(expectedRawSse);
  });
  const upstreamPort = await listen(upstreamServer);

  const events = [];
  const binding = { bindingId: "b_claude_1", agentId: "a_claude_1", sessionId: "s_claude_1", harness: "claude" };
  const modelServer = createModelServer({
    state: makeFakeState(binding),
    upstreams: { "anthropic.messages": { origin: `http://127.0.0.1:${upstreamPort}`, basePath: "" } },
    allowLoopbackHttpForTests: true,
    onEvent: ev => events.push(ev),
  });
  const modelPort = await listen(modelServer);

  try {
    // 1. Root thread request -> byte-identical SSE + text_preview with exact Unicode code-point offsets.
    const rootBody = JSON.stringify({
      model: "claude-opus-4-6",
      stream: true,
      system: "You are a helpful coding assistant.",
      messages: [{ role: "user", content: "Hello root thread" }],
    });
    const res1 = await fetch(`http://127.0.0.1:${modelPort}/a/${VALID_TOKEN}/claude/v1/messages`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: rootBody,
    });
    assert.equal(res1.status, 200);
    const body1 = await res1.text();
    assert.equal(body1, expectedRawSse, "SSE response must stay byte-for-byte identical");

    const previews1 = events.filter(e => e.kind === "text_preview");
    assert.ok(previews1.length >= 2, `expected instant first delta + final delta, got ${previews1.length}`);
    assert.equal(previews1[0].previewId, "msg_live_1");
    assert.equal(previews1[0].agentId, "a_claude_1");
    assert.equal(previews1[0].sessionId, "s_claude_1");
    assert.equal(previews1[0].offset, 0);
    assert.equal(previews1[0].delta, "Hi 🚀");
    // "Hi 🚀" is 4 Unicode code points (NOT 5 UTF-16 code units)!
    assert.equal(previews1[1].offset, 4);
    assert.equal(previews1.map(p => p.delta).join(""), "Hi 🚀 world");
    assert.equal(previews1.at(-1).done, true);
    assert.ok(!previews1.some(p => p.delta.includes("secret thought")), "must never preview thinking");
    assert.ok(!previews1.some(p => p.delta.includes("command")), "must never preview tool args");

    // 2. Sequential in-process subagent (different messages[0]) -> ZERO preview events emitted.
    const beforeSubagent = events.length;
    const res2 = await fetch(`http://127.0.0.1:${modelPort}/a/${VALID_TOKEN}/claude/v1/messages`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        model: "claude-opus-4-6",
        stream: true,
        system: "Subagent prompt",
        messages: [{ role: "user", content: "Explore files for parent" }],
      }),
    });
    assert.equal(res2.status, 200);
    assert.equal(await res2.text(), expectedRawSse);
    const subagentPreviews = events.slice(beforeSubagent).filter(e => e.kind === "text_preview" || e.kind === "text_preview_clear");
    assert.equal(subagentPreviews.length, 0, "subagent must not emit text previews");

    // 3. Root thread stream abort -> emits text_preview_clear reason=stream_abort.
    const beforeAbort = events.length;
    await assert.rejects(async () => {
      const res3 = await fetch(`http://127.0.0.1:${modelPort}/a/${VALID_TOKEN}/claude/v1/messages`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: rootBody,
      });
      await res3.text();
    });
    await new Promise(r => setTimeout(r, 80));
    const abortEvents = events.slice(beforeAbort);
    const clearEv = abortEvents.find(e => e.kind === "text_preview_clear");
    assert.ok(clearEv, "aborted stream must emit text_preview_clear");
    assert.equal(clearEv.previewId, "msg_abort_1");
    assert.equal(clearEv.reason, "stream_abort");
  } finally {
    await modelServer.closeModel();
    await close(modelServer);
    await close(upstreamServer);
  }
});
