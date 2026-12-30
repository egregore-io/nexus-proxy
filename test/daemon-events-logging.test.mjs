import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { createDaemonEventForwarder } from "../src/daemon-events.mjs";

test("daemon event forwarder propagates traceId into IPC requestId and logs non-swallowed IPC errors to spool-proxy.jsonl", async () => {
  const dir = mkdtempSync(join(tmpdir(), "nexus-proxy-log-"));
  const prevHome = process.env.NEXUS_HOME;
  process.env.NEXUS_HOME = dir;
  try {
    const frames = [];
    const forwarder = createDaemonEventForwarder({
      socketPath: "/tmp/nonexistent-nexus-daemon.sock",
      token: "tok_test",
      autoStart: false,
      sendFrame: async (_socketPath, frame) => {
        const len = frame.readUInt32BE(0);
        frames.push(JSON.parse(frame.subarray(4, 4 + len).toString("utf8")));
      },
    });
    forwarder({
      kind: "input_seen",
      traceId: "tr_proxy_trace_42",
      agentId: "a_1",
      sessionId: "s_1",
    });
    await forwarder.flush();
    assert.equal(frames.length, 1);
    assert.match(frames[0].requestId, /^tr_proxy_trace_42:proxy_/);
    assert.equal(frames[0].call.params.traceId, "tr_proxy_trace_42");
    forwarder.close();

    // Now test IPC failure writes structured diagnostic to spool-proxy.jsonl instead of swallowing silently
    const failing = createDaemonEventForwarder({
      socketPath: "/tmp/nonexistent-nexus-daemon.sock",
      token: "tok_test",
      autoStart: false,
      sendFrame: async () => {
        throw new Error("ECONNREFUSED daemon socket");
      },
    });
    failing({
      kind: "proxy_error",
      traceId: "tr_proxy_err_99",
      errorKind: "rate_limit",
      clientMessageId: "cmsg_99",
      userTextSha256: "f".repeat(64),
    });
    await failing.flush();
    failing.close();

    const spool = readFileSync(join(dir, "logs", "spool-proxy.jsonl"), "utf8")
      .trim()
      .split("\n")
      .map(line => JSON.parse(line));
    assert.ok(spool.length >= 1);
    assert.equal(spool[0].event, "delivery.proxy.ipc_error");
    assert.equal(spool[0].component, "proxy");
    assert.equal(spool[0].data.trace_id, "tr_proxy_err_99");
    assert.equal(spool[0].data.client_message_id, "cmsg_99");
    assert.ok(!JSON.stringify(spool).includes("f".repeat(64)));
    assert.match(spool[0].error.message, /ECONNREFUSED/);
  } finally {
    if (prevHome === undefined) delete process.env.NEXUS_HOME;
    else process.env.NEXUS_HOME = prevHome;
    rmSync(dir, { recursive: true, force: true });
  }
});

test("daemon event forwarder attaches pluginToken on wire without persisting it to disk queue", async () => {
  const dir = mkdtempSync(join(tmpdir(), "nexus-proxy-tok-"));
  const queuePath = join(dir, "events.jsonl");
  try {
    const frames = [];
    const forwarder = createDaemonEventForwarder({
      socketPath: "/tmp/nonexistent-nexus-daemon.sock",
      token: "tok_test",
      pluginToken: "nx_plg_boot_secret",
      queuePath,
      autoStart: false,
      sendFrame: async (_socketPath, frame) => {
        const len = frame.readUInt32BE(0);
        frames.push(JSON.parse(frame.subarray(4, 4 + len).toString("utf8")));
        throw new Error("daemon offline");
      },
    });
    forwarder({
      kind: "input_seen",
      traceId: "tr_proxy_tok_1",
      agentId: "a_1",
      sessionId: "s_1",
    });
    await forwarder.flush();
    forwarder.close();

    assert.equal(frames.length, 1);
    assert.equal(frames[0].call.params.pluginToken, "nx_plg_boot_secret");
    const saved = readFileSync(queuePath, "utf8");
    assert.ok(saved.includes("tr_proxy_tok_1"));
    assert.ok(!saved.includes("nx_plg_boot_secret"));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
