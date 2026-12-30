import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import net from "node:net";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { startMockDaemon } from "./mock-daemon.mjs";
import { processFixture } from "./process-fixture.mjs";

const BIN = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "bin", "nexus-proxy.mjs");

function tryConnect(port) {
  return new Promise((resolve) => {
    const sock = net.createConnection({ host: "127.0.0.1", port });
    sock.once("connect", () => {
      sock.destroy();
      resolve({ ok: true, code: null });
    });
    sock.once("error", (err) => {
      sock.destroy();
      resolve({ ok: false, code: err.code ?? "ERR" });
    });
  });
}

async function waitForPortFree(port) {
  const server = net.createServer();
  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, "127.0.0.1", resolve);
  });
  await new Promise((resolve) => server.close(resolve));
}

test("deferred model listener refuses model port with ECONNREFUSED until open_model_listener is sent", async (t) => {
  const f = await processFixture(t);
  const mock = await startMockDaemon(t, (req) => ({
    version: 1,
    requestId: req.requestId,
    result: { agentId: null, sessionId: "local-operator", tier: "admin" },
  }));
  const childEnv = {
    ...process.env,
    NEXUS_HOME: mock.nexusHome,
    NEXUS_PROXY_PARENT_WATCH_STDIN: "1",
    NEXUS_PROXY_DEFER_MODEL_LISTENER: "1",
  };
  delete childEnv.NEXUS_CLIENT_KEY;
  delete childEnv.NEXUS_AGENT_ID;
  delete childEnv.NEXUS_SESSION_ID;
  delete childEnv.NEXUS_RUNTIME_ID;
  const child = spawn(process.execPath, [BIN, "--config", f.path], {
    stdio: ["pipe", "pipe", "pipe"],
    env: childEnv,
  });
  t.after(() => {
    if (child.exitCode === null) child.kill("SIGKILL");
  });

  let stderr = "";
  child.stderr.setEncoding("utf8");
  child.stderr.on("data", (chunk) => {
    stderr += chunk;
  });

  const lines = [];
  let buf = "";
  let waiters = [];
  child.stdout.setEncoding("utf8");
  child.stdout.on("data", (chunk) => {
    buf += chunk;
    let nl = buf.indexOf("\n");
    while (nl !== -1) {
      const line = buf.slice(0, nl).trim();
      buf = buf.slice(nl + 1);
      if (line) {
        lines.push(line);
        const pending = waiters;
        waiters = [];
        for (const wake of pending) wake();
      }
      nl = buf.indexOf("\n");
    }
  });

  const waitLine = async (predicate, timeoutMs = 5_000) => {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      const match = lines.find(predicate);
      if (match) return JSON.parse(match);
      if (child.exitCode !== null) {
        throw new Error(`proxy exited early with code ${child.exitCode}; stdout=${JSON.stringify(lines)} stderr=${stderr}`);
      }
      await new Promise((resolve) => {
        const timer = setTimeout(resolve, 50);
        waiters.push(() => {
          clearTimeout(timer);
          resolve();
        });
      });
    }
    throw new Error(`timed out waiting for stdout line; saw: ${JSON.stringify(lines)} stderr=${stderr}`);
  };

  const ready = await waitLine((l) => l.includes('"status":"ready"'));
  assert.equal(ready.modelDeferred, true);

  // Control port is open; model port must still refuse connections with ECONNREFUSED.
  const controlBefore = await tryConnect(f.controlPort);
  assert.equal(controlBefore.ok, true);
  const modelBefore = await tryConnect(f.modelPort);
  assert.equal(modelBefore.ok, false);
  assert.equal(modelBefore.code, "ECONNREFUSED");

  // Signal proxy that routes are rebound and model port may open.
  child.stdin.write("open_model_listener\n");
  const modelReady = await waitLine((l) => l.includes('"status":"model_ready"'));
  assert.equal(modelReady.status, "model_ready");

  const modelAfter = await tryConnect(f.modelPort);
  assert.equal(modelAfter.ok, true);

  // Closing stdin afterward still triggers clean parent-watch exit and frees both ports.
  const exitPromise = once(child, "exit");
  child.stdin.end();
  const [code] = await Promise.race([
    exitPromise,
    new Promise((_, reject) => setTimeout(() => reject(new Error("proxy did not exit on stdin EOF")), 4_000)),
  ]);
  assert.equal(code, 0);
  await waitForPortFree(f.controlPort);
  await waitForPortFree(f.modelPort);
});
