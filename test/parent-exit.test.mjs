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

async function waitForPortFree(port) {
  const server = net.createServer();
  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, "127.0.0.1", resolve);
  });
  await new Promise((resolve) => server.close(resolve));
}

test("closing piped stdin with NEXUS_PROXY_PARENT_WATCH_STDIN=1 stops proxy and frees ports", async (t) => {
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

  let stdout = "";
  await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("timed out waiting for ready")), 5_000);
    child.stdout.setEncoding("utf8");
    child.stdout.on("data", (chunk) => {
      stdout += chunk;
      if (stdout.includes('"status":"ready"')) {
        clearTimeout(timer);
        resolve();
      }
    });
    child.once("exit", (code) => {
      clearTimeout(timer);
      reject(new Error(`proxy exited prematurely with code ${code}`));
    });
  });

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
