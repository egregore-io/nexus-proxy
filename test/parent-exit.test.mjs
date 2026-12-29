import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import net from "node:net";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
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
  const child = spawn(process.execPath, [BIN, "--config", f.path], {
    stdio: ["pipe", "pipe", "pipe"],
    env: {
      ...process.env,
      NEXUS_PROXY_PARENT_WATCH_STDIN: "1",
    },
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
