import test from "node:test";
import assert from "node:assert/strict";
import { createServer, request } from "node:http";
import { once } from "node:events";
import { spawn } from "node:child_process";
import { startMockDaemon } from "./mock-daemon.mjs";
import { proxyProgram } from "./proxy-program.mjs";
import { loadProxyConfiguration } from "../src/process-config.mjs";
import { startProxy } from "../src/proxy-process.mjs";
import { CONTROL_HEADER, ControlReplayFence, signControl, verifyControl } from "../src/control-auth.mjs";
import { processFixture } from "./process-fixture.mjs";

async function health(f, instanceId = null) {
  const now = Date.now(), body = Buffer.from("{}"), path = "/nexus/v1/health";
  const signed = signControl({ key: f.key, body, method: "POST", path, proof: {
    pluginInterface: 1, direction: "core-to-plugin", operation: "health", grantId: f.configuration.grantId,
    manifestDigest: f.configuration.manifestDigest, requestId: crypto.randomUUID().replaceAll("-", ""),
    nonce: crypto.randomUUID().replaceAll("-", ""), issuedAtMs: now, expiresAtMs: now + 10000,
    instanceId, coreEpoch: 1, status: null, requestDigest: null,
  } });
  const response = await fetch(`http://127.0.0.1:${f.controlPort}${path}`, { method: "POST",
    signal: AbortSignal.timeout(2000), headers: { [CONTROL_HEADER]: signed.header,
      "content-type": "application/json", "content-length": String(body.length), "connection": "close" }, body });
  const bytes = Buffer.from(await response.arrayBuffer());
  // Reply instance is pinned by the returned process handle, never its proof.
  return { signed, response, bytes };
}

test("explicit process owns fixed listeners, verifies health, refuses unknown routes and stops cleanly", async t => {
  const f = await processFixture(t), configuration = loadProxyConfiguration(f.path);
  const proxy = await startProxy(configuration); t.after(() => proxy.close());
  const first = await health(f, proxy.instanceId);
  const verified = verifyControl({ key: f.key, header: first.response.headers.get(CONTROL_HEADER),
    body: first.bytes, method: "POST", path: "/nexus/v1/health", status: first.response.status,
    nowMs: Date.now(), replayFence: new ControlReplayFence(), expected: {
      direction: "plugin-to-core", grantId: f.configuration.grantId, manifestDigest: f.configuration.manifestDigest,
      instanceId: proxy.instanceId, coreEpoch: 1, requestDigest: first.signed.messageDigest,
      requestId: first.signed.proof.requestId,
    } });
  assert.equal(verified.payload.instanceId, proxy.instanceId);
  const model = await new Promise((resolve, reject) => {
    const req = request({ host: "127.0.0.1", port: f.modelPort, method: "POST",
      path: `/a/${"aa".repeat(32)}/claude/v1/messages`, headers: { "content-type": "application/json", "content-length": 2 } }, res => {
      let body = ""; res.on("data", part => { body += part; }); res.on("end", () => resolve({ status: res.statusCode, body }));
    }); req.on("error", reject); req.end("{}");
  });
  assert.notEqual(model.status, 200); assert.equal(model.body.includes("aa".repeat(32)), false);
  // Another start must fail before changing SQLite's owner claim.
  await assert.rejects(startProxy(loadProxyConfiguration(f.path)), { code: "proxy_unavailable" });
  assert.equal((await health(f, proxy.instanceId)).response.status, 200);
  await proxy.close(); await proxy.close();
  await assert.rejects(fetch(`http://127.0.0.1:${f.controlPort}/`, { signal: AbortSignal.timeout(1000) }));
  await assert.rejects(startProxy(configuration), { code: "proxy_unavailable" });
});

test("failed fixed control bind closes only the new model listener, preserving the foreign listener", async t => {
  const f = await processFixture(t), foreign = createServer((_req, res) => res.end("foreign"));
  foreign.listen(f.controlPort, "127.0.0.1"); await once(foreign, "listening");
  t.after(() => new Promise(resolve => foreign.close(resolve)));
  await assert.rejects(startProxy(loadProxyConfiguration(f.path)), { code: "proxy_unavailable" });
  assert.equal(await (await fetch(`http://127.0.0.1:${f.controlPort}/`)).text(), "foreign");
  await assert.rejects(fetch(`http://127.0.0.1:${f.modelPort}/`, { signal: AbortSignal.timeout(1000) }));
});

test("standalone entry reports only instance readiness, handles SIGTERM and sanitizes startup errors", async t => {
  const f = await processFixture(t);
  const mock = await startMockDaemon(t, (req) => ({
    version: 1,
    requestId: req.requestId,
    result: { agentId: null, sessionId: "local-operator", tier: "admin" },
  }));
  const child = spawn(...proxyProgram(["--config", f.path]), { stdio: ["ignore", "pipe", "pipe"],
    env: { PATH: process.env.PATH, HOME: f.directory, NEXUS_HOME: mock.nexusHome, NODE_NO_WARNINGS: "1" } });
  let stdout = "", stderr = "";
  child.stdout.on("data", data => { stdout += data; }); child.stderr.on("data", data => { stderr += data; });
  t.after(() => { if (child.exitCode === null) child.kill("SIGKILL"); });
  const deadline = Date.now() + 2000;
  while (!stdout.includes("\n") && child.exitCode === null && Date.now() < deadline) await new Promise(resolve => setTimeout(resolve, 10));
  const ready = JSON.parse(stdout.trim());
  assert.deepEqual(Object.keys(ready).sort(), ["instanceId", "pluginInterface", "status"]);
  assert.equal(ready.status, "ready"); assert.match(ready.instanceId, /^[a-f0-9]{32}$/);
  assert.equal(stderr, "");
  const exited = once(child, "exit"); child.kill("SIGTERM");
  assert.deepEqual(await exited, [0, null]);
  const bad = spawn(...proxyProgram(["--config", f.path + ".missing-private-name"]),
    { stdio: ["ignore", "pipe", "pipe"], env: { PATH: process.env.PATH, HOME: f.directory, NEXUS_HOME: mock.nexusHome, NODE_NO_WARNINGS: "1" } });
  let badOutput = ""; bad.stderr.on("data", data => { badOutput += data; });
  assert.equal((await once(bad, "exit"))[0], 1);
  assert.deepEqual(JSON.parse(badOutput), { error: { code: "proxy_unavailable" } });
  assert.equal((stdout + stderr + badOutput).includes(f.key.toString("hex")), false);
  assert.equal((stdout + stderr + badOutput).includes(f.directory), false);
});
