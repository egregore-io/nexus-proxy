import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { spawn } from "node:child_process";
import { mkdirSync } from "node:fs";
import { request } from "node:http";
import { join } from "node:path";
import { nobodyAttached, startDaemon } from "./daemon.mjs";
import { proxyProgram } from "./proxy-program.mjs";
import { CONTROL_HEADER, ControlReplayFence, signControl, verifyControl } from "../src/control-auth.mjs";

/** Starting and answering may take long on a busy computer. Ending may not: Nexus does not wait for it. */
const PATIENT_MS = 15_000;

export function bounded(promise, ms = 3000, what = "operation") {
  let timer;
  return Promise.race([promise, new Promise((_, reject) => {
    timer = setTimeout(() => reject(new Error(`fixture ${what} deadline`)), ms);
  })]).finally(() => clearTimeout(timer));
}

/**
 * `daemon: false` starts it with nobody to ask. Otherwise a fixture that names
 * no daemon gets one: the program sends no request before Nexus has said
 * whether an account is attached.
 */
export async function proxyChild(fixture, { ca, env = {}, daemon = !fixture.configuration.daemonEndpointPath } = {}) {
  let asked;
  if (daemon && process.env.NEXUS_PROXY_TEST_PROGRAM) {
    const home = join(fixture.directory, `nexus-${randomBytes(3).toString("hex")}`); mkdirSync(home, { mode: 0o700 });
    asked = await startDaemon(join(home, "d.sock"), nobodyAttached); asked.announce(join(home, "daemon-ipc-endpoint.json"));
    env = { NEXUS_HOME: home, ...env };
  }
  const child = spawn(...proxyProgram(["--config", fixture.path]), {
    stdio: ["ignore", "pipe", "pipe"], env: { PATH: "/usr/bin:/bin", HOME: fixture.directory,
      LANG: "C.UTF-8", LC_ALL: "C.UTF-8", NODE_NO_WARNINGS: "1", ...(ca ? { NODE_EXTRA_CA_CERTS: ca } : {}), ...env },
  });
  let stdout = "", stderr = "", exited = false;
  child.stdout.on("data", bytes => { stdout += bytes; });
  child.stderr.on("data", bytes => { stderr += bytes; });
  const exit = new Promise((resolve, reject) => {
    child.once("error", reject); child.once("exit", (code, signal) => { exited = true; void asked?.close(); resolve({ code, signal }); });
  });
  // Avoid an unobserved process error while readiness is still being read.
  exit.catch(() => {});
  const ready = await bounded(new Promise((resolve, reject) => {
    const inspect = () => {
      if (!stdout.includes("\n")) return;
      child.stdout.off("data", inspect);
      try {
        const value = JSON.parse(stdout.trim());
        assert.deepEqual(Object.keys(value).sort(), ["instanceId", "pluginInterface", "status"]);
        assert.equal(value.pluginInterface, 1); assert.equal(value.status, "ready");
        assert.match(value.instanceId, /^[0-9a-f]{32}$/);
        resolve(value);
      } catch { reject(new Error("fixture child readiness is invalid")); }
    };
    child.stdout.on("data", inspect); exit.then(() => reject(new Error("fixture child exited before readiness")), reject);
    inspect();
  }), PATIENT_MS, "start").catch(async error => { child.kill("SIGKILL"); await bounded(exit).catch(() => {}); throw error; });
  const close = async () => {
    if (!exited) child.kill("SIGTERM");
    const result = await bounded(exit, 3_000, "stop").catch(async error => {
      child.kill("SIGKILL"); await bounded(exit).catch(() => {}); throw error;
    });
    if (!killed) assert.deepEqual(result, { code: 0, signal: null });
  };
  // As after a crash: nothing gets the chance to be written.
  let killed = false;
  const kill = async () => { killed = true; child.kill("SIGKILL"); await bounded(exit); };
  return { kill, instanceId: ready.instanceId, close, output: () => ({ stdout, stderr }) };
}

export function controlClient(fixture, process) {
  let epoch = 1;
  const replies = new ControlReplayFence();
  return { setEpoch(value) { epoch = value; },
    async send(operation, payload, { instanceId = process.instanceId } = {}) {
      const now = Date.now(), path = `/nexus/v1/${operation}`, body = Buffer.from(JSON.stringify(payload));
      const signed = signControl({ key: fixture.key, body, method: "POST", path, proof: {
        pluginInterface: 1, direction: "core-to-plugin", grantId: fixture.configuration.grantId,
        manifestDigest: fixture.configuration.manifestDigest, requestId: randomBytes(16).toString("hex"),
        nonce: randomBytes(16).toString("hex"), issuedAtMs: now, expiresAtMs: now + 10000,
        instanceId, coreEpoch: epoch, operation, status: null, requestDigest: null,
      } });
      const response = await bounded(new Promise((resolve, reject) => {
        const outgoing = request({ host: "127.0.0.1", port: fixture.controlPort, method: "POST", path,
          agent: false, headers: { [CONTROL_HEADER]: signed.header, "content-type": "application/json",
            "content-length": String(body.length), "connection": "close" } }, incoming => {
          const chunks = []; incoming.on("data", chunk => chunks.push(chunk)); incoming.once("error", reject);
          incoming.once("end", () => resolve({ status: incoming.statusCode, headers: incoming.headers, body: Buffer.concat(chunks) }));
        });
        outgoing.once("error", reject); outgoing.setTimeout(PATIENT_MS, () => outgoing.destroy(new Error("fixture control timeout")));
        outgoing.end(body);
      }), PATIENT_MS, `control ${operation}`);
      // Current process identity comes from the owned child handle, never a reply proof.
      const verified = verifyControl({ header: response.headers[CONTROL_HEADER], body: response.body,
        key: fixture.key, method: "POST", path, status: response.status, nowMs: Date.now(), replayFence: replies,
        expected: { direction: "plugin-to-core", grantId: fixture.configuration.grantId,
          manifestDigest: fixture.configuration.manifestDigest, instanceId: process.instanceId,
          coreEpoch: epoch, requestId: signed.proof.requestId, requestDigest: signed.messageDigest } });
      return { status: response.status, payload: verified.payload, bytes: response.body };
    } };
}

export function modelRequest(fixture, routeToken, harness, body, { onChunk, headers = {} } = {}) {
  const suffix = harness === "claude" ? "claude/v1/messages" : "codex/v1/responses";
  const result = new Promise((resolve, reject) => {
    const outgoing = request({ host: "127.0.0.1", port: fixture.modelPort, method: "POST",
      path: `/a/${routeToken}/${suffix}?fixture=opaque%2Fquery&repeat=1&repeat=2`, agent: false,
      headers: { authorization: "Bearer disposable-native-auth", "x-api-key": "disposable-native-key",
        "anthropic-version": "2023-06-01", "content-type": "application/json", "content-length": String(body.length), ...headers } }, incoming => {
      const chunks = [];
      incoming.on("data", bytes => { chunks.push(bytes); onChunk?.(bytes); }); incoming.once("error", reject);
      incoming.once("end", () => resolve({ status: incoming.statusCode, headers: incoming.headers, body: Buffer.concat(chunks) }));
    });
    outgoing.once("error", reject); outgoing.setTimeout(4000, () => outgoing.destroy(new Error("fixture model timeout")));
    outgoing.end(body);
  });
  result.catch(() => {});
  return result;
}
