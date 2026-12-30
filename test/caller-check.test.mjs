import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { startMockDaemon } from "./mock-daemon.mjs";
import { proxyProgram } from "./proxy-program.mjs";

const ENTRYPOINTS = [
  ["--plugin-worker"],
  ["--plugin-rpc", "proxy.route_request"],
  ["on-enable"],
  ["on-upgrade"],
  ["on-disable"],
  ["on-remove"],
  ["--config", "/tmp/nonexistent.json"],
];

function cleanEnv(nexusHome, extra = {}) {
  return {
    PATH: process.env.PATH || "",
    HOME: process.env.HOME || "/tmp",
    NEXUS_HOME: nexusHome,
    ...extra,
  };
}

function runAsync(args, env) {
  return new Promise((resolve, reject) => {
    const [cmd, cmdArgs] = proxyProgram(args);
    const child = spawn(cmd, cmdArgs, { env, stdio: ["ignore", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    const timer = setTimeout(() => {
      child.kill("SIGKILL");
      reject(new Error(`timed out running ${JSON.stringify(args)}`));
    }, 5000);
    child.stdout.setEncoding("utf8");
    child.stderr.setEncoding("utf8");
    child.stdout.on("data", (d) => { stdout += d; });
    child.stderr.on("data", (d) => { stderr += d; });
    child.once("error", (err) => { clearTimeout(timer); reject(err); });
    child.once("exit", (status) => { clearTimeout(timer); resolve({ status, stdout, stderr }); });
  });
}

test("proxy entrypoints refuse callers without daemon even when session vars are unset", async () => {
  const emptyHome = fs.mkdtempSync(path.join(os.tmpdir(), "nx-empty-"));
  try {
    for (const args of ENTRYPOINTS) {
      const res = await runAsync(args, cleanEnv(emptyHome));
      assert.notEqual(res.status, 0, `expected refusal for ${JSON.stringify(args)}`);
      assert.match(res.stderr, /operator_only/);
    }
  } finally {
    fs.rmSync(emptyHome, { recursive: true, force: true });
  }
});

test("proxy entrypoints refuse non-operator daemon responses, wrong plugin tokens, and invalid plugin tokens", async (t) => {
  const mock = await startMockDaemon(t, (req) => {
    if (req.call.method === "plugin.db.whoami") {
      if (req.call.params.pluginToken === "valid-proxy-token") {
        return { version: 1, requestId: req.requestId, result: { pluginId: "proxy", prefix: "proxy_" } };
      }
      if (req.call.params.pluginToken === "other-plugin-token") {
        return { version: 1, requestId: req.requestId, result: { pluginId: "accounts", prefix: "accounts_" } };
      }
      return { version: 1, requestId: req.requestId, error: { code: -32001, message: "unauthorized" } };
    }
    return {
      version: 1,
      requestId: req.requestId,
      result: { agentId: "a_test", sessionId: "s_test", tier: "agent" },
    };
  });
  for (const args of ENTRYPOINTS) {
    const res = await runAsync(args, cleanEnv(mock.nexusHome));
    assert.notEqual(res.status, 0, `expected agent refusal for ${JSON.stringify(args)}`);
    assert.match(res.stderr, /operator_only/);
  }
  const wrongPlugin = await runAsync(["on-disable"], cleanEnv(mock.nexusHome, { NEXUS_PLUGIN_DB_TOKEN: "other-plugin-token" }));
  assert.notEqual(wrongPlugin.status, 0);
  assert.match(wrongPlugin.stderr, /operator_only/);

  const badTok = await runAsync(["on-disable"], cleanEnv(mock.nexusHome, { NEXUS_PLUGIN_DB_TOKEN: "bad-token" }));
  assert.notEqual(badTok.status, 0);
  assert.match(badTok.stderr, /operator_only/);

  const okTok = await runAsync(["on-disable"], cleanEnv(mock.nexusHome, { NEXUS_PLUGIN_DB_TOKEN: "valid-proxy-token" }));
  assert.equal(okTok.status, 0, okTok.stderr);
});

test("proxy entrypoints allow daemon-verified local operator and ignore unrelated env vars", async (t) => {
  const mock = await startMockDaemon(t, (req) => ({
    version: 1,
    requestId: req.requestId,
    result: { agentId: null, sessionId: "local-operator", tier: "admin" },
  }));
  for (const args of [["on-disable"], ["on-remove"]]) {
    const res = await runAsync(args, cleanEnv(mock.nexusHome, {
      NEXUS_SESSION_ID: "ignored",
      NEXUS_AGENT_ID: "ignored",
      NEXUS_CLIENT_KEY: "ignored",
      NEXUS_RUNTIME_ID: "ignored",
    }));
    assert.equal(res.status, 0, res.stderr);
  }
});

test("only the daemon's exact proxy service identity can run a supervised hook", async (t) => {
  const result = { sessionId: "plugin:proxy", name: "plugin proxy", role: "system", tier: "system" };
  const mock = await startMockDaemon(t, req => {
    assert.equal(req.caller, null);
    return { version: 1, requestId: req.requestId, result };
  });
  const run = () => runAsync(["on-disable"], cleanEnv(mock.nexusHome));
  const service = await run();
  assert.equal(service.status, 0, service.stderr);
  result.sessionId = "plugin:accounts";
  assert.notEqual((await run()).status, 0);
  result.sessionId = "plugin:proxy";
  result.agentId = "a_other";
  assert.notEqual((await run()).status, 0);
});
