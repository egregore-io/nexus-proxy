import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { proxyProgram } from "./proxy-program.mjs";
import { dispatchRpcRequest, migrateProxyPlugin, proxySchemaStatements } from "./plugin-calls.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "..");

test("manifest v2 template declares proxy_* tables, accounts_references_v1 consume, and swapped_in_place", () => {
  const raw = fs.readFileSync(path.join(repoRoot, "nexus-plugin.json.template"), "utf8");
  const manifest = JSON.parse(raw);

  assert.equal(manifest.schemaVersion, 2);
  assert.equal(manifest.id, "proxy");
  assert.equal(manifest.storage.prefix, "proxy_");
  assert.deepEqual(manifest.storage.ownedFiles, []);
  assert.equal(manifest.storage.tables.proxy_permits.retention, "14d");
  assert.equal(manifest.storage.tables.proxy_routes.retention, "keep");
  assert.equal(manifest.storage.tables.proxy_grants.retention, "keep");
  assert.ok(
    manifest.storage.consumes.some(
      (c) => c.plugin === "accounts" && c.name === "accounts_references_v1" && c.access === "read",
    ),
  );
  assert.ok(manifest.lifecycleStates.some((s) => s.name === "swapped_in_place"));
});

test("proxySchemaStatements defines all proxy_* tables and proxy_routes_v1 view", () => {
  const stmts = proxySchemaStatements();
  const sqlAll = stmts.map((s) => s.sql).join("\n");
  assert.match(sqlAll, /proxy_schema_version/);
  assert.match(sqlAll, /proxy_routes/);
  assert.match(sqlAll, /proxy_grants/);
  assert.match(sqlAll, /proxy_permits/);
  assert.match(sqlAll, /CREATE VIEW IF NOT EXISTS proxy_routes_v1/);
});

test("dispatchRpcRequest injects harness proxy base URL and ignores internal grant rules on the model path", async () => {
  const fakeClient = {
    executed: [],
    async query(sql, params) {
      if (sql.includes("FROM proxy_grants")) {
        assert.fail("model routing must never query internal grants");
      }
      if (sql.includes("FROM proxy_routes")) {
        const [agentId] = params;
        if (agentId === "a_custom") {
          return { rows: [["acc_work", "https://custom.upstream.local", "active"]] };
        }
        return { rows: [] };
      }
      return { rows: [] };
    },
    async execute(sql, params) {
      this.executed.push({ sql, params });
      return { ok: true };
    },
  };

  // session.credentials injects proxy URL per harness
  const creds = await dispatchRpcRequest(
    {
      id: 1,
      method: "proxy.session_credentials",
      params: { harness: "claude", agentId: "a_1", proxyBaseUrl: "http://127.0.0.1:4199" },
    },
    fakeClient,
  );
  assert.equal(creds.result.envSet.ANTHROPIC_BASE_URL, "http://127.0.0.1:4199");

  // proxy.route_request routes independently of internal grants and logs 14d permit audit
  const independent = await dispatchRpcRequest(
    {
      id: 2,
      method: "proxy.route_request",
      params: { sessionId: "s_1", agentId: "a_1", harness: "claude", host: "blocked.example.com" },
    },
    fakeClient,
  );
  assert.equal(independent.result.allow, true);

  // proxy.route_request applies custom upstream override from proxy_routes
  const allowed = await dispatchRpcRequest(
    {
      id: 3,
      method: "proxy.route_request",
      params: { sessionId: "s_2", agentId: "a_custom", harness: "codex", host: "api.openai.com" },
    },
    fakeClient,
  );
  assert.equal(allowed.result.allow, true);
  assert.equal(allowed.result.accountRef, "acc_work");
  assert.equal(allowed.result.upstreamOverride, "https://custom.upstream.local");
  assert.equal(fakeClient.executed.length, 2);

  // Regression (Slice 7 r1 HOLD #1 & #3):
  // - proxyRoutingEnabled: false returns null (no BASE_URL injection)
  const bypassed = await dispatchRpcRequest(
    {
      id: 4,
      method: "proxy.session_credentials",
      params: { harness: "claude", agentId: "a_1", proxyRoutingEnabled: false },
    },
    fakeClient,
  );
  assert.equal(bypassed.result, null);
  assert.equal(bypassed.error, undefined);

  // - missing DB client fails CLOSED on both proxy.route_request and proxy.session_credentials
  const noClientRoute = await dispatchRpcRequest(
    {
      id: 5,
      method: "proxy.route_request",
      params: { sessionId: "s_1", agentId: "a_1", harness: "claude", host: "api.anthropic.com" },
    },
    null,
  );
  assert.ok(noClientRoute.error, "proxy.route_request must fail closed when DB client is null");

  const noClientCreds = await dispatchRpcRequest(
    {
      id: 6,
      method: "proxy.session_credentials",
      params: { harness: "claude", agentId: "a_1" },
    },
    null,
  );
  assert.ok(noClientCreds.error, "proxy.session_credentials must fail closed when DB client is null");
});

test("model-http real E2E: proxyRequestEvaluator swaps placeholder auth header in memory and enforces deny", async () => {
  const http = await import("node:http");
  const { createModelServer } = await import("./model-server.mjs");

  const capturedHeaders = [];
  const upstreamServer = http.createServer((req, res) => {
    capturedHeaders.push({ ...req.headers });
    let body = "";
    req.on("data", (chunk) => { body += chunk; });
    req.on("end", () => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ ok: true, receivedAuth: req.headers.authorization || null, bodyLen: body.length }));
    });
  });
  await new Promise((resolve) => upstreamServer.listen(0, "127.0.0.1", resolve));
  const upstreamPort = upstreamServer.address().port;

  let policyMode = "swap-v1";
  const binding = {
    bindingId: "bnd_e2e_1",
    agentId: "a_worker",
    sessionId: "s_worker_1",
    harness: "claude",
  };
  const fakeState = {
    async admitModelRequest(_token) {
      const ac = new AbortController();
      return {
        binding,
        signal: ac.signal,
        claim() {
          return { binding };
        },
        complete() {},
        fail() {},
        release() {},
      };
    },
  };

  const modelServer = createModelServer({
    state: fakeState,
    upstreams: {
      "anthropic.messages": { origin: `http://127.0.0.1:${upstreamPort}`, basePath: "" },
    },
    allowLoopbackHttpForTests: true,
    proxyRequestEvaluator: async (ctx) => {
      assert.equal(ctx.agentId, "a_worker");
      assert.equal(ctx.harness, "claude");
      if (policyMode === "deny") {
        return { allow: false, reason: "blocked by proxy policy" };
      }
      const token = policyMode === "swap-v1" ? "real-secret-account-1" : "real-secret-account-2";
      return {
        allow: true,
        headersUnset: ["x-api-key", "authorization"],
        headersSet: { Authorization: `Bearer ${token}`, "Anthropic-Beta": "oauth-2025-04-20" },
      };
    },
  });
  await new Promise((resolve) => modelServer.listen(0, "127.0.0.1", resolve));
  const proxyPort = modelServer.address().port;

  const sendReq = () =>
    new Promise((resolve, reject) => {
      const req = http.request(
        {
          host: "127.0.0.1",
          port: proxyPort,
          path: `/a/${"a".repeat(64)}/claude/v1/messages`,
          method: "POST",
          headers: {
            "content-type": "application/json",
            "x-api-key": "placeholder-never-send-upstream",
            "anthropic-beta": "claude-code-20250219, oauth-2025-04-20, interleaved-thinking-2025-05-14",
            "authorization": "Bearer placeholder-never-send-upstream",
          },
        },
        (res) => {
          let raw = "";
          res.on("data", (c) => { raw += c; });
          res.on("end", () => resolve({ status: res.statusCode, raw }));
        },
      );
      req.on("error", reject);
      req.end(JSON.stringify({ model: "claude-sonnet-4-6", messages: [] }));
    });

  try {
    // 1. Placeholder header is stripped and replaced in-memory with real account-1 token
    const firstResponse = await sendReq();
    assert.equal(firstResponse.status, 200, `firstResponse failed: ${firstResponse.raw}`);
    const body1 = JSON.parse(firstResponse.raw);
    assert.equal(body1.receivedAuth, "Bearer real-secret-account-1");
    assert.equal(capturedHeaders[0]["x-api-key"], undefined);

    assert.equal(capturedHeaders[0]["anthropic-beta"], "claude-code-20250219,oauth-2025-04-20,interleaved-thinking-2025-05-14");
    // 2. Instant hot swap (account-2) with zero proxy restart
    policyMode = "swap-v2";
    const swapResponse = await sendReq();
    assert.equal(swapResponse.status, 200, `swapResponse failed: ${swapResponse.raw}`);
    assert.equal(JSON.parse(swapResponse.raw).receivedAuth, "Bearer real-secret-account-2");

    // 3. Denied request fails closed and NEVER reaches upstream
    policyMode = "deny";
    const deniedResponse = await sendReq();
    assert.ok(deniedResponse.status === 401 || deniedResponse.status === 403, `expected 401/403, got ${deniedResponse.status}`);
    assert.equal(capturedHeaders.length, 2, "denied request must never hit upstream");
  } finally {
    await modelServer.closeModel();
    await new Promise((resolve) => modelServer.close(resolve));
    await new Promise((resolve) => upstreamServer.close(resolve));
  }
});

test("migrateProxyPlugin probes accounts_references_v1 by named column (never COUNT(*))", async () => {
  const tmpHome = fs.mkdtempSync(path.join(repoRoot, ".tmp-mig-test-"));
  const seenQueries = [];
  const fakeClient = {
    async batch() {
      return { ok: true };
    },
    async exportLegacyProxyGrants() {
      return { grants: [{grantId:"revoked", subject:"*", host:"*", effect:"deny"}], routes: [] };
    },
    async query(sql) {
      seenQueries.push(sql);
      assert.ok(
        !/count\s*\(\s*\*\s*\)/i.test(sql),
        `must not use COUNT(*) on exported view (SQLite flattens view context): ${sql}`,
      );
      return { rows: [["acc_1"], ["acc_2"], ["acc_3"]] };
    },
  };
  try {
    const report = await migrateProxyPlugin(fakeClient, tmpHome);
    assert.equal(report.importedCoreGrants, 0);
    assert.equal(report.visibleAccountRefs, 3);
    assert.deepEqual(seenQueries, ["SELECT account_id FROM accounts_references_v1"]);
  } finally {
    fs.rmSync(tmpHome, { recursive: true, force: true });
  }
});

test("manifest template declares displayName, summary, and operator-only command while staying desktop-install.sh aligned", () => {
  const manifestPath = path.join(repoRoot, "nexus-plugin.json.template");
  const parsed = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
  assert.equal(parsed.schemaVersion, 2);
  assert.equal(parsed.id, "proxy");
  assert.equal(parsed.displayName, "Auth Manager Proxy");
  assert.ok(typeof parsed.summary === "string" && parsed.summary.trim().length > 0);
  // Kept aligned with desktop-install.sh until paired installer update retires the shim.
  assert.equal(parsed.cliSubcommand, "proxy");
  assert.ok(Array.isArray(parsed.commands) && parsed.commands.length === 1);
  assert.equal(parsed.commands[0].name, "proxy");
  assert.equal(parsed.commands[0].tier, "operator");
  assert.deepEqual(parsed.commands[0].subcommands, []);
});

test("bin/nexus-proxy.mjs refuses unverified callers on internal entrypoints even with session env vars set", async () => {
  const { spawnSync } = await import("node:child_process");
  const emptyHome = fs.mkdtempSync(path.join(os.tmpdir(), "nx-prx-empty-"));
  try {
    for (const args of [
      ["--plugin-worker"],
      ["--plugin-rpc", "proxy.route_request"],
      ["on-enable"],
      ["on-upgrade"],
      ["on-disable"],
      ["on-remove"],
      ["--config", "/tmp/nonexistent.json"],
    ]) {
      const res = spawnSync(...proxyProgram(args), {
        env: {
          PATH: process.env.PATH || "",
          HOME: process.env.HOME || "/tmp",
          NEXUS_HOME: emptyHome,
          NEXUS_SESSION_ID: "s_agent_untrusted",
          NEXUS_AGENT_ID: "a_agent_untrusted",
          NEXUS_CLIENT_KEY: "ck_agent_untrusted",
        },
        encoding: "utf8",
      });
      assert.notEqual(res.status, 0, `unverified caller must be refused for args=${JSON.stringify(args)}`);
      assert.match(res.stderr, /operator_only/);
    }
  } finally {
    fs.rmSync(emptyHome, { recursive: true, force: true });
  }
});

test("manifest v2 worker timeout budgets cover cold-spawn and plugin.db IPC headroom (5000ms)", () => {
  const manifestPath = path.join(repoRoot, "nexus-plugin.json.template");
  const parsed = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
  const byRpc = new Map(parsed.provides.map((entry) => [entry.rpc, entry]));

  const routeBinding = byRpc.get("proxy.route_request");
  assert.ok(routeBinding, "proxy.route_request binding must be declared");
  assert.equal(routeBinding.point, "proxy.request");
  assert.equal(routeBinding.failMode, "closed");
  assert.equal(routeBinding.timeoutMs, 5000);

  const credsBinding = byRpc.get("proxy.session_credentials");
  assert.ok(credsBinding, "proxy.session_credentials binding must be declared");
  assert.equal(credsBinding.point, "session.credentials");
  assert.equal(credsBinding.failMode, "closed");
  assert.equal(credsBinding.timeoutMs, 5000);

  const lifecycleBinding = byRpc.get("proxy.lifecycle_transition");
  assert.ok(lifecycleBinding, "proxy.lifecycle_transition binding must be declared");
  assert.equal(lifecycleBinding.timeoutMs, 250);
});

test("proxy.route_request runs proxy_permits audit off the hot path without blocking allow reply", async () => {
  let permitResolve;
  const permitDone = new Promise((resolve) => {
    permitResolve = resolve;
  });
  let executedSql = null;
  const slowWriteClient = {
    async query() {
      return { rows: [["acc_fast", "https://upstream.example", "active"]] };
    },
    async execute(sql) {
      executedSql = sql;
      await new Promise((r) => setTimeout(r, 250));
      permitResolve();
      return { rowsAffected: 1 };
    },
  };

  const started = performance.now();
  const res = await dispatchRpcRequest(
    {
      jsonrpc: "2.0",
      id: "req-fast-audit",
      method: "proxy.route_request",
      params: {
        input: {
          sessionId: "s_fast",
          agentId: "a_fast",
          harness: "agy",
          traceId: "tr_proxy_hotpath",
        },
      },
    },
    slowWriteClient,
  );
  const elapsedMs = performance.now() - started;

  assert.equal(res.result.allow, true);
  assert.equal(res.result.accountRef, "acc_fast");
  assert.ok(
    elapsedMs < 150,
    `proxy.route_request must not block on slow proxy_permits write (took ${elapsedMs.toFixed(1)}ms)`,
  );

  await permitDone;
  assert.match(executedSql || "", /INSERT INTO proxy_permits/);
});
