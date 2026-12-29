/**
 * The plugin's functions for the tests, for either version. With
 * NEXUS_PROXY_TEST_PROGRAM the named program is started the way Nexus starts a
 * plugin, and the test's database client answers as the daemon.
 */
import { spawn } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import * as worker from "../src/plugin-worker.mjs";
import * as database from "../src/plugin-db-client.mjs";
import { proxyProgram } from "./proxy-program.mjs";

const program = () => Boolean(process.env.NEXUS_PROXY_TEST_PROGRAM);
const TOKEN = "fixture-plugin-token";

const calls = {
  "plugin.db.query": (client, params) => client.query(params.sql, params.params),
  "plugin.db.execute": (client, params) => client.execute(params.sql, params.params),
  "plugin.db.batch": (client, params) => client.batch(params.statements, params.mode === "migration"),
  "account_binding.get": async (client, params) => {
    if (!client.accountOnRecord) throw Object.assign(new Error("unknown method"), { rpcCode: -32601 });
    return { bindings: [await client.accountOnRecord(params)].filter(Boolean).map(accountId => ({ ...params, accountId, status: "active" })) };
  },
  "plugin.legacy.export_proxy_grants": client => client.exportLegacyProxyGrants(),
};

async function daemon(client, home, onCall = () => {}) {
  const folder = mkdtempSync(join(tmpdir(), "nx-pl-")), path = join(folder, "d.sock");
  let failure = null, running = 0;
  const server = createServer(socket => {
    let data = Buffer.alloc(0); socket.on("error", () => {});
    socket.on("data", async bytes => {
      data = Buffer.concat([data, bytes]);
      if (data.length < 4 || data.length < 4 + data.readUInt32BE(0)) return;
      const { call, requestId, caller } = JSON.parse(data.subarray(4, 4 + data.readUInt32BE(0))); data = Buffer.alloc(0);
      onCall(call.method); running++;
      let reply;
      try {
        // Nexus answers this one only to the operator, the others to the plugin.
        const allowed = call.method === "account_binding.get" ? caller?.sessionId === "local-operator" && !call.params.pluginToken : call.params.pluginToken === TOKEN;
        if (!allowed) throw new Error("wrong token");
        reply = { result: await calls[call.method](client, call.params) ?? null };
      } catch (error) {
        if (error?.code === "ERR_ASSERTION") failure = error;
        reply = { error: { code: error?.rpcCode ?? -32000, message: String(error?.message ?? error) } };
      }
      running--;
      const body = Buffer.from(JSON.stringify({ version: 1, requestId, ...reply })), size = Buffer.alloc(4);
      size.writeUInt32BE(body.length); if (!socket.destroyed) socket.end(Buffer.concat([size, body]));
    });
  });
  await new Promise(resolve => server.listen(path, resolve));
  writeFileSync(join(home, "daemon-ipc-endpoint.json"), JSON.stringify({ version: 1, path, token: "boot" }), { mode: 0o600 });
  return { check: () => { if (failure) throw failure; }, async close() {
    while (running) await new Promise(resolve => setTimeout(resolve, 10));
    server.close(); rmSync(folder, { recursive: true, force: true });
  } };
}

const start = (args, home, client) => {
  const [command, input] = proxyProgram(args);
  return spawn(command, input, { stdio: ["pipe", "pipe", "pipe"],
    env: { PATH: process.env.PATH, HOME: home, NEXUS_HOME: home, ...(client ? { NEXUS_PLUGIN_DB_TOKEN: TOKEN } : {}) } });
};
const text = async stream => { let out = ""; for await (const part of stream) out += part; return out; };

async function workerCall(request, client) {
  const home = mkdtempSync(join(tmpdir(), "nx-ph-"));
  let audited; const auditStarted = new Promise(resolve => { audited = resolve; });
  const nexus = client ? await daemon(client, home, method => { if (method === "plugin.db.execute") audited(); }) : null;
  const child = start(["--plugin-worker"], home, client);
  const exited = new Promise(resolve => child.once("exit", resolve));
  child.stderr.resume();
  child.stdin.write(`${JSON.stringify(request)}\n`);
  let out = "";
  for await (const part of child.stdout) { out += part; if (out.includes("\n")) break; }
  const reply = JSON.parse(out.split("\n")[0]);
  // The audit goes on its own way; the JavaScript one has at least begun by now.
  if (client && request.method === "proxy.route_request" && reply.result) await auditStarted;
  child.stdin.end();
  void exited.then(async () => { await nexus?.close(); rmSync(home, { recursive: true, force: true }); });
  nexus?.check();
  return reply;
}

export async function runHook(hook, client, home) {
  const nexus = client ? await daemon(client, home) : null;
  const child = start([hook], home, client); child.stdin.end();
  const [out, error, code] = await Promise.all([text(child.stdout), text(child.stderr), new Promise(resolve => child.once("exit", resolve))]);
  await nexus?.close();
  nexus?.check();
  if (code !== 0) throw new Error(JSON.parse(error).error.message);
  return JSON.parse(out);
}

/** Everything the worker writes while it answers one request. */
export async function workerTranscript(request, client) {
  const home = mkdtempSync(join(tmpdir(), "nx-pt-")), nexus = await daemon(client, home), child = start(["--plugin-worker"], home, client);
  child.stdin.end(`${JSON.stringify(request)}\n`);
  const parts = await Promise.all([text(child.stdout), text(child.stderr), new Promise(resolve => child.once("exit", resolve))]);
  await nexus.close(); rmSync(home, { recursive: true, force: true });
  return parts.slice(0, 2).join("");
}

export const dispatchRpcRequest = (request, client) =>
  program() ? workerCall(request, client) : worker.dispatchRpcRequest(request, client);
export const migrateProxyPlugin = async (client, home) =>
  program() ? (await runHook("on-enable", client, home)).migration : database.migrateProxyPlugin(client, home);
export const proxySchemaStatements = () => program() ? schemaOf : database.proxySchemaStatements();

let schemaOf;
if (program()) {
  const home = mkdtempSync(join(tmpdir(), "nx-ps-")), batches = [];
  await runHook("on-enable", { batch: async statements => { batches.push(statements); }, query: async () => ({ rows: [] }),
    exportLegacyProxyGrants: async () => null }, home);
  rmSync(home, { recursive: true, force: true });
  schemaOf = batches[0].slice(0, -1);
}
