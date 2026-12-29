/** What `on-enable` takes over from older versions, for both versions of the proxy. */
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import test from "node:test";
import { migrateProxyPlugin } from "./plugin-calls.mjs";

function setup(t, { routes = null } = {}) {
  const home = mkdtempSync(join(tmpdir(), "nx-take-")), older = join(home, "plugins", "egregore.proxy"), written = [];
  mkdirSync(join(older, "grants"), { recursive: true });
  t.after(() => rmSync(home, { recursive: true, force: true }));
  const client = { async batch(statements, migration) { assert.equal(migration, true); written.push(...statements); return {}; },
    async query() { throw new Error("no accounts plugin"); }, async exportLegacyProxyGrants() { return routes && { routes }; } };
  const rows = table => written.filter(entry => entry.sql.startsWith(`INSERT INTO ${table} `)).map(entry => entry.params);
  return { home, older, client, rows };
}

test("grants in files are taken over, links are not followed", async t => {
  const f = setup(t);
  writeFileSync(join(f.older, "a.json"), JSON.stringify({ grants: [{ id: "g1", agentId: "a_1", host: "api.example.test", effect: "deny" }, { host: "" }] }));
  writeFileSync(join(f.older, "b.json"), JSON.stringify([{ upstreamHost: "b.example.test" }]));
  writeFileSync(join(f.older, "note.txt"), "not a grant");
  const report = await migrateProxyPlugin(f.client, f.home);
  assert.equal(report.importedFileGrants, 2); assert.equal(report.visibleAccountRefs, 0); assert.equal(report.schemaApplied, true);
  assert.deepEqual(f.rows("proxy_grants").map(row => row.slice(0, 4)),
    [["g1", "a_1", "api.example.test", "deny"], ["file:*:b.example.test", "*", "b.example.test", "allow"]]);
  symlinkSync(join(f.older, "a.json"), join(f.older, "c.json"));
  await assert.rejects(migrateProxyPlugin(f.client, f.home));
});

test("routes an older Nexus kept are taken over, its installation grants are not", async t => {
  const f = setup(t, { routes: [{ agentId: "a_1", proxyUrl: "https://one.example.test" }, { agentId: "", proxyUrl: "x" }, { agentId: "a_2" }] });
  await migrateProxyPlugin(f.client, f.home);
  assert.deepEqual(f.rows("proxy_routes").map(row => row.slice(0, 2)), [["a_1", "https://one.example.test"]]);
  assert.deepEqual(f.rows("proxy_grants"), []);
});

test("routes in an early control database are taken over", async t => {
  const f = setup(t), folder = join(f.older, "grants", "g1"); mkdirSync(folder);
  const database = new DatabaseSync(join(folder, "control.sqlite3"));
  database.exec("CREATE TABLE control_bindings (agent_id TEXT, harness TEXT, account_ref TEXT); INSERT INTO control_bindings VALUES ('a_1', 'Claude', 'acc_1'), ('', 'codex', NULL), ('a_2', NULL, NULL)");
  database.close();
  await migrateProxyPlugin(f.client, f.home);
  assert.deepEqual(f.rows("proxy_routes").map(row => row.slice(0, 3)), [["a_1", "claude", "acc_1"], ["a_2", "", null]]);
});
