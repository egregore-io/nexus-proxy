/**
 * Nexus daemon `plugin.db.*` Unix-socket IPC client and `proxy_*`
 * schema migration for `@egregore/nexus-proxy` (Auth Manager proxy routing).
 *
 * Security invariants:
 * - Never opens `nexus.db` directly: all reads/writes route through the daemon's
 *   `plugin.db.*` IPC authenticated with the boot-scoped `NEXUS_PLUGIN_DB_TOKEN`.
 * - Reads non-secret account references strictly via the derived read grant on
 *   `accounts_references_v1` (never touches `accounts_credentials`).
 * - Refuses symlinks when importing legacy `$NEXUS_HOME/plugins/egregore.proxy` grants.
 */
import crypto from "node:crypto";
import fs from "node:fs";
import net from "node:net";
import path from "node:path";

const PROTOCOL_VERSION = 1;
const MAX_ENDPOINT_BYTES = 16 * 1024;
const MAX_FRAME_BYTES = 8 * 1024 * 1024;
const IPC_TIMEOUT_MS = 15_000;

function readRegularBounded(filePath, maxBytes) {
  const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0);
  const fd = fs.openSync(filePath, flags);
  try {
    const st = fs.fstatSync(fd);
    if (!st.isFile()) {
      throw new Error(`refusing non-regular file: ${filePath}`);
    }
    if (st.size > maxBytes) {
      throw new Error(`file exceeds ${maxBytes} byte bound: ${filePath}`);
    }
    const buf = Buffer.alloc(st.size);
    let offset = 0;
    while (offset < st.size) {
      const n = fs.readSync(fd, buf, offset, st.size - offset, offset);
      if (n <= 0) break;
      offset += n;
    }
    return buf.subarray(0, offset);
  } finally {
    fs.closeSync(fd);
  }
}

function sendUnixFrame(socketPath, requestObj) {
  return new Promise((resolve, reject) => {
    const payload = Buffer.from(JSON.stringify(requestObj), "utf8");
    if (payload.length > MAX_FRAME_BYTES) {
      reject(new Error("plugin.db request exceeds max frame size"));
      return;
    }
    const header = Buffer.alloc(4);
    header.writeUInt32BE(payload.length, 0);

    const sock = net.createConnection(socketPath);
    let settled = false;
    const chunks = [];
    let totalLen = 0;
    let expectedLen = null;

    const finish = (err, val) => {
      if (settled) return;
      settled = true;
      sock.destroy();
      if (err) reject(err);
      else resolve(val);
    };

    sock.setTimeout(IPC_TIMEOUT_MS, () => finish(Object.assign(new Error("daemon IPC timed out"), {
      code: "proxy_timeout",
      isTimeout: true,
    })));
    sock.on("error", (err) => finish(err));
    sock.on("connect", () => {
      sock.write(Buffer.concat([header, payload]));
    });
    sock.on("data", (buf) => {
      chunks.push(buf);
      totalLen += buf.length;
      if (expectedLen === null && totalLen >= 4) {
        const combined = Buffer.concat(chunks);
        expectedLen = combined.readUInt32BE(0);
        if (expectedLen <= 0 || expectedLen > MAX_FRAME_BYTES) {
          finish(new Error("invalid daemon IPC response length"));
          return;
        }
      }
      if (expectedLen !== null && totalLen >= 4 + expectedLen) {
        const combined = Buffer.concat(chunks);
        const body = combined.subarray(4, 4 + expectedLen).toString("utf8");
        try {
          finish(null, JSON.parse(body));
        } catch (e) {
          finish(new Error(`invalid daemon IPC JSON response: ${e.message}`));
        }
      }
    });
    sock.on("end", () => {
      if (!settled) finish(new Error("daemon IPC closed before full response"));
    });
  });
}

export function createDaemonProxyRequestEvaluator({
  nexusHome = process.env.NEXUS_HOME || "",
  endpointPath = "",
  pluginToken = process.env.NEXUS_PLUGIN_DB_TOKEN || "",
} = {}) {
  const manifestPath = endpointPath
    ? String(endpointPath)
    : nexusHome
      ? path.join(String(nexusHome), "daemon-ipc-endpoint.json")
      : "";
  if (!manifestPath) return null;

  return async function evaluateProxyRequest(context) {
    if (!fs.existsSync(manifestPath)) {
      return null;
    }
    const raw = readRegularBounded(manifestPath, MAX_ENDPOINT_BYTES);
    const ep = JSON.parse(raw.toString("utf8"));
    if (ep.version !== PROTOCOL_VERSION || !ep.path || !ep.token) {
      throw new Error("invalid daemon-ipc-endpoint.json");
    }
    const params = {
      agentId: context.agentId || "",
      sessionId: context.sessionId || "",
      harness: context.harness || "",
      provider: context.provider || "",
      upstreamHost: context.upstreamHost || "",
      path: context.path || "",
      method: context.method || "POST",
      ...(context.traceId ? { traceId: context.traceId } : {}),
      ...(context.forceRefreshAfter401 ? { forceRefreshAfter401: true } : {}),
      ...(context.failedFingerprint ? { failedFingerprint: context.failedFingerprint } : {}),
      ...(pluginToken ? { pluginToken } : {}),
    };
    const req = {
      version: PROTOCOL_VERSION,
      token: ep.token,
      requestId: `prxreq_${Date.now()}_${crypto.randomBytes(6).toString("hex")}`,
      caller: null,
      call: {
        mode: "query",
        method: "plugin.proxy.evaluate_request",
        params,
      },
    };
    const resp = await sendUnixFrame(ep.path, req);
    if (resp.version !== PROTOCOL_VERSION) {
      throw new Error(`unexpected daemon IPC response version ${resp.version}`);
    }
    if (resp.error) {
      const code = resp.error.code;
      // Older daemons without plugin.proxy.evaluate_request fall through cleanly.
      if (code === -32601) return null;
      const msg = String(resp.error.message ?? "");
      const err = new Error(
        `plugin.proxy.evaluate_request failed (${code}): ${msg}`,
      );
      if (/timed out|timeout/i.test(msg)) {
        err.code = "proxy_timeout";
        err.isTimeout = true;
      }
      throw err;
    }
    return resp.result ?? null;
  };
}

export class PluginDbClient {
  constructor(nexusHome, pluginToken) {
    this.nexusHome = nexusHome;
    this.pluginToken = pluginToken;
  }

  static fromEnv(nexusHome) {
    const token = (process.env.NEXUS_PLUGIN_DB_TOKEN || "").trim();
    if (!token) return null;
    return new PluginDbClient(nexusHome, token);
  }

  async callIpc(method, params) {
    const manifestPath = path.join(this.nexusHome, "daemon-ipc-endpoint.json");
    const raw = readRegularBounded(manifestPath, MAX_ENDPOINT_BYTES);
    const ep = JSON.parse(raw.toString("utf8"));
    if (ep.version !== PROTOCOL_VERSION || !ep.path || !ep.token) {
      throw new Error("invalid daemon-ipc-endpoint.json");
    }
    const req = {
      version: PROTOCOL_VERSION,
      token: ep.token,
      requestId: `prxplg_${Date.now()}_${crypto.randomBytes(6).toString("hex")}`,
      caller: null,
      call: {
        mode: "query",
        method,
        params,
      },
    };
    const resp = await sendUnixFrame(ep.path, req);
    if (resp.version !== PROTOCOL_VERSION) {
      throw new Error(`unexpected IPC response version ${resp.version}`);
    }
    if (resp.error) {
      const err = new Error(`${method} failed (${resp.error.code}): ${resp.error.message}`);
      err.rpcCode = resp.error.code;
      throw err;
    }
    return resp.result ?? null;
  }

  async query(sql, params = []) {
    return this.callIpc("plugin.db.query", {
      pluginToken: this.pluginToken,
      sql,
      params,
    });
  }

  async execute(sql, params = []) {
    return this.callIpc("plugin.db.execute", {
      pluginToken: this.pluginToken,
      sql,
      params,
    });
  }

  async batch(statements, migrationMode = false) {
    return this.callIpc("plugin.db.batch", {
      pluginToken: this.pluginToken,
      statements,
      mode: migrationMode ? "migration" : "normal",
    });
  }

  async exportLegacyProxyGrants() {
    try {
      return await this.callIpc("plugin.legacy.export_proxy_grants", {
        pluginToken: this.pluginToken,
      });
    } catch (err) {
      if (err.rpcCode === -32601) return null;
      throw err;
    }
  }
}

export function proxySchemaStatements() {
  return [
    {
      sql: `CREATE TABLE IF NOT EXISTS proxy_schema_version (
        version    INTEGER PRIMARY KEY,
        applied_at TEXT NOT NULL
      )`,
    },
    {
      sql: `CREATE TABLE IF NOT EXISTS proxy_routes (
        agent_id     TEXT NOT NULL,
        harness      TEXT NOT NULL DEFAULT '',
        account_ref  TEXT,
        upstream_url TEXT,
        mode         TEXT NOT NULL DEFAULT 'active',
        updated_at   TEXT NOT NULL,
        PRIMARY KEY (agent_id, harness)
      )`,
    },
    {
      sql: `CREATE TABLE IF NOT EXISTS proxy_grants (
        grant_id    TEXT PRIMARY KEY,
        subject     TEXT NOT NULL,
        host        TEXT NOT NULL,
        effect      TEXT NOT NULL CHECK(effect IN ('allow', 'deny')),
        source      TEXT NOT NULL DEFAULT 'migrated',
        updated_at  TEXT NOT NULL
      )`,
    },
    {
      sql: `CREATE INDEX IF NOT EXISTS idx_proxy_grants_subject_host
            ON proxy_grants(subject, host)`,
    },
    {
      sql: `CREATE TABLE IF NOT EXISTS proxy_permits (
        seq          INTEGER PRIMARY KEY AUTOINCREMENT,
        session_id   TEXT NOT NULL,
        agent_id     TEXT NOT NULL,
        harness      TEXT NOT NULL,
        account_ref  TEXT,
        decision     TEXT NOT NULL,
        issued_at_ms INTEGER NOT NULL
      )`,
    },
    {
      sql: `CREATE INDEX IF NOT EXISTS idx_proxy_permits_issued
            ON proxy_permits(issued_at_ms DESC)`,
    },
    {
      sql: `CREATE VIEW IF NOT EXISTS proxy_routes_v1 AS
            SELECT agent_id, harness, account_ref, upstream_url, mode, updated_at
            FROM proxy_routes`,
    },
  ];
}

/**
 * Idempotent Slice 7 `on-enable`/`on-upgrade` migration:
 * 1. Creates `proxy_*` tables and `proxy_routes_v1` view in `nexus.db`.
 * 2. Imports legacy grants from `$NEXUS_HOME/plugins/egregore.proxy` (JSON grant files,
 *    refusing symlinks!) and from core's migration-gated `plugin.legacy.export_proxy_grants`.
 * 3. Adopt-first: reads `accounts_references_v1` (when `accounts` is enabled and granted) to
 *    confirm non-secret account reference interop without touching credentials.
 */
export async function migrateProxyPlugin(client, nexusHome) {
  const nowIso = new Date().toISOString();
  const report = {
    schemaApplied: false,
    importedFileGrants: 0,
    importedCoreGrants: 0,
    visibleAccountRefs: 0,
  };

  const ddl = [
    ...proxySchemaStatements(),
    {
      sql: "INSERT OR IGNORE INTO proxy_schema_version (version, applied_at) VALUES (1, ?)",
      params: [nowIso],
    },
  ];
  await client.batch(ddl, true);
  report.schemaApplied = true;

  const stmts = [];

  // Import legacy `$NEXUS_HOME/plugins/egregore.proxy` grants folder (both per-grant
  // `grants/<grant_id>/control.sqlite3` control_metadata/control_bindings — NEVER touching
  // `control.key` — and legacy top-level JSON grant files, strictly refusing symlinks!).
  const legacyDir = path.join(nexusHome, "plugins", "egregore.proxy");
  if (fs.existsSync(legacyDir)) {
    const dirStat = fs.lstatSync(legacyDir);
    if (!dirStat.isSymbolicLink() && dirStat.isDirectory()) {
      // 2a. Real per-grant `grants/<grant_id>/control.sqlite3` stores
      const grantsSubdir = path.join(legacyDir, "grants");
      if (fs.existsSync(grantsSubdir)) {
        const gStat = fs.lstatSync(grantsSubdir);
        if (!gStat.isSymbolicLink() && gStat.isDirectory()) {
          const { DatabaseSync } = await import("node:sqlite");
          for (const grantEntry of fs.readdirSync(grantsSubdir)) {
            const grantDir = path.join(grantsSubdir, grantEntry);
            const geStat = fs.lstatSync(grantDir);
            if (geStat.isSymbolicLink() || !geStat.isDirectory()) continue;
            const ctrlDbPath = path.join(grantDir, "control.sqlite3");
            if (!fs.existsSync(ctrlDbPath)) continue;
            const dbStat = fs.lstatSync(ctrlDbPath);
            if (dbStat.isSymbolicLink() || !dbStat.isFile()) continue;
            const db = new DatabaseSync(ctrlDbPath, { open: true, readOnly: true });
            try {
              // Control registration is internal. Only adopt route bindings.
              const bindings = db
                .prepare("SELECT agent_id, harness, account_ref FROM control_bindings")
                .all();
              for (const b of bindings) {
                const aid = String(b?.agent_id || "").trim();
                const harness = String(b?.harness || "").trim().toLowerCase();
                if (!aid) continue;
                const ref = b?.account_ref ? String(b.account_ref) : null;
                stmts.push({
                  sql: `INSERT INTO proxy_routes (agent_id, harness, account_ref, mode, updated_at)
                        VALUES (?, ?, ?, 'active', ?)
                        ON CONFLICT(agent_id, harness) DO NOTHING`,
                  params: [aid, harness, ref, nowIso],
                });
              }
            } finally {
              db.close();
            }
          }
        }
      }

      // 2b. Legacy top-level JSON grant files
      for (const entry of fs.readdirSync(legacyDir)) {
        if (!entry.endsWith(".json")) continue;
        const full = path.join(legacyDir, entry);
        const raw = readRegularBounded(full, 256 * 1024);
        const doc = JSON.parse(raw.toString("utf8"));
        const items = Array.isArray(doc) ? doc : Array.isArray(doc.grants) ? doc.grants : [doc];
        for (const g of items) {
          if (!g || typeof g !== "object") continue;
          const host = String(g.host || g.upstreamHost || "").trim();
          if (!host) continue;
          const subject = String(g.subject || g.agentId || "*").trim() || "*";
          const effect = g.effect === "deny" ? "deny" : "allow";
          const gid = String(g.id || g.grantId || `file:${subject}:${host}`);
          stmts.push({
            sql: `INSERT INTO proxy_grants (grant_id, subject, host, effect, source, updated_at)
                  VALUES (?, ?, ?, ?, 'legacy_file', ?)
                  ON CONFLICT(grant_id) DO UPDATE SET
                    effect = excluded.effect,
                    updated_at = excluded.updated_at`,
            params: [gid, subject, host, effect, nowIso],
          });
          report.importedFileGrants += 1;
        }
      }
    }
  }

  // Older cores also return installation grants here. Never project those
  // into the model plane, even if the exporter encoded them as wildcard ACLs.
  const exported = await client.exportLegacyProxyGrants();
  if (exported && Array.isArray(exported.routes)) {
    for (const r of exported.routes) {
      const aid = String(r.agentId || "").trim();
      const url = String(r.proxyUrl || r.upstreamUrl || "").trim();
      if (!aid || !url) continue;
      stmts.push({
        sql: `INSERT INTO proxy_routes (agent_id, harness, upstream_url, mode, updated_at)
              VALUES (?, '', ?, 'active', ?)
              ON CONFLICT(agent_id, harness) DO NOTHING`,
        params: [aid, url, nowIso],
      });
    }
  }

  for (let i = 0; i < stmts.length; i += 200) {
    await client.batch(stmts.slice(i, i + 200), true);
  }

  // Probe optional derived read grant on `accounts_references_v1` (zero credentials!).
  // Select a named view column (not `COUNT(*)`) so SQLite preserves the view context for
  // core's SQLite authorizer instead of flattening `COUNT(*)` into a direct table scan.
  try {
    const refs = await client.query("SELECT account_id FROM accounts_references_v1", []);
    report.visibleAccountRefs = Array.isArray(refs?.rows) ? refs.rows.length : 0;
  } catch {
    report.visibleAccountRefs = 0;
  }

  return report;
}
