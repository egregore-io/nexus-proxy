/**
 * Plugin worker and lifecycle hook handler for `@egregore/nexus-proxy`
 * (Auth Manager proxy routing).
 *
 * Serves:
 * - `proxy.session_credentials` (`session.credentials`, order 200, fail-closed):
 *   injects proxy base URL & ensures placeholder-only credential routing when proxy routing is active.
 * - `proxy.route_request` (`proxy.request`, order 200, fail-closed):
 *   applies `proxy_routes` upstream overrides,
 *   and records a 14d permit audit entry in `proxy_permits` (zero secret material).
 * - `proxy.lifecycle_transition` (`lifecycle.transition`, order 200, fail-open).
 */
import readline from "node:readline";
import path from "node:path";
import { PluginDbClient, migrateProxyPlugin } from "./plugin-db-client.mjs";

function resolveNexusHome() {
  return (process.env.NEXUS_HOME || path.join(process.env.HOME || "/", ".nexus")).trim();
}

export async function runEnableOrUpgradeHook() {
  const nexusHome = resolveNexusHome();
  const client = PluginDbClient.fromEnv(nexusHome);
  let migration = null;
  if (client) {
    migration = await migrateProxyPlugin(client, nexusHome);
  }
  return { ok: true, migration };
}

function logWorkerEvent(event, data = {}) {
  try {
    process.stderr.write(
      JSON.stringify({ ts: new Date().toISOString(), component: "nexus-proxy.plugin", event, ...data }) + "\n",
    );
  } catch {
    // ignore stderr write failures
  }
}

const MAX_PENDING_PERMIT_AUDITS = 64;
let pendingPermitAudits = 0;

function extractTraceId(params, input) {
  const raw =
    input?.traceId ||
    input?.trace_id ||
    params?.traceId ||
    params?.trace_id ||
    "";
  return typeof raw === "string" ? raw.trim() : "";
}

function enqueuePermitAudit(client, { sessionId, agentId, harness, accountRef, decision, issuedAtMs, traceId }) {
  if (!client || typeof client.execute !== "function") {
    return;
  }
  if (pendingPermitAudits >= MAX_PENDING_PERMIT_AUDITS) {
    logWorkerEvent("proxy.permit_audit.dropped", {
      trace_id: traceId || undefined,
      decision,
      pending: pendingPermitAudits,
      reason: "audit_queue_saturated",
    });
    return;
  }
  pendingPermitAudits += 1;
  const started = performance.now();
  Promise.resolve()
    .then(() =>
      client.execute(
        `INSERT INTO proxy_permits (session_id, agent_id, harness, account_ref, decision, issued_at_ms)
         VALUES (?, ?, ?, ?, ?, ?)`,
        [sessionId, agentId, harness, accountRef, decision, issuedAtMs],
      ),
    )
    .then(() => {
      const permitWriteMs = Math.round((performance.now() - started) * 100) / 100;
      if (permitWriteMs >= 100) {
        logWorkerEvent("proxy.permit_audit.slow", {
          trace_id: traceId || undefined,
          decision,
          permit_write_ms: permitWriteMs,
        });
      }
    })
    .catch((err) => {
      const permitWriteMs = Math.round((performance.now() - started) * 100) / 100;
      logWorkerEvent("proxy.permit_audit.failed", {
        trace_id: traceId || undefined,
        decision,
        permit_write_ms: permitWriteMs,
        message: String(err?.message || err),
      });
    })
    .finally(() => {
      pendingPermitAudits = Math.max(0, pendingPermitAudits - 1);
    });
}

async function handleSessionCredentials(params, client) {
  if (params?.proxyRoutingEnabled === false) {
    return null;
  }
  if (!client) {
    throw new Error("proxy.session_credentials requires plugin DB client (fail-closed)");
  }
  const traceId = extractTraceId(params, null);
  const harness = String(params?.harness || "").toLowerCase();
  const agentId = String(params?.agentId || params?.sessionId || "");
  const proxyUrl = String(
    params?.proxyBaseUrl || process.env.NEXUS_PROXY_BASE_URL || "http://127.0.0.1:4101",
  );

  // Check per-agent routing mode in `proxy_routes` (fail-closed on DB errors and `mode === 'deny'`)
  let routeQueryMs = 0;
  if (agentId) {
    const qStart = performance.now();
    const q = await client.query(
      "SELECT mode, upstream_url FROM proxy_routes WHERE agent_id = ? AND (harness = ? OR harness = '') ORDER BY CASE WHEN harness = ? THEN 0 ELSE 1 END LIMIT 1",
      [agentId, harness, harness],
    );
    routeQueryMs = Math.round((performance.now() - qStart) * 100) / 100;
    if (q?.rows?.length) {
      const mode = String(q.rows[0][0] || "");
      if (mode === "bypass") {
        logWorkerEvent("proxy.session_credentials.timing", {
          trace_id: traceId || undefined,
          harness,
          agent_id: agentId,
          mode,
          route_query_ms: routeQueryMs,
        });
        return null;
      }
      if (mode === "deny") {
        logWorkerEvent("proxy.session_credentials.timing", {
          trace_id: traceId || undefined,
          harness,
          agent_id: agentId,
          mode,
          route_query_ms: routeQueryMs,
        });
        throw new Error(`proxy routing explicitly denied for agent '${agentId}'`);
      }
    }
  }

  logWorkerEvent("proxy.session_credentials.timing", {
    trace_id: traceId || undefined,
    harness,
    agent_id: agentId || undefined,
    mode: "active",
    route_query_ms: routeQueryMs,
  });

  const envSet = {};
  if (harness === "claude") {
    envSet.ANTHROPIC_BASE_URL = proxyUrl;
  } else if (harness === "codex") {
    envSet.OPENAI_BASE_URL = proxyUrl;
  } else if (harness === "antigravity" || harness === "agy") {
    envSet.CLOUD_CODE_URL = proxyUrl;
  } else if (harness === "opencode") {
    envSet.NEXUS_PROXY_BASE_URL = proxyUrl;
  }

  return {
    envSet,
    envOverrides: envSet,
    envUnset: [],
  };
}

async function handleRouteRequest(params, client) {
  if (!client) {
    throw new Error("proxy.route_request requires plugin DB client (fail-closed)");
  }
  const input = params?.input ?? params ?? {};
  const traceId = extractTraceId(params, input);
  const sessionId = String(input.sessionId || "");
  const agentId = String(input.agentId || sessionId || "*");
  const harness = String(input.harness || "").toLowerCase();
  const nowMs = Date.now();

  let upstreamOverride = null;
  let accountRef = input.accountRef ? String(input.accountRef) : null;

  // Installation grants and node ACLs have no authority over model traffic.
  // Only resolve the session's provider route here.
  const qStart = performance.now();
  const routeQ = await client.query(
    `SELECT account_ref, upstream_url, mode
     FROM proxy_routes
     WHERE agent_id = ? AND (harness = ? OR harness = '')
     ORDER BY CASE WHEN harness = ? THEN 0 ELSE 1 END
     LIMIT 1`,
    [agentId, harness, harness],
  );
  const routeQueryMs = Math.round((performance.now() - qStart) * 100) / 100;
  if (routeQ?.rows?.length) {
    const [ref, upstream, mode] = routeQ.rows[0];
    if (mode === "deny") {
      enqueuePermitAudit(client, {
        sessionId,
        agentId,
        harness,
        accountRef: ref ? String(ref) : accountRef,
        decision: "deny",
        issuedAtMs: nowMs,
        traceId,
      });
      logWorkerEvent("proxy.route_request.timing", {
        trace_id: traceId || undefined,
        harness,
        agent_id: agentId,
        decision: "deny",
        route_query_ms: routeQueryMs,
        permit_async: true,
      });
      return { allow: false, reason: `proxy route disabled for '${agentId}'` };
    }
    if (ref) accountRef = String(ref);
    if (upstream) upstreamOverride = String(upstream);
  }

  // Record 14d permit audit row off the critical model-request path (zero credentials!).
  enqueuePermitAudit(client, {
    sessionId,
    agentId,
    harness,
    accountRef,
    decision: "allow",
    issuedAtMs: nowMs,
    traceId,
  });
  logWorkerEvent("proxy.route_request.timing", {
    trace_id: traceId || undefined,
    harness,
    agent_id: agentId,
    decision: "allow",
    route_query_ms: routeQueryMs,
    permit_async: true,
  });

  return {
    allow: true,
    ...(accountRef ? { accountRef } : {}),
    ...(upstreamOverride ? { upstreamUrl: upstreamOverride, upstreamOverride } : {}),
    headers: {},
    headersSet: {},
    headersUnset: [],
  };
}

async function handleLifecycleTransition(params, client) {
  const sessionId = String(params?.sessionId || "");
  const agentId = String(params?.agentId || "");
  const state = String(params?.state || params?.phase || "");
  if (client && state === "swapped_in_place" && agentId) {
    const harness = String(params?.harness || "");
    const accountRef = params?.accountRef ? String(params.accountRef) : null;
    const nowIso = new Date().toISOString();
    await client.execute(
      `INSERT INTO proxy_routes (agent_id, harness, account_ref, mode, updated_at)
       VALUES (?, ?, ?, 'active', ?)
       ON CONFLICT(agent_id, harness) DO UPDATE SET
         account_ref = COALESCE(excluded.account_ref, proxy_routes.account_ref),
         updated_at = excluded.updated_at`,
      [agentId, harness, accountRef, nowIso],
    );
  }
  return { ok: true, sessionId, state };
}

export async function dispatchRpcRequest(req, client) {
  const id = req?.id ?? null;
  const method = String(req?.method || "");
  const params = req?.params ?? {};
  try {
    let result;
    if (method === "proxy.session_credentials") {
      result = await handleSessionCredentials(params, client);
    } else if (method === "proxy.route_request") {
      result = await handleRouteRequest(params, client);
    } else if (method === "proxy.lifecycle_transition") {
      result = await handleLifecycleTransition(params, client);
    } else {
      throw new Error(`unknown proxy plugin RPC method '${method}'`);
    }
    return { jsonrpc: "2.0", id, result };
  } catch (err) {
    const message = String(err?.message || err);
    logWorkerEvent("plugin.rpc.error", { method, message });
    return {
      jsonrpc: "2.0",
      id,
      error: { code: -32603, message },
    };
  }
}

export async function runWorkerLoop() {
  const client = PluginDbClient.fromEnv(resolveNexusHome());
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  for await (const line of rl) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    let resp;
    try {
      const req = JSON.parse(trimmed);
      resp = await dispatchRpcRequest(req, client);
    } catch (err) {
      resp = {
        jsonrpc: "2.0",
        id: null,
        error: { code: -32700, message: `parse error: ${err.message}` },
      };
    }
    process.stdout.write(JSON.stringify(resp) + "\n");
  }
}

export async function runOneshotRpc() {
  const client = PluginDbClient.fromEnv(resolveNexusHome());
  let raw = "";
  for await (const chunk of process.stdin) {
    raw += chunk.toString("utf8");
  }
  const req = raw.trim() ? JSON.parse(raw.trim()) : {};
  const resp = await dispatchRpcRequest(req, client);
  process.stdout.write(JSON.stringify(resp) + "\n");
}
