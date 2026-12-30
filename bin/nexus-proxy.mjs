#!/usr/bin/env node
import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const args = process.argv.slice(2);
const PROTOCOL_VERSION = 1;
const MAX_ENDPOINT_BYTES = 16 * 1024;
const MAX_FRAME_BYTES = 8 * 1024 * 1024;
const IPC_TIMEOUT_MS = 5000;

function failOperatorOnly(message) {
  process.stderr.write(
    JSON.stringify({
      error: {
        code: "operator_only",
        message,
      },
    }) + "\n",
  );
  process.exit(1);
}

for (const envVar of ["NEXUS_CLIENT_KEY", "NEXUS_AGENT_ID", "NEXUS_SESSION_ID", "NEXUS_RUNTIME_ID"]) {
  if (typeof process.env[envVar] === "string" && process.env[envVar].trim().length > 0) {
    failOperatorOnly(`refusing operator-only proxy entrypoint inside agent session (${envVar} is set)`);
  }
}

function resolveNexusHome() {
  const configured = (process.env.NEXUS_HOME || "").trim();
  if (configured) return configured;
  return path.join(process.env.HOME || process.env.USERPROFILE || "/", ".nexus");
}

function readEndpointManifest(manifestPath) {
  const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0);
  const fd = fs.openSync(manifestPath, flags);
  try {
    const st = fs.fstatSync(fd);
    if (!st.isFile() || st.size > MAX_ENDPOINT_BYTES) {
      throw new Error("invalid endpoint manifest");
    }
    const buf = Buffer.alloc(st.size);
    let offset = 0;
    while (offset < st.size) {
      const n = fs.readSync(fd, buf, offset, st.size - offset, offset);
      if (n <= 0) break;
      offset += n;
    }
    const parsed = JSON.parse(buf.subarray(0, offset).toString("utf8"));
    if (parsed?.version !== PROTOCOL_VERSION || typeof parsed?.path !== "string" || !parsed.path || typeof parsed?.token !== "string" || !parsed.token.trim()) {
      throw new Error("invalid endpoint manifest");
    }
    return parsed;
  } finally {
    fs.closeSync(fd);
  }
}

function sendDaemonFrame(socketPath, reqObj) {
  return new Promise((resolve, reject) => {
    const payload = Buffer.from(JSON.stringify(reqObj), "utf8");
    if (payload.length > MAX_FRAME_BYTES) {
      reject(new Error("request exceeds frame limit"));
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
    sock.setTimeout(IPC_TIMEOUT_MS, () => finish(new Error("daemon timed out")));
    sock.on("error", (err) => finish(err));
    sock.on("connect", () => {
      sock.write(header);
      sock.write(payload);
    });
    sock.on("data", (chunk) => {
      chunks.push(chunk);
      totalLen += chunk.length;
      if (expectedLen === null && totalLen >= 4) {
        expectedLen = Buffer.concat(chunks, totalLen).readUInt32BE(0);
        if (expectedLen === 0 || expectedLen > MAX_FRAME_BYTES) {
          finish(new Error("invalid reply length"));
          return;
        }
      }
      if (expectedLen !== null && totalLen >= 4 + expectedLen) {
        try {
          const body = Buffer.concat(chunks, totalLen).subarray(4, 4 + expectedLen);
          finish(null, JSON.parse(body.toString("utf8")));
        } catch (err) {
          finish(err);
        }
      }
    });
    sock.on("end", () => finish(new Error("daemon closed connection before replying")));
  });
}

async function verifyLocalCaller() {
  const manifestPath = path.join(resolveNexusHome(), "daemon-ipc-endpoint.json");
  let ep;
  try {
    ep = readEndpointManifest(manifestPath);
  } catch (err) {
    failOperatorOnly(`unable to verify caller with daemon (${err?.message || err})`);
  }
  const requestId = `proxy-chk-${process.pid}`;
  const pluginToken = (process.env.NEXUS_PLUGIN_DB_TOKEN || "").trim();
  const req = pluginToken
    ? {
        version: PROTOCOL_VERSION,
        token: ep.token,
        requestId,
        caller: null,
        call: { mode: "query", method: "plugin.db.tables", params: { pluginToken } },
      }
    : {
        version: PROTOCOL_VERSION,
        token: ep.token,
        requestId,
        caller: {
          name: "nexus-proxy",
          project: "default",
          sessionId: "local-operator",
          runtimeId: "local-operator",
          kind: "human",
          locality: "local",
          access: "local-operator",
          tier: "admin",
        },
        call: { mode: "query", method: "whoami", params: null },
      };
  let resp;
  try {
    resp = await sendDaemonFrame(ep.path, req);
  } catch (err) {
    failOperatorOnly(`unable to verify caller with daemon (${err?.message || err})`);
  }
  if (resp?.version !== PROTOCOL_VERSION || resp?.requestId !== requestId || resp?.error) {
    failOperatorOnly("unable to verify caller with daemon");
  }
  if (!pluginToken) {
    const result = resp?.result;
    const hasAgentId = result && (result.agentId !== undefined && result.agentId !== null || result.agent_id !== undefined && result.agent_id !== null);
    if (!result || hasAgentId || result.sessionId !== "local-operator" || result.tier !== "admin") {
      failOperatorOnly("caller does not hold local operator authority");
    }
  }
}

function resolveModuleUrl(relFromSrc) {
  const localCandidate = path.resolve(__dirname, "..", "src", relFromSrc);
  if (fs.existsSync(localCandidate)) {
    return pathToFileURL(localCandidate).href;
  }
  const nexusHome = (process.env.NEXUS_HOME || path.join(process.env.HOME || "/", ".nexus")).trim();
  const pluginId = (process.env.NEXUS_PLUGIN_ID || "proxy").trim();
  // Authoritative lookup via `$NEXUS_HOME/plugins/registry.json` (`installDir`), strictly
  // confined inside `$NEXUS_HOME/plugins` to prevent untrusted path escape.
  try {
    const pluginsRoot = fs.realpathSync(path.join(nexusHome, "plugins"));
    const regPath = path.join(pluginsRoot, "registry.json");
    const reg = JSON.parse(fs.readFileSync(regPath, "utf8"));
    const installDir = reg?.plugins?.[pluginId]?.installDir;
    if (typeof installDir === "string" && installDir) {
      const realInstall = fs.realpathSync(installDir);
      if (realInstall.startsWith(pluginsRoot + path.sep)) {
        const cand = path.join(realInstall, "src", relFromSrc);
        if (fs.existsSync(cand)) {
          return pathToFileURL(cand).href;
        }
      }
    }
  } catch {
    // Fall through to localCandidate
  }
  return pathToFileURL(localCandidate).href;
}

// Plugin standard entrypoints (worker, one-shot RPC, lifecycle hooks)
if (args.includes("--plugin-worker")) {
  await verifyLocalCaller();
  try {
    const { runWorkerLoop } = await import(resolveModuleUrl("plugin-worker.mjs"));
    await runWorkerLoop();
  } catch (err) {
    process.stderr.write(JSON.stringify({ error: { message: String(err?.message || err) } }) + "\n");
    process.exitCode = 1;
  }
} else if (args.includes("--plugin-rpc")) {
  await verifyLocalCaller();
  try {
    const { runOneshotRpc } = await import(resolveModuleUrl("plugin-worker.mjs"));
    await runOneshotRpc();
  } catch (err) {
    process.stderr.write(JSON.stringify({ error: { message: String(err?.message || err) } }) + "\n");
    process.exitCode = 1;
  }
} else if (args[0] === "on-enable" || args[0] === "on-upgrade") {
  await verifyLocalCaller();
  try {
    const { runEnableOrUpgradeHook } = await import(resolveModuleUrl("plugin-worker.mjs"));
    const report = await runEnableOrUpgradeHook();
    process.stdout.write(JSON.stringify(report) + "\n");
  } catch (err) {
    process.stderr.write(JSON.stringify({ error: { message: String(err?.message || err) } }) + "\n");
    process.exitCode = 1;
  }
} else if (args[0] === "on-disable" || args[0] === "on-remove") {
  await verifyLocalCaller();
  process.stdout.write(JSON.stringify({ ok: true, hook: args[0] }) + "\n");
} else {
  // Standalone proxy server mode (`nexus-proxy --config <path>`) — unchanged parity.
  const { loadProxyConfiguration } = await import(resolveModuleUrl("process-config.mjs"));
  const { startProxy } = await import(resolveModuleUrl("proxy-process.mjs"));
  // Load the real server modules above so help also checks the installed package.
  if (args.length === 1 && ["--help", "-h"].includes(args[0])) {
    process.stdout.write("Usage: nexus proxy --config <path>\nStart the managed proxy using the supplied configuration file.\n");
    process.exit(0);
  }
  await verifyLocalCaller();
  let proxy;
  let stopping = false;
  const stop = () => {
    if (stopping) return;
    stopping = true;
    const forceTimer = setTimeout(() => process.exit(0), 2000);
    forceTimer.unref();
    void proxy?.close().finally(() => {
      clearTimeout(forceTimer);
      process.exitCode = 0;
    });
  };
  try {
    if (process.argv.length !== 4 || process.argv[2] !== "--config") throw new Error();
    const deferModelListener = process.env.NEXUS_PROXY_DEFER_MODEL_LISTENER === "1";
    const watchParentStdin = process.env.NEXUS_PROXY_PARENT_WATCH_STDIN === "1";
    proxy = await startProxy(loadProxyConfiguration(process.argv[3]), { deferModelListener });
    process.once("SIGINT", stop);
    process.once("SIGTERM", stop);
    if (deferModelListener || watchParentStdin) {
      let stdinBuf = "";
      let openRequested = false;
      const handleControlLine = async (rawLine) => {
        const line = rawLine.trim();
        if (!line) return;
        let isOpen = line === "open_model_listener";
        if (!isOpen && line.startsWith("{")) {
          try {
            isOpen = JSON.parse(line)?.command === "open_model_listener";
          } catch {
            isOpen = false;
          }
        }
        if (isOpen && deferModelListener && !openRequested) {
          openRequested = true;
          try {
            await proxy.openModelListener();
            process.stdout.write(JSON.stringify({ status: "model_ready" }) + "\n");
          } catch {
            process.stdout.write(JSON.stringify({ status: "model_error", code: "proxy_unavailable" }) + "\n");
            process.exitCode = 1;
            stop();
          }
        }
      };
      process.stdin.setEncoding("utf8");
      process.stdin.resume();
      process.stdin.on("data", (chunk) => {
        if (!deferModelListener || openRequested) return;
        stdinBuf += chunk;
        let nl = stdinBuf.indexOf("\n");
        while (nl !== -1) {
          const line = stdinBuf.slice(0, nl);
          stdinBuf = stdinBuf.slice(nl + 1);
          void handleControlLine(line);
          nl = stdinBuf.indexOf("\n");
        }
      });
      if (watchParentStdin) {
        process.stdin.once("end", stop);
        process.stdin.once("close", stop);
        process.stdin.once("error", stop);
      }
    }
    process.stdout.write(
      JSON.stringify({
        pluginInterface: 1,
        instanceId: proxy.instanceId,
        status: "ready",
        ...(deferModelListener ? { modelDeferred: true } : {}),
      }) + "\n",
    );
  } catch (error) {
    const diag = error?.diagnostic;
    process.stderr.write(JSON.stringify({
      error: {
        code: "proxy_unavailable",
        ...(diag?.reason ? { reason: diag.reason } : {}),
        ...(diag?.path ? { path: diag.path } : {}),
        ...(diag?.isAncestor !== undefined ? { isAncestor: diag.isAncestor } : {}),
        ...(diag?.sid ? { sid: diag.sid } : {}),
        ...(diag?.mask ? { mask: diag.mask } : {}),
        ...(diag?.aceType ? { aceType: diag.aceType } : {}),
      },
    }) + "\n");
    process.exitCode = 1;
  }
}
