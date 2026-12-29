#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const args = process.argv.slice(2);

// Defense-in-depth (Slice 8b): refuse invocation from inside any agent session so internal
// daemon/worker/RPC/hook entrypoints can never be triggered by untrusted agent processes.
for (const envVar of ["NEXUS_CLIENT_KEY", "NEXUS_AGENT_ID", "NEXUS_SESSION_ID", "NEXUS_RUNTIME_ID"]) {
  if (typeof process.env[envVar] === "string" && process.env[envVar].trim().length > 0) {
    process.stderr.write(
      JSON.stringify({
        error: {
          code: "operator_only",
          message: `refusing operator-only proxy entrypoint inside agent session (${envVar} is set)`,
        },
      }) + "\n",
    );
    process.exit(1);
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
  try {
    const { runWorkerLoop } = await import(resolveModuleUrl("plugin-worker.mjs"));
    await runWorkerLoop();
  } catch (err) {
    process.stderr.write(JSON.stringify({ error: { message: String(err?.message || err) } }) + "\n");
    process.exitCode = 1;
  }
} else if (args.includes("--plugin-rpc")) {
  try {
    const { runOneshotRpc } = await import(resolveModuleUrl("plugin-worker.mjs"));
    await runOneshotRpc();
  } catch (err) {
    process.stderr.write(JSON.stringify({ error: { message: String(err?.message || err) } }) + "\n");
    process.exitCode = 1;
  }
} else if (args[0] === "on-enable" || args[0] === "on-upgrade") {
  try {
    const { runEnableOrUpgradeHook } = await import(resolveModuleUrl("plugin-worker.mjs"));
    const report = await runEnableOrUpgradeHook();
    process.stdout.write(JSON.stringify(report) + "\n");
  } catch (err) {
    process.stderr.write(JSON.stringify({ error: { message: String(err?.message || err) } }) + "\n");
    process.exitCode = 1;
  }
} else if (args[0] === "on-disable" || args[0] === "on-remove") {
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
