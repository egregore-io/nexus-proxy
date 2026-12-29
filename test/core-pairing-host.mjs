// Explicit paired-test host only. Never imported by package/runtime entry points.
import { createServer } from "node:https";
import { once } from "node:events";
import { createInterface } from "node:readline";
import { createHash } from "node:crypto";
import { processFixture } from "./process-fixture.mjs";
import { fixtureTls } from "./tls-fixture.mjs";
import { proxyChild, modelRequest, bounded } from "./process-control-fixture.mjs";

const cleanups = [];
let fixture, child, pending, stopping;
let upstreamCount = 0, authPreserved = true;
const responseBytes = 'event: fixture_delta\ndata: {"text":"paired"}\n\nevent: fixture_final\ndata: {"finished":true}\n\n';
const requestBody = Buffer.from('{"model":"paired-fixture","stream":true,"input":[{"role":"user","content":"synthetic text"}],"messages":[{"role":"user","content":"synthetic text"}],"opaque":{"tool":"unchanged"}}');
const output = value => process.stdout.write(JSON.stringify(value) + "\n");
const close = () => {
  if (!stopping) stopping = (async () => {
    let failed = false;
    for (const cleanup of cleanups) {
      try { await cleanup(); } catch { failed = true; }
    }
    if (failed) throw new Error("fixture cleanup failed");
  })();
  return stopping;
};
let lines;
const stop = () => {
  lines?.close(); process.stdin.destroy();
  void close().catch(() => { process.exitCode = 1; });
};
process.once("SIGTERM", stop); process.once("SIGINT", stop);

try {
  fixture = await processFixture({ after: fn => cleanups.unshift(fn) });
  const tls = fixtureTls(fixture.directory);
  const upstream = createServer({ cert: tls.cert, key: tls.key }, (req, res) => {
    const parts = [];
    req.on("data", part => parts.push(part));
    req.once("end", () => {
      upstreamCount++;
      authPreserved &&= req.headers.authorization === "Bearer disposable-native-auth"
        && req.headers["x-api-key"] === "disposable-native-key"
        && req.headers["x-nexus-control-proof"] === undefined
        && Buffer.concat(parts).equals(requestBody);
      res.writeHead(200, { "content-type": "text/event-stream" });
      res.end(responseBytes);
    });
  });
  upstream.on("tlsClientError", () => {});
  upstream.listen(0, "127.0.0.1"); await once(upstream, "listening");
  cleanups.unshift(async () => {
    upstream.closeAllConnections();
    if (upstream.listening) await new Promise(resolve => upstream.close(resolve));
  });
  const origin = `https://127.0.0.1:${upstream.address().port}`;
  fixture.configuration.upstreams = {
    "anthropic.messages": { origin, basePath: "" },
    "openai.responses": { origin, basePath: "/v1" },
  };
  fixture.save();
  const start = async () => {
    const owned = await proxyChild(fixture, { ca: tls.ca });
    cleanups.unshift(() => owned.close()); child = owned;
  };
  await start();
  // Only disposable fixture authority crosses this private parent/child pipe.
  // It never enters command arguments, diagnostics or real Core configuration.
  output({ type: "ready", directory: fixture.directory,
    grantId: fixture.configuration.grantId, manifestDigest: fixture.configuration.manifestDigest,
    keyHex: fixture.key.toString("hex"), controlPort: fixture.controlPort,
    modelPort: fixture.modelPort, instanceId: child.instanceId,
    payloadDigest: createHash("sha256").update(requestBody).digest("hex") });
  lines = createInterface({ input: process.stdin, crlfDelay: Infinity });
  for await (const line of lines) {
    let message;
    try {
      if (Buffer.byteLength(line) > 4096 || stopping) throw new Error();
      message = JSON.parse(line);
      if (!Number.isSafeInteger(message.id) || message.id < 1) throw new Error();
      switch (message.command) {
        case "startModel": {
          if (pending || !["claude", "codex"].includes(message.harness)
              || !/^[0-9a-f]{64}$/.test(message.routeToken ?? "")) throw new Error();
          pending = modelRequest(fixture, message.routeToken, message.harness, requestBody);
          output({ id: message.id, ok: true });
          break;
        }
        case "modelResult": {
          if (!pending) throw new Error();
          const response = await bounded(pending, 5000); pending = undefined;
          output({ id: message.id, ok: true, status: response.status,
            body: response.body.toString("utf8"), upstreamCount, authPreserved });
          break;
        }
        case "observe":
          output({ id: message.id, ok: true, upstreamCount }); break;
        case "restart":
          if (pending) throw new Error();
          await child.close(); await start();
          output({ id: message.id, ok: true, instanceId: child.instanceId }); break;
        case "shutdown":
          if (pending) throw new Error();
          await close(); output({ id: message.id, ok: true }); lines.close(); process.stdin.destroy(); break;
        default: throw new Error();
      }
      if (stopping) break;
    } catch {
      output({ id: Number.isSafeInteger(message?.id) ? message.id : 0, ok: false, error: "fixture_failed" });
      throw new Error();
    }
  }
  await close();
} catch {
  process.stderr.write("paired fixture failed\n");
  process.exitCode = 1;
  await close().catch(() => {});
}
