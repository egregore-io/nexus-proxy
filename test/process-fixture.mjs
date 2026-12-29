import { chmodSync, mkdirSync, mkdtempSync, realpathSync, writeFileSync, rmSync } from "node:fs";
import { createHash, randomInt } from "node:crypto";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";

/**
 * Ports for a program that is started later. The system gives connections and
 * other servers a port above this range, so none of them can take one meanwhile.
 */
export async function freePorts(count) {
  const ports = [];
  while (ports.length < count) {
    const port = 12_000 + randomInt(20_000), server = createServer();
    const free = !ports.includes(port) && await new Promise(resolve => { server.once("error", () => resolve(false)); server.listen(port, "127.0.0.1", () => resolve(true)); });
    if (free) { await new Promise(resolve => server.close(resolve)); ports.push(port); }
  }
  return ports;
}

export async function processFixture(t) {
  const directory = realpathSync(mkdtempSync(join(tmpdir(), "nexus-process-fixture-")));
  chmodSync(directory, 0o700);
  // Whoever still writes into the folder ends before it goes.
  const endFirst = [];
  t.after(async () => {
    try { for (const end of endFirst) await end(); } finally { rmSync(directory, { force: true, recursive: true }); }
  });
  const [modelPort, controlPort] = await freePorts(2);
  const manifestPath = join(directory, "manifest.json"), controlKeyPath = join(directory, "control.key");
  const stateDirectory = join(directory, "state"), path = join(directory, "config.json");
  mkdirSync(stateDirectory, { mode: 0o700 });
  const key = Buffer.alloc(32, 0xa7);
  writeFileSync(controlKeyPath, key, { mode: 0o600 });
  const manifest = { pluginInterface: 1, id: "nexus-proxy", package: "@egregore/nexus-proxy", version: "0.0.0-dev.1",
    controlEndpoint: { transport: "http", host: "127.0.0.1", port: controlPort },
    modelListener: { scheme: "http", host: "127.0.0.1", port: modelPort },
    capabilities: ["model.proxy", "health"], protocols: ["anthropic.messages", "openai.responses"] };
  const configuration = { pluginInterface: 1, grantId: "19".repeat(16), manifestDigest: "", manifestPath,
    controlKeyPath, stateDirectory, upstreams: {
      "anthropic.messages": { origin: "https://api.anthropic.com", basePath: "" },
      "openai.responses": { origin: "https://api.openai.com", basePath: "/v1" },
    } };
  const save = () => {
    const bytes = Buffer.from(JSON.stringify(manifest));
    writeFileSync(manifestPath, bytes, { mode: 0o600 });
    configuration.manifestDigest = createHash("sha256").update(bytes).digest("hex");
    writeFileSync(path, JSON.stringify(configuration), { mode: 0o600 });
  };
  save();
  return { directory, endFirst, path, configuration, manifest, key, save, modelPort, controlPort };
}
