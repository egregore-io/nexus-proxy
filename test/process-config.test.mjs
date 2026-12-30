import test from "node:test";
import assert from "node:assert/strict";
import { chmodSync, readFileSync, renameSync, symlinkSync, unlinkSync, writeFileSync } from "node:fs";
import { loadProxyConfiguration, consumeConfigurationKey } from "../src/process-config.mjs";
import { processFixture } from "./process-fixture.mjs";
import { createModelServer } from "../src/model-http.mjs";

test("owner-private configuration pins exact raw manifest bytes and hides a single-use key", async t => {
  const f = await processFixture(t), loaded = loadProxyConfiguration(f.path);
  assert.deepEqual(loaded.manifest, f.manifest);
  assert.equal(loaded.manifestDigest, f.configuration.manifestDigest);
  assert.equal(JSON.stringify(loaded).includes(f.key.toString("hex")), false);
  assert.throws(() => { loaded.manifest.modelListener.port++; }, TypeError);
  assert.throws(() => { loaded.manifest.protocols.push("other"); }, TypeError);
  assert.deepEqual(consumeConfigurationKey(loaded), f.key);
  assert.throws(() => consumeConfigurationKey(loaded), { code: "proxy_unavailable" });
  writeFileSync(f.configuration.manifestPath, readFileSync(f.configuration.manifestPath) + "\n");
  assert.throws(() => loadProxyConfiguration(f.path), { code: "proxy_unavailable" });
});

test("configuration refuses unknown fields, unsupported transports, zero/fallback listeners and unsafe destinations", async t => {
  const f = await processFixture(t);
  const baseConfig = structuredClone(f.configuration), baseManifest = structuredClone(f.manifest);
  const changes = [
    () => { f.configuration.allowLoopbackHttpForTests = true; },
    () => { f.configuration.pluginInterface = 2; },
    () => { f.configuration.grantId = "invalid"; },
    () => { f.manifest.modelListener.port = 0; },
    () => { f.manifest.controlEndpoint.port = f.modelPort; },
    () => { f.manifest.controlEndpoint = { transport: "unix", path: "/tmp/unqualified.sock" }; },
    () => { f.configuration.upstreams["openai.responses"].origin = "http://127.0.0.1:1234"; },
    () => { f.configuration.upstreams["openai.responses"].origin = "https://secret@api.openai.com"; },
    () => { f.configuration.upstreams["openai.responses"].origin = "https://api.openai.com/?route=secret"; },
    () => { f.configuration.upstreams["openai.responses"].basePath = "/v1/../other"; },
    () => { f.configuration.upstreams["openai.responses"].basePath = "/%2e%2e"; },
    () => { f.configuration.upstreams["openai.responses"].basePath = "/v1?secret=1"; },
    () => { delete f.configuration.upstreams["openai.responses"]; },
  ];
  for (const change of changes) {
    for (const key of Object.keys(f.configuration)) delete f.configuration[key];
    Object.assign(f.configuration, structuredClone(baseConfig));
    for (const key of Object.keys(f.manifest)) delete f.manifest[key];
    Object.assign(f.manifest, structuredClone(baseManifest));
    change(); f.save();
    assert.throws(() => loadProxyConfiguration(f.path), { code: "proxy_unavailable" });
  }
});

test("private config, manifest and key reject symlinks and public permissions without changing link targets", { skip: process.platform === "win32" && "POSIX chmod 0644/symlink check is Unix-only" }, async t => {
  const f = await processFixture(t);
  for (const path of [f.path, f.configuration.manifestPath, f.configuration.controlKeyPath]) {
    const original = readFileSync(path);
    chmodSync(path, 0o644);
    assert.throws(() => loadProxyConfiguration(f.path), { code: "proxy_unavailable" });
    chmodSync(path, 0o600);
    renameSync(path, path + ".target"); symlinkSync(path + ".target", path);
    assert.throws(() => loadProxyConfiguration(f.path), { code: "proxy_unavailable" });
    assert.deepEqual(readFileSync(path + ".target"), original);
    unlinkSync(path); renameSync(path + ".target", path);
  }
  writeFileSync(f.configuration.controlKeyPath, Buffer.alloc(31));
  assert.throws(() => loadProxyConfiguration(f.path), { code: "proxy_unavailable" });
});

test("loader and model factory agree on canonical configured base paths including tilde", async t => {
  const f = await processFixture(t);
  const state = { async admitModelRequest() { throw new Error("unbound fixture must not admit"); } };
  for (const basePath of ["", "/v1", "/tenant~one", "/tenant_one/a-b"]) {
    f.configuration.upstreams["openai.responses"].basePath = basePath; f.save();
    const configuration = loadProxyConfiguration(f.path);
    const server = createModelServer({ state, upstreams: configuration.upstreams });
    assert.equal(server.listening, false);
    await server.closeModel();
  }
  for (const basePath of ["/", "/v1/", "/a..", "/../", "/a%2fb", "//double"]) {
    f.configuration.upstreams["openai.responses"].basePath = basePath; f.save();
    assert.throws(() => loadProxyConfiguration(f.path), { code: "proxy_unavailable" });
    assert.throws(() => createModelServer({ state, upstreams: f.configuration.upstreams }),
      { code: "proxy_protocol_invalid" });
  }
});
