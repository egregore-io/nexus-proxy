import { realpathSync } from "node:fs";
import { isAbsolute } from "node:path";
import { createHash } from "node:crypto";
import { parseControlJson, ProxyControlError } from "./control-auth.mjs";
import { canonicalMatches, readPrivateBytes } from "./private-files.mjs";
import { validateManifest } from "./protocol.mjs";
import { sanitizePositiveConcurrency } from "./rate-limit.mjs";

const loaded = new WeakMap();
const refuse = () => { throw new ProxyControlError("proxy_unavailable"); };
const exact = (value, names, optional = []) => value && typeof value === "object" && !Array.isArray(value)
  && names.every(name => Object.hasOwn(value, name))
  && Object.keys(value).every(key => names.includes(key) || optional.includes(key));
const freeze = value => {
  if (value && typeof value === "object") { Object.values(value).forEach(freeze); Object.freeze(value); }
  return value;
};

function upstream(value) {
  if (!exact(value, ["origin", "basePath"]) || typeof value.origin !== "string"
      || value.origin.length > 2048 || typeof value.basePath !== "string" || value.basePath.length > 1024) refuse();
  const url = new URL(value.origin);
  if (url.protocol !== "https:" || url.origin !== value.origin || url.username || url.password
      || url.pathname !== "/" || url.search || url.hash) refuse();
  const path = value.basePath;
  if (path !== "" && (!/^\/(?:[A-Za-z0-9_~-]+)(?:\/[A-Za-z0-9_~-]+)*$/.test(path)
      || path.split("/").some(part => part === "." || part === ".."))) refuse();
  return Object.freeze({ origin: value.origin, basePath: path });
}

function parseRateLimitOption(raw) {
  if (raw === undefined || raw === null) return null;
  if (typeof raw !== "object" || Array.isArray(raw)) return null;
  const out = {};
  if (typeof raw.enabled === "boolean") out.enabled = raw.enabled;
  const globalCap = sanitizePositiveConcurrency(raw.maxConcurrencyPerAccount);
  if (globalCap !== null) out.maxConcurrencyPerAccount = globalCap;
  if (raw.maxConcurrencyByProvider && typeof raw.maxConcurrencyByProvider === "object"
      && !Array.isArray(raw.maxConcurrencyByProvider)) {
    const byProvider = {};
    for (const [k, v] of Object.entries(raw.maxConcurrencyByProvider)) {
      if (typeof k !== "string" || !k.trim() || k.length > 64) continue;
      const cap = sanitizePositiveConcurrency(v);
      if (cap !== null) byProvider[k.trim().toLowerCase()] = cap;
    }
    if (Object.keys(byProvider).length > 0) {
      out.maxConcurrencyByProvider = Object.freeze(byProvider);
    }
  }
  return Object.keys(out).length > 0 ? Object.freeze(out) : null;
}

/** All file paths are absolute. The control key is a raw 32-byte private file. */
export function loadProxyConfiguration(path, runtime = {}) {
  const platform = runtime.platform ?? process.platform;
  let configBytes, manifestBytes, key;
  try {
    configBytes = readPrivateBytes(path, 65_536, runtime);
    const value = parseControlJson(configBytes);
    if (!exact(value, ["pluginInterface", "grantId", "manifestDigest", "manifestPath", "controlKeyPath", "stateDirectory", "upstreams"], ["daemonEndpointPath", "rateLimit"])
        || value.pluginInterface !== 1 || !/^[0-9a-f]{32}$/.test(value.grantId ?? "")
        || !/^[0-9a-f]{64}$/.test(value.manifestDigest ?? "")) refuse();
    let daemonEndpointPath = null;
    if (value.daemonEndpointPath !== undefined) {
      if (typeof value.daemonEndpointPath !== "string" || !isAbsolute(value.daemonEndpointPath)
          || value.daemonEndpointPath.length > 4096) refuse();
      daemonEndpointPath = value.daemonEndpointPath;
    }
    const rateLimit = parseRateLimitOption(value.rateLimit);
    manifestBytes = readPrivateBytes(value.manifestPath, 65_536, runtime);
    if (createHash("sha256").update(manifestBytes).digest("hex") !== value.manifestDigest) refuse();
    const manifest = validateManifest(parseControlJson(manifestBytes));
    if (manifest.controlEndpoint.transport !== "http"
        || manifest.controlEndpoint.host !== "127.0.0.1"
        || manifest.controlEndpoint.port === manifest.modelListener.port) refuse();
    // Unix-socket hosting is deliberately refused until its transport is qualified.
    if (!exact(value.upstreams, manifest.protocols)) refuse();
    const upstreams = Object.freeze(Object.fromEntries(manifest.protocols.map(protocol => [protocol, upstream(value.upstreams[protocol])])));
    if (typeof value.stateDirectory !== "string" || !isAbsolute(value.stateDirectory)
        || !canonicalMatches(realpathSync(value.stateDirectory), value.stateDirectory, platform)) refuse();
    key = readPrivateBytes(value.controlKeyPath, 32, runtime);
    if (key.length !== 32) refuse();
    // Retain no public raw-key property. Only the process factory consumes this snapshot.
    const result = Object.freeze({ pluginInterface: 1, grantId: value.grantId,
      manifestDigest: value.manifestDigest, stateDirectory: value.stateDirectory,
      manifest: freeze(structuredClone(manifest)), upstreams,
      ...(daemonEndpointPath ? { daemonEndpointPath } : {}),
      ...(rateLimit ? { rateLimit } : {}) });
    loaded.set(result, key); key = undefined;
    return result;
  } catch (error) {
    if (error instanceof ProxyControlError && error.diagnostic) throw error;
    refuse();
  }
  finally { configBytes?.fill(0); manifestBytes?.fill(0); key?.fill(0); }
}

/** Internal single-consumer boundary. Not exported through package.json. */
export function consumeConfigurationKey(configuration) {
  const key = loaded.get(configuration);
  if (!key) refuse();
  loaded.delete(configuration);
  return key;
}
