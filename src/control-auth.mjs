import { createHash, createHmac, timingSafeEqual } from "node:crypto";
import { TextDecoder } from "node:util";
import { validateProof, validateRequest, validateResponse, REFUSAL_CODES } from "./protocol.mjs";

export const CONTROL_HEADER = "x-nexus-control-proof";
export const MAX_BODY_BYTES = 65_536;
export const MAX_PROOF_BYTES = 8_192;
export const MAX_ENVELOPE_LIFETIME_MS = 30_000;
export const MAX_CLOCK_SKEW_MS = 5_000;
const ZERO_MAC = "0".repeat(64);
const utf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
const digest = bytes => createHash("sha256").update(bytes).digest("hex");

export class ProxyControlError extends Error {
  constructor(code) {
    if (!REFUSAL_CODES.includes(code)) throw new TypeError("proxy_protocol_invalid");
    super(code);
    this.name = "ProxyControlError";
    this.code = code;
  }
}
const refuse = code => { throw new ProxyControlError(code); };

function bytes(value, maximum) {
  if (!(value instanceof Uint8Array) || value.byteLength > maximum) refuse("proxy_protocol_invalid");
  return Buffer.from(value);
}

// JSON.parse alone accepts repeated keys. Inspect the original UTF-8 JSON first
// so different language decoders cannot authenticate different interpretations.
export function parseControlJson(input, maximum = MAX_BODY_BYTES) {
  if (!Number.isSafeInteger(maximum) || maximum < 1 || maximum > MAX_BODY_BYTES) refuse("proxy_protocol_invalid");
  let text;
  try { text = utf8.decode(bytes(input, maximum)); } catch { refuse("proxy_protocol_invalid"); }
  let offset = 0, nodes = 0;
  const space = () => { while (/[\x20\t\r\n]/.test(text[offset] ?? "!")) offset++; };
  const string = () => {
    const begin = offset++;
    while (offset < text.length) {
      if (text[offset] === "\\") { offset += 2; continue; }
      if (text[offset++] === '"') return JSON.parse(text.slice(begin, offset));
    }
    throw new Error();
  };
  const value = depth => {
    if (depth > 64 || ++nodes > 65_536) throw new Error();
    space();
    if (text[offset] === '"') { string(); return; }
    if (text[offset] === "{") {
      offset++; space(); const keys = new Set();
      if (text[offset] === "}") { offset++; return; }
      for (;;) {
        space(); if (text[offset] !== '"') throw new Error();
        const key = string(); if (keys.has(key)) throw new Error(); keys.add(key);
        space(); if (text[offset++] !== ":") throw new Error();
        value(depth + 1); space();
        const next = text[offset++]; if (next === "}") return;
        if (next !== ",") throw new Error();
      }
    }
    if (text[offset] === "[") {
      offset++; space(); if (text[offset] === "]") { offset++; return; }
      for (;;) {
        value(depth + 1); space(); const next = text[offset++];
        if (next === "]") return; if (next !== ",") throw new Error();
      }
    }
    const match = /^(?:true|false|null|-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?)/.exec(text.slice(offset));
    if (!match) throw new Error();
    if (/^-?\d/.test(match[0]) && (!/^-?(?:0|[1-9]\d*)$/.test(match[0])
        || match[0] === "-0" || !Number.isSafeInteger(Number(match[0])))) throw new Error();
    offset += match[0].length;
  };
  try {
    value(0); space(); if (offset !== text.length) throw new Error();
    return JSON.parse(text);
  } catch { refuse("proxy_protocol_invalid"); }
}

function material(proof, method, path, body) {
  try { validateProof(proof); } catch { refuse("proxy_protocol_invalid"); }
  if (method !== "POST" || path !== `/nexus/v1/${proof.operation}`) refuse("proxy_protocol_invalid");
  const payload = bytes(body, MAX_BODY_BYTES);
  const fields = [
    `nexus-proxy/control/v1/${proof.direction}`,
    String(proof.pluginInterface), proof.grantId, proof.manifestDigest,
    proof.requestId, String(proof.issuedAtMs), String(proof.expiresAtMs),
    proof.nonce, proof.instanceId ?? "", String(proof.coreEpoch), proof.operation,
    method, path, proof.status === null ? "" : String(proof.status),
    proof.requestDigest ?? "", digest(payload),
  ];
  const parts = fields.flatMap(field => {
    const encoded = Buffer.from(field, "utf8"), size = Buffer.alloc(4);
    size.writeUInt32BE(encoded.length); return [size, encoded];
  });
  return Buffer.concat(parts);
}

export function controlSigningBytes(proof, { method, path, body }) {
  return material(proof, method, path, body);
}

function controlKey(key) {
  if (!(key instanceof Uint8Array) || key.byteLength !== 32) refuse("proxy_auth_failed");
  return key;
}

function validatePayload(proof, body) {
  const value = parseControlJson(body);
  try {
    if (proof.direction === "core-to-plugin") validateRequest(proof.operation, value);
    else {
      validateResponse(proof.operation, value);
      if ((proof.status >= 400) !== Object.hasOwn(value, "error")) throw new Error();
      if (proof.status >= 300 && proof.status < 400) throw new Error();
    }
  } catch { refuse("proxy_protocol_invalid"); }
  return value;
}

export function encodeControlHeader(proof) {
  try { validateProof(proof); } catch { refuse("proxy_protocol_invalid"); }
  return bytes(Buffer.from(JSON.stringify(proof)), MAX_PROOF_BYTES).toString("base64url");
}

export function decodeControlHeader(header) {
  if (typeof header !== "string" || header.length > Math.ceil(MAX_PROOF_BYTES * 4 / 3)
      || !/^[A-Za-z0-9_-]+$/.test(header)) refuse("proxy_protocol_invalid");
  const raw = Buffer.from(header, "base64url");
  if (raw.toString("base64url") !== header) refuse("proxy_protocol_invalid");
  const proof = parseControlJson(raw, MAX_PROOF_BYTES);
  try { return validateProof(proof); } catch { refuse("proxy_protocol_invalid"); }
}

export function signControl({ proof: unsigned, method, path, body, key }) {
  if (!unsigned || typeof unsigned !== "object" || Object.hasOwn(unsigned, "mac")) refuse("proxy_protocol_invalid");
  const prototype = Object.getPrototypeOf(unsigned);
  if (prototype !== Object.prototype && prototype !== null) refuse("proxy_protocol_invalid");
  for (const name of Reflect.ownKeys(unsigned)) {
    const descriptor = Object.getOwnPropertyDescriptor(unsigned, name);
    if (typeof name !== "string" || !descriptor?.enumerable || !Object.hasOwn(descriptor, "value")) refuse("proxy_protocol_invalid");
  }
  const proof = { ...unsigned, mac: ZERO_MAC }, payload = bytes(body, MAX_BODY_BYTES);
  const signed = material(proof, method, path, payload);
  validatePayload(proof, payload);
  proof.mac = createHmac("sha256", controlKey(key)).update(signed).digest("hex");
  return { proof, header: encodeControlHeader(proof), body: payload, messageDigest: digest(signed) };
}

// This is a process-instance replay fence, not the durable Core epoch or native
// runtime ledger. Integrators must provide those independent admission fences.
export class ControlReplayFence {
  #entries = new Map();
  #watermark = 0;
  #maximum;
  constructor({ maximum = 2048 } = {}) {
    if (!Number.isSafeInteger(maximum) || maximum < 1 || maximum > 4096) refuse("proxy_protocol_invalid");
    this.#maximum = maximum;
  }
  consume(proof, nowMs) {
    if (!Number.isSafeInteger(nowMs) || nowMs < this.#watermark) refuse("proxy_control_expired");
    this.#watermark = nowMs;
    for (const [key, expiry] of this.#entries) if (expiry <= nowMs) this.#entries.delete(key);
    const nonceKey = `${proof.grantId}:${proof.direction}:${proof.nonce}`;
    if (this.#entries.has(nonceKey)) refuse("proxy_replay");
    if (this.#entries.size >= this.#maximum) refuse("proxy_capacity");
    this.#entries.set(nonceKey, proof.expiresAtMs);
  }
}

function verifyEnvelope({ header, method, path, status, body, key, expected, nowMs, replayFence }, epochCandidate) {
  const proof = decodeControlHeader(header), payload = bytes(body, MAX_BODY_BYTES);
  const signed = material(proof, method, path, payload);
  const actual = createHmac("sha256", controlKey(key)).update(signed).digest();
  if (!timingSafeEqual(actual, Buffer.from(proof.mac, "hex"))) refuse("proxy_auth_failed");
  // Context is supplied from the granted manifest, current instance/epoch and
  // actual HTTP response, never from model headers or the received proof itself.
  if (!expected || !["core-to-plugin", "plugin-to-core"].includes(expected.direction)
      || typeof expected.grantId !== "string" || typeof expected.manifestDigest !== "string"
      || !Number.isSafeInteger(epochCandidate ? expected.minimumCoreEpoch : expected.coreEpoch)
      || (epochCandidate ? expected.minimumCoreEpoch < 0 : expected.coreEpoch < 1)
      || !(replayFence instanceof ControlReplayFence)) refuse("proxy_protocol_invalid");
  if (proof.direction !== expected.direction || proof.grantId !== expected.grantId
      || proof.manifestDigest !== expected.manifestDigest
      || proof.requestDigest !== expected.requestDigest || proof.status !== status) refuse("proxy_auth_failed");
  if (!epochCandidate && proof.coreEpoch !== expected.coreEpoch) refuse("proxy_auth_failed");
  if (proof.direction === "plugin-to-core" && proof.requestId !== expected.requestId) refuse("proxy_auth_failed");
  if (expected.instanceId === null) {
    if (proof.operation !== "health" || proof.direction === "core-to-plugin" && proof.instanceId !== null) refuse("proxy_auth_failed");
  } else if (typeof expected.instanceId !== "string" || proof.instanceId !== expected.instanceId) {
    const discovery = typeof expected.instanceId === "string" && /^[0-9a-f]{32}$/.test(expected.instanceId)
      && expected.allowHealthDiscovery === true && expected.direction === "core-to-plugin"
      && proof.operation === "health" && proof.instanceId === null;
    if (!discovery) refuse("proxy_auth_failed");
  }
  if (!Number.isSafeInteger(nowMs) || nowMs < 0
      || proof.issuedAtMs > nowMs + MAX_CLOCK_SKEW_MS || proof.expiresAtMs <= nowMs
      || proof.expiresAtMs - proof.issuedAtMs > MAX_ENVELOPE_LIFETIME_MS) refuse("proxy_control_expired");
  if (epochCandidate && proof.coreEpoch < expected.minimumCoreEpoch) {
    const err = new ProxyControlError("proxy_epoch_stale");
    err.authenticatedContext = { proof, messageDigest: digest(signed) };
    throw err;
  }
  const value = validatePayload(proof, payload);
  replayFence.consume(proof, nowMs);
  return { proof, payload: value, messageDigest: digest(signed) };
}

export function verifyControl(options) { return verifyEnvelope(options, false); }

// Authenticating a higher epoch is NOT admitting it. The service must commit
// the monotonic durable fence under its current instance before effects/replies.
export function verifyCoreControl(options) {
  return verifyEnvelope({ ...options, status: null,
    expected: { ...options.expected, direction: "core-to-plugin", requestDigest: null } }, true);
}
