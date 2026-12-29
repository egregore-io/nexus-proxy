import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import { readFileSync } from "node:fs";
import test from "node:test";
import {
  ControlReplayFence, controlSigningBytes, decodeControlHeader, encodeControlHeader,
  parseControlJson, signControl, verifyControl, verifyCoreControl,
} from "../src/control-auth.mjs";

const fixtures = JSON.parse(readFileSync(new URL("../fixtures/control-vectors.json", import.meta.url)));
const key = Buffer.from(fixtures.publicTestKeyHex, "hex");
const rawHeader = proof => Buffer.from(JSON.stringify(proof)).toString("base64url");
function context(source) {
  return {
    direction: source === "request" ? "core-to-plugin" : "plugin-to-core",
    grantId: fixtures.request.proof.grantId, manifestDigest: fixtures.request.proof.manifestDigest,
    coreEpoch: 7, instanceId: fixtures.request.proof.instanceId,
    requestId: fixtures.request.proof.requestId,
    requestDigest: source === "request" ? null : fixtures.request.messageDigest,
  };
}
function options(source = "request") {
  const vector = fixtures[source];
  return { header: rawHeader(vector.proof), method: vector.method, path: vector.path,
    status: vector.status, body: Buffer.from(vector.bodyHex, "hex"), key,
    expected: context(source), nowMs: fixtures.nowMs, replayFence: new ControlReplayFence() };
}
function signedOverrides(proofOverrides, body = Buffer.from(fixtures.request.bodyHex, "hex"), source = "request") {
  const vector = fixtures[source], proof = { ...vector.proof, ...proofOverrides, mac: "0".repeat(64) };
  proof.mac = createHmac("sha256", key).update(controlSigningBytes(proof,
    { method: vector.method, path: vector.path, body })).digest("hex");
  return { ...options(source), header: rawHeader(proof), body };
}
const code = expected => error => error?.code === expected;

for (const source of ["request", "reply"]) {
  test(`independent Python golden ${source}: exact field lengths, bytes, digest and MAC`, () => {
    const vector = fixtures[source], { mac, ...unsigned } = vector.proof;
    const body = Buffer.from(vector.bodyHex, "hex");
    const signed = controlSigningBytes(vector.proof, { method: vector.method, path: vector.path, body });
    const assembled = Buffer.concat(vector.fieldHex.flatMap(hex => {
      const field = Buffer.from(hex, "hex"), length = Buffer.alloc(4);
      length.writeUInt32BE(field.length); return [length, field];
    }));
    assert.equal(signed.toString("hex"), vector.signingBytesHex);
    assert.deepEqual(signed, assembled);
    const generated = signControl({ proof: unsigned, method: vector.method, path: vector.path, body, key });
    assert.equal(generated.proof.mac, mac); assert.equal(mac, vector.macHex);
    assert.equal(generated.messageDigest, vector.messageDigest);
    const verified = verifyControl(options(source));
    assert.deepEqual(verified.payload, JSON.parse(body));
    assert.equal(verified.messageDigest, vector.messageDigest);
    assert.deepEqual(decodeControlHeader(encodeControlHeader(vector.proof)), vector.proof);
  });
}

for (const negative of fixtures.negativeCases) {
  test(`cross-language refusal vector: ${negative.name}`, () => {
    const input = options(negative.source);
    if (negative.overrideProof) input.header = rawHeader({ ...fixtures[negative.source].proof, ...negative.overrideProof });
    if (negative.header) input.header = negative.header;
    if (negative.overrideExpected) Object.assign(input.expected, negative.overrideExpected);
    if (negative.bodyHex) input.body = Buffer.from(negative.bodyHex, "hex");
    if (negative.nowMs !== undefined) input.nowMs = negative.nowMs;
    if (negative.verifyTwice) verifyControl(input);
    assert.throws(() => verifyControl(input), code(negative.expectedCode));
  });
}

test("a valid MAC cannot cross grant, manifest, epoch, instance or pending reply ID", () => {
  for (const [field, value] of Object.entries({ grantId: "ab".repeat(16), manifestDigest: "ab".repeat(32),
    coreEpoch: 8, instanceId: "ab".repeat(16) })) {
    const input = options(); input.expected[field] = value;
    assert.throws(() => verifyControl(input), code("proxy_auth_failed"));
  }
  const input = signedOverrides({ requestId: "ab".repeat(16) }, Buffer.from(fixtures.reply.bodyHex, "hex"), "reply");
  assert.throws(() => verifyControl(input), code("proxy_auth_failed"));
});

test("actual HTTP path, method and response status are authenticated", () => {
  for (const patch of [{ path: "/nexus/v1/launch?x=1" }, { path: "/nexus/v1/retire" }, { method: "GET" }]) {
    assert.throws(() => verifyControl({ ...options(), ...patch }), code("proxy_protocol_invalid"));
  }
  assert.throws(() => verifyControl({ ...options("reply"), status: 500 }), code("proxy_auth_failed"));
});

test("invalid MAC and invalid authenticated payload never spend the nonce", () => {
  const fence = new ControlReplayFence({ maximum: 1 });
  assert.throws(() => verifyControl({ ...options(), key: Buffer.alloc(32), replayFence: fence }), code("proxy_auth_failed"));
  const body = Buffer.from('{"unknown":true}');
  assert.throws(() => verifyControl({ ...signedOverrides({}, body), replayFence: fence }), code("proxy_protocol_invalid"));
  assert.doesNotThrow(() => verifyControl({ ...options(), replayFence: fence }));
});

test("capacity refuses without evicting a live nonce; expiry and clock rollback are conservative", () => {
  const fence = new ControlReplayFence({ maximum: 1 });
  verifyControl({ ...options(), replayFence: fence });
  const second = signedOverrides({ nonce: "ab".repeat(16) });
  assert.throws(() => verifyControl({ ...second, replayFence: fence }), code("proxy_capacity"));
  assert.throws(() => verifyControl({ ...options(), replayFence: fence }), code("proxy_replay"));
  const later = signedOverrides({ nonce: "bc".repeat(16), issuedAtMs: 1700000010000, expiresAtMs: 1700000030000 });
  verifyControl({ ...later, nowMs: 1700000020001, replayFence: fence });
  assert.throws(() => verifyControl({ ...second, replayFence: fence }), code("proxy_control_expired"));
});

test("long lifetimes and future-issued envelopes refuse despite a correct MAC", () => {
  for (const patch of [{ expiresAtMs: 1700000030001 },
    { issuedAtMs: 1700000006001, expiresAtMs: 1700000020000 }]) {
    assert.throws(() => verifyControl(signedOverrides(patch)), code("proxy_control_expired"));
  }
});

test("strict raw JSON rejects repeated escaped keys, non-integer lexemes and invalid UTF-8", () => {
  for (const raw of ['{"x":1,"\\u0078":2}', '{"x":{"a":1,"a":2}}', '{"x":1e0}',
    '{"x":1.0}', '{"x":-0}', '{"x":9007199254740992}', '\ufeff{}', '{} trailing']) {
    assert.throws(() => parseControlJson(Buffer.from(raw)), code("proxy_protocol_invalid"));
  }
  assert.throws(() => parseControlJson(Buffer.from([0xff])), code("proxy_protocol_invalid"));
  assert.throws(() => parseControlJson(Buffer.alloc(65_537)), code("proxy_protocol_invalid"));
  assert.throws(() => parseControlJson(Buffer.from("[".repeat(66) + "0" + "]".repeat(66))), code("proxy_protocol_invalid"));
});

test("proof header requires canonical unpadded base64url and unique decoded keys", () => {
  const good = options().header;
  assert.throws(() => decodeControlHeader(good + "="), code("proxy_protocol_invalid"));
  assert.throws(() => decodeControlHeader("x".repeat(11_000)), code("proxy_protocol_invalid"));
  const duplicate = JSON.stringify(fixtures.request.proof).replace('"coreEpoch":7', '"coreEpoch":7,"coreEpoch":7');
  assert.throws(() => decodeControlHeader(Buffer.from(duplicate).toString("base64url")), code("proxy_protocol_invalid"));
});

test("health is the only authenticated instance-discovery exchange", () => {
  const proof = { ...fixtures.request.proof, operation: "health", instanceId: null };
  delete proof.mac;
  const body = Buffer.from("{}"), path = "/nexus/v1/health";
  const signed = signControl({ proof, body, method: "POST", path, key });
  assert.doesNotThrow(() => verifyControl({ ...options(), header: signed.header, body, path,
    expected: { ...context("request"), instanceId: null } }));
  assert.throws(() => verifyControl({ ...options(), expected: { ...context("request"), instanceId: null } }), code("proxy_auth_failed"));
});

test("plugin health accepts unbound or its own instance without trusting the received ID", () => {
  for (const instanceId of [null, fixtures.request.proof.instanceId]) {
    const proof = { ...fixtures.request.proof, operation: "health", instanceId };
    delete proof.mac;
    const body = Buffer.from("{}"), path = "/nexus/v1/health";
    const signed = signControl({ proof, body, method: "POST", path, key });
    const expected = { ...context("request"), allowHealthDiscovery: true };
    assert.doesNotThrow(() => verifyControl({ ...options(), header: signed.header, body, path, expected }));
    if (instanceId === null) {
      assert.throws(() => verifyControl({ ...options(), header: signed.header, body, path,
        expected: context("request") }), code("proxy_auth_failed"));
    }
  }
  const proof = { ...fixtures.request.proof, operation: "health", instanceId: "ab".repeat(16) };
  delete proof.mac;
  const body = Buffer.from("{}"), path = "/nexus/v1/health";
  const signed = signControl({ proof, body, method: "POST", path, key });
  assert.throws(() => verifyControl({ ...options(), header: signed.header, body, path,
    expected: { ...context("request"), allowHealthDiscovery: true } }), code("proxy_auth_failed"));
});

test("new Core epochs are authenticated candidates against a trusted durable floor", () => {
  const expected = { grantId: fixtures.request.proof.grantId, manifestDigest: fixtures.request.proof.manifestDigest,
    instanceId: fixtures.request.proof.instanceId, minimumCoreEpoch: 0 };
  assert.equal(verifyCoreControl({ ...options(), expected }).proof.coreEpoch, 7);
  assert.equal(expected.minimumCoreEpoch, 0); // Codec cannot advance durable authority.
  assert.throws(() => verifyCoreControl({ ...options(), expected: { ...expected, minimumCoreEpoch: 8 } }), code("proxy_epoch_stale"));
  assert.throws(() => verifyCoreControl({ ...options(), key: Buffer.alloc(32), expected }), code("proxy_auth_failed"));
  assert.throws(() => verifyCoreControl({ ...options("reply"), expected }), code("proxy_auth_failed"));
  assert.throws(() => verifyCoreControl({ ...options(), expected: { ...expected, minimumCoreEpoch: -1 } }), code("proxy_protocol_invalid"));
});
