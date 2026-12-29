import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import {
  CONTROL_OPERATIONS, REFUSAL_CODES,
  validateManifest, validateProof, validateRequest, validateResponse,
} from "../src/protocol.mjs";

const fixtures = JSON.parse(readFileSync(new URL("../fixtures/control-vectors.json", import.meta.url)));
const id = "ab".repeat(16);
const digest = "cd".repeat(32);
const clone = value => structuredClone(value);
const invalid = action => assert.throws(action,
  error => error instanceof TypeError && error.message === "proxy_protocol_invalid");
const binding = () => ({ bindingId: id, agentId: "a_registered", sessionId: "s_registered",
  runtimeId: "r_registered", incarnation: 1, launchGeneration: 1, harness: "claude" });
const manifest = () => ({ pluginInterface: 1, id: "nexus-proxy", package: "@nexus/proxy",
  version: "1.0.0", controlEndpoint: { transport: "http", host: "127.0.0.1", port: 43121 },
  modelListener: { scheme: "http", host: "127.0.0.1", port: 43122 },
  capabilities: ["model.proxy", "health"], protocols: ["anthropic.messages", "openai.responses"] });
const launch = () => ({ binding: binding(), routeToken: digest, ownershipRevision: 1,
  leaseExpiresAtMs: 60_000, nativeInstanceDigest: null,
  protocol: "anthropic.messages", routeSuffix: "claude" });
const witness = () => ({ witnessId: id, bindingId: id, nativeInstanceDigest: digest,
  requestId: id, payloadDigest: digest, observedAtMs: 0 });
const requests = {
  health: () => ({}),
  launch,
  renew: () => ({ bindingId: id, ownershipRevision: 1, nativeInstanceDigest: digest, leaseExpiresAtMs: 0 }),
  rebind: () => ({ binding: binding(), routeToken: digest, nativeInstanceDigest: digest,
    priorCoreEpoch: 1, ownershipRevision: 1, leaseExpiresAtMs: 0, firstRequestWitnessId: null }),
  retire: () => ({ bindingId: id, ownershipRevision: 1, reason: "exit" }),
  "witness.next": () => ({ bindingId: id, afterWitnessId: null, waitMs: 0 }),
  "witness.ack": () => ({ bindingId: id, witnessId: id, ownershipRevision: 1 }),
  "turn.boundary": () => ({ bindingId: id, ownershipRevision: 1, boundaryId: id,
    phase: "started", nativeTurnId: null }),
};
const responses = {
  health: () => ({ pluginInterface: 1, instanceId: id, protocols: ["anthropic.messages"] }),
  launch: () => ({ bindingId: id, instanceId: id,
    descriptor: { protocol: "anthropic.messages", routeSuffix: "claude" }, leaseExpiresAtMs: 0 }),
  renew: () => ({ bindingId: id, leaseExpiresAtMs: 0 }),
  rebind: () => ({ bindingId: id, leaseExpiresAtMs: 0, firstRequestWitnessId: null }),
  retire: () => ({ bindingId: id, retired: true }),
  "witness.next": () => ({ bindingId: id, witness: null }),
  "witness.ack": () => ({ bindingId: id, witnessId: id, acknowledged: true }),
  "turn.boundary": () => ({ boundaryId: id, accepted: true }),
};

test("public operation and refusal lists match the canonical wire schema", () => {
  const schema = JSON.parse(readFileSync(new URL("../schemas/control/protocol.json", import.meta.url)));
  assert.deepEqual(CONTROL_OPERATIONS, Object.keys(requests));
  assert.deepEqual(CONTROL_OPERATIONS, schema.$defs.controlOperation.enum);
  assert.deepEqual(REFUSAL_CODES, schema.$defs.refusalCode.enum);
  assert.equal(new Set(REFUSAL_CODES).size, REFUSAL_CODES.length);
  assert.ok(REFUSAL_CODES.includes("proxy_protocol_invalid"));
});

test("manifest accepts loopback HTTP and absolute Unix control endpoints", () => {
  for (const endpoint of [{ transport: "http", host: "127.0.0.1", port: 65535 },
    { transport: "unix", path: "/run/user/1000/nexus-control.sock" }]) {
    const value = { ...manifest(), controlEndpoint: endpoint };
    assert.strictEqual(validateManifest(value), value);
  }
});

test("manifest refuses public listeners, alternate schemes, unknown fields and credential capabilities", () => {
  const cases = [
    value => { value.controlEndpoint.host = "0.0.0.0"; },
    value => { value.controlEndpoint.host = "localhost"; },
    value => { value.modelListener.host = "192.0.2.1"; },
    value => { value.modelListener.scheme = "https"; },
    value => { value.modelListener.token = "private-token"; },
    value => { value.controlEndpoint = { transport: "unix", path: "relative.sock" }; },
    value => { value.controlEndpoint = { transport: "unix", path: "/tmp/bad\n.sock" }; },
    value => { value.controlKey = "private-key"; },
    value => { value.capabilities = ["model.proxy", "provider.credentials"]; },
    value => { value.capabilities = ["model.proxy", "health", "provider.credentials"]; },
    value => { value.capabilities = ["model.proxy", "model.proxy"]; },
    value => { value.protocols = ["anthropic.messages", "anthropic.messages"]; },
    value => { value.pluginInterface = 2; },
  ];
  for (const change of cases) {
    const value = manifest(); change(value);
    invalid(() => validateManifest(value));
  }
});

for (const operation of Object.keys(requests)) {
  test(`${operation}: minimal request and success response preserve their input identity`, () => {
    const request = requests[operation](), response = responses[operation]();
    assert.strictEqual(validateRequest(operation, request), request);
    assert.strictEqual(validateResponse(operation, response), response);
    invalid(() => validateRequest(operation, { ...request, unknown: true }));
    invalid(() => validateResponse(operation, { ...response, unknown: true }));
  });
}

test("the public raw-JSON fixture request, reply and proofs satisfy the DTO boundaries", () => {
  const request = JSON.parse(Buffer.from(fixtures.request.bodyHex, "hex").toString("utf8"));
  const reply = JSON.parse(Buffer.from(fixtures.reply.bodyHex, "hex").toString("utf8"));
  assert.strictEqual(validateRequest("launch", request), request);
  assert.strictEqual(validateResponse("launch", reply), reply);
  for (const source of ["request", "reply"]) {
    assert.strictEqual(validateProof(fixtures[source].proof), fixtures[source].proof);
  }
});

test("launch pairs each harness with its protocol and exact route suffix", () => {
  for (const [harness, protocol, routeSuffix] of [
    ["claude", "anthropic.messages", "claude"], ["codex", "openai.responses", "codex/v1"],
  ]) {
    const request = { ...launch(), binding: { ...binding(), harness }, protocol, routeSuffix };
    assert.strictEqual(validateRequest("launch", request), request);
    const response = { ...responses.launch(), descriptor: { protocol, routeSuffix } };
    assert.strictEqual(validateResponse("launch", response), response);
    invalid(() => validateRequest("launch", { ...request,
      binding: { ...request.binding, harness: harness === "claude" ? "codex" : "claude" } }));
    invalid(() => validateRequest("launch", { ...request, routeSuffix: "/" + routeSuffix }));
    invalid(() => validateResponse("launch", { ...response,
      descriptor: { protocol, routeSuffix: routeSuffix === "claude" ? "codex/v1" : "claude" } }));
  }
  invalid(() => validateRequest("launch", { ...launch(), nativeInstanceDigest: digest }));
  invalid(() => validateRequest("renew", { ...requests.renew(), nativeInstanceDigest: null }));
  invalid(() => validateRequest("rebind", { ...requests.rebind(), nativeInstanceDigest: null }));
});

test("binding owner IDs and nested DTO fields are required and closed", () => {
  for (const operation of ["launch", "rebind"]) {
    for (const field of ["agentId", "sessionId", "runtimeId"]) {
      const request = requests[operation](); delete request.binding[field];
      invalid(() => validateRequest(operation, request));
    }
    const request = requests[operation](); request.binding.providerCredentials = "private-token";
    invalid(() => validateRequest(operation, request));
  }
  const response = responses.launch(); response.descriptor.url = "http://127.0.0.1/";
  invalid(() => validateResponse("launch", response));
  const next = { bindingId: id, witness: { ...witness(), prompt: "private-prompt" } };
  invalid(() => validateResponse("witness.next", next));
});

test("witness cursors, evidence and native turn IDs accept their non-null alternatives", () => {
  const cases = [
    [validateRequest, "rebind", { ...requests.rebind(), firstRequestWitnessId: id }],
    [validateResponse, "rebind", { ...responses.rebind(), firstRequestWitnessId: id }],
    [validateRequest, "witness.next", { ...requests["witness.next"](), afterWitnessId: id, waitMs: 5000 }],
    [validateResponse, "witness.next", { bindingId: id, witness: witness() }],
    [validateRequest, "turn.boundary", { ...requests["turn.boundary"](), phase: "completed", nativeTurnId: "turn_1" }],
    [validateRequest, "turn.boundary", { ...requests["turn.boundary"](), phase: "interrupted" }],
  ];
  for (const [validate, operation, value] of cases) assert.strictEqual(validate(operation, value), value);
  invalid(() => validateRequest("witness.next", { ...requests["witness.next"](), waitMs: 5001 }));
  invalid(() => validateRequest("turn.boundary", { ...requests["turn.boundary"](), phase: "delivered" }));
  invalid(() => validateResponse("witness.ack", { ...responses["witness.ack"](), acknowledged: false }));
});

test("proof validation checks timestamp ordering but leaves wall-clock freshness to authentication", () => {
  for (const [issuedAtMs, expiresAtMs] of [[0, 1], [0, Number.MAX_SAFE_INTEGER]]) {
    const proof = { ...fixtures.request.proof, issuedAtMs, expiresAtMs };
    assert.strictEqual(validateProof(proof), proof);
  }
  for (const [issuedAtMs, expiresAtMs] of [[1, 0], [1, 1]]) {
    invalid(() => validateProof({ ...fixtures.request.proof, issuedAtMs, expiresAtMs }));
  }
  for (const field of ["issuedAtMs", "expiresAtMs", "coreEpoch"]) {
    for (const value of [-1, 0.5, Number.MAX_SAFE_INTEGER + 1, NaN, Infinity, "1"]) {
      invalid(() => validateProof({ ...fixtures.request.proof, [field]: value }));
    }
  }
  invalid(() => validateProof({ ...fixtures.request.proof, coreEpoch: 0 }));
});

test("proof direction binds status, request digest and health-only instance discovery", () => {
  const health = { ...fixtures.request.proof, operation: "health", instanceId: null };
  assert.strictEqual(validateProof(health), health);
  const knownHealth = { ...health, instanceId: id };
  assert.strictEqual(validateProof(knownHealth), knownHealth);
  for (const patch of [{ instanceId: null }, { direction: "plugin-to-core" },
    { direction: "other" }, { status: 200 }, { requestDigest: digest },
    { mac: digest.toUpperCase() }, { nonce: "short" }, { extra: true }, { pluginInterface: 2 }]) {
    invalid(() => validateProof({ ...fixtures.request.proof, ...patch }));
  }
  for (const patch of [{ instanceId: null }, { status: null }, { requestDigest: null },
    { status: 199 }, { status: 600 }, { status: "200" }]) {
    invalid(() => validateProof({ ...fixtures.reply.proof, ...patch }));
  }
});

test("every operation accepts only enumerated refusal codes without diagnostic payloads", () => {
  for (const operation of CONTROL_OPERATIONS) {
    for (const code of REFUSAL_CODES) {
      const value = { error: { code } };
      assert.strictEqual(validateResponse(operation, value), value);
    }
    for (const value of [{ error: { code: "unexpected_failure" } },
      { error: { code: "proxy_auth_failed", message: "private-token" } },
      { error: { code: "proxy_auth_failed" }, bindingId: id }]) {
      invalid(() => validateResponse(operation, value));
    }
    invalid(() => validateRequest(operation, { error: { code: "proxy_auth_failed" } }));
  }
});

test("operation dispatch is closed and never coerces caller values", () => {
  let coercions = 0;
  const operationObject = { toString() { coercions++; return "health"; } };
  for (const operation of ["unknown", "__proto__", "constructor", "toString", "", null, 1, operationObject]) {
    invalid(() => validateRequest(operation, {}));
    invalid(() => validateResponse(operation, responses.health()));
  }
  assert.equal(coercions, 0);
  invalid(() => validateManifest({ ...manifest(), pluginInterface: "1" }));
  invalid(() => validateRequest("renew", { ...requests.renew(), ownershipRevision: "1" }));
  invalid(() => validateRequest("launch", { ...launch(), routeToken: new String(digest) }));
});

test("validators reject unsafe and exotic JavaScript input before invoking accessors or coercion", () => {
  let reads = 0;
  const accessor = Object.defineProperty({}, "pluginInterface", {
    enumerable: true, get() { reads++; return 1; },
  });
  const nestedAccessor = launch();
  Object.defineProperty(nestedAccessor.binding, "agentId", {
    enumerable: true, get() { reads++; return "a_registered"; },
  });
  const symbolRequest = launch(); symbolRequest.binding[Symbol("private")] = true;
  const inheritedRequest = launch(); Object.setPrototypeOf(inheritedRequest.binding, { inherited: true });
  const hiddenRequest = launch(); Object.defineProperty(hiddenRequest.binding, "secret", { value: "private-token" });
  const sparseManifest = manifest(); sparseManifest.protocols = new Array(1);
  const symbolManifest = manifest(); symbolManifest.protocols[Symbol("private")] = true;
  const cyclicRequest = launch(); cyclicRequest.binding.self = cyclicRequest;
  const cases = [
    [() => validateManifest(accessor)],
    [() => validateRequest("launch", nestedAccessor)],
    [() => validateRequest("launch", symbolRequest)],
    [() => validateRequest("launch", inheritedRequest)],
    [() => validateRequest("launch", hiddenRequest)],
    [() => validateRequest("launch", cyclicRequest)],
    [() => validateManifest(sparseManifest)],
    [() => validateManifest(symbolManifest)],
  ];
  for (const [action] of cases) invalid(action);
  for (const value of [undefined, null, true, 1n, Symbol("private"), () => {}, new Date(),
    new Map(), new Set(), Buffer.from("{}"), [], Object.create({})]) {
    invalid(() => validateManifest(value));
    invalid(() => validateProof(value));
    invalid(() => validateRequest("health", value));
    invalid(() => validateResponse("health", value));
  }
  assert.equal(reads, 0);
});

test("validation preserves frozen inputs and does not remove fields or insert defaults", () => {
  function freeze(value) {
    if (value && typeof value === "object") {
      for (const nested of Object.values(value)) freeze(nested);
      Object.freeze(value);
    }
    return value;
  }
  const values = [[validateManifest, manifest()], [validateProof, clone(fixtures.request.proof)],
    [value => validateRequest("launch", value), launch()],
    [value => validateResponse("witness.next", value), { bindingId: id, witness: witness() }]];
  for (const [validate, value] of values) {
    const before = clone(value); freeze(value);
    assert.strictEqual(validate(value), value);
    assert.deepEqual(value, before);
  }
  const value = launch(); value.unknown = "private-token";
  const before = clone(value); invalid(() => validateRequest("launch", value));
  assert.deepEqual(value, before);
});

test("validation errors expose a refusal code without reflecting raw caller values", () => {
  const sentinel = "SECRET_SENTINEL_unsafe_value";
  for (const action of [() => validateManifest({ ...manifest(), controlKey: sentinel }),
    () => validateProof({ ...fixtures.request.proof, mac: sentinel }),
    () => validateRequest("launch", { ...launch(), routeToken: sentinel }),
    () => validateResponse("health", { error: { code: sentinel } })]) {
    assert.throws(action, error => {
      assert.ok(error instanceof TypeError);
      assert.equal(error.message, "proxy_protocol_invalid");
      assert.equal(String(error).includes(sentinel), false);
      assert.equal(JSON.stringify(error).includes(sentinel), false);
      return true;
    });
  }
});
