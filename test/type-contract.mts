import { validateManifest, validateProof, validateRequest, type ControlProof } from "../src/protocol.mjs";
import { ControlReplayFence, signControl, verifyControl, type UnsignedControlProof } from "../src/control-auth.mjs";
import { openControlStore } from "../src/control-store.mjs";
import { ControlServiceState } from "../src/control-state.mjs";
import { createControlServer } from "../src/control-http.mjs";
import { createModelServer } from "../src/model-http.mjs";
import { loadProxyConfiguration } from "../src/process-config.mjs";
import { startProxy } from "../src/proxy-process.mjs";

declare const input: unknown;
declare const wire: Uint8Array;
declare const key: Uint8Array;
const manifest = validateManifest(input);
const version: 1 = manifest.pluginInterface;
const proof: ControlProof = validateProof(input);
const { mac, ...unsigned } = proof;
const request = validateRequest("launch", input);
const harness: "claude" | "codex" = request.binding.harness;
const signed = signControl({ proof: unsigned, key, method: "POST", path: "/nexus/v1/launch", body: wire });
verifyControl({ header: signed.header, body: wire, key, method: "POST", path: "/nexus/v1/launch", status: null,
  expected: { direction: "core-to-plugin", grantId: proof.grantId, manifestDigest: proof.manifestDigest,
    coreEpoch: proof.coreEpoch, instanceId: proof.instanceId, requestDigest: null },
  nowMs: 1, replayFence: new ControlReplayFence() });

// @ts-expect-error Wire version is closed.
const wrongVersion: ControlProof = { ...proof, pluginInterface: 2 };
// @ts-expect-error Epochs are integers at runtime and numbers in the typed port.
const wrongEpoch: ControlProof = { ...proof, coreEpoch: "seven" };
// @ts-expect-error Direction/status pairing must remain discriminated without the MAC.
const wrongPair: UnsignedControlProof = { ...unsigned, direction: "core-to-plugin", status: 200 };
// @ts-expect-error API keys are bytes, not textual provider credentials.
signControl({ proof: unsigned, key: "provider-key", method: "POST", path: "/nexus/v1/launch", body: wire });
// @ts-expect-error There is no credential consumer in this interface.
validateRequest("credentials.use", input);
void [version, harness, mac, wrongVersion, wrongEpoch, wrongPair];

// Declaration-only fixture: this file is typechecked, never executed.
const store = openControlStore({ directory: "/private/fixture", grantId: "id", manifestDigest: "digest", instanceId: "instance" });
const state = new ControlServiceState({ store, instanceId: "instance", protocols: ["anthropic.messages"] });
const server = createControlServer({ grantId: "id", manifestDigest: "digest", instanceId: "instance", key, state });
void server.closeControl;
// @ts-expect-error Store transactions cannot accept asynchronous work to replay.
store.run(1, async () => 1);

const modelServer = createModelServer({ state, upstreams: {
  "anthropic.messages": { origin: "https://api.anthropic.com", basePath: "" },
} });
void modelServer.closeModel;
// @ts-expect-error Endpoint compatibility is mandatory before witness admission.
void state.admitModelRequest("token", "digest");
// @ts-expect-error Only the supported fixed endpoint harnesses can be selected.
void state.admitModelRequest("token", "digest", { expectedHarness: "other" });
void startProxy(loadProxyConfiguration("/private/config.json"));
// @ts-expect-error Unvalidated arbitrary configuration cannot start the process.
void startProxy({ pluginInterface: 1 });
