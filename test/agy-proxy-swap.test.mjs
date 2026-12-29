import test from "node:test";
import assert from "node:assert/strict";
import { createServer, request as httpRequest } from "node:http";
import { gunzipSync, gzipSync } from "node:zlib";
import { once } from "node:events";

import { createModelServer } from "../src/model-http.mjs";

const TOKEN_AGY = "a".repeat(64);
const BINDING_AGY = {
  bindingId: "1".repeat(32),
  agentId: "agent-swap-agy",
  sessionId: "sess-swap-agy",
  runtimeId: "rt-swap-agy",
  incarnation: 1,
  launchGeneration: 1,
  harness: "agy",
  accountRef: "acc_personal",
};

function makeState() {
  return {
    async admitModelRequest(token, _bodyHash, { expectedHarness }) {
      assert.equal(token, TOKEN_AGY);
      assert.equal(expectedHarness, "agy");
      const controller = new AbortController();
      return {
        binding: BINDING_AGY,
        signal: controller.signal,
        claim() {
          return { binding: BINDING_AGY };
        },
        release() {},
      };
    },
  };
}

function postAgy(port, body, authHeader = "Bearer ya29.host_personal") {
  return new Promise((resolve, reject) => {
    const buf = Buffer.from(JSON.stringify(body), "utf8");
    const req = httpRequest(
      {
        hostname: "127.0.0.1",
        port,
        path: `/a/${TOKEN_AGY}/antigravity/v1internal:generateContent`,
        method: "POST",
        agent: false,
        headers: {
          "content-type": "application/json",
          "content-length": String(buf.length),
          authorization: authHeader,
        },
      },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () =>
          resolve({
            status: res.statusCode,
            body: Buffer.concat(chunks).toString("utf8"),
          }),
        );
      },
    );
    req.on("error", reject);
    req.end(buf);
  });
}

test("agy per-request Authorization + project swap, live switch personal -> work -> personal, and accountLoginHandle attribution", async (t) => {
  const seenUpstream = [];
  const events = [];

  const upstream = createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const parsed = JSON.parse(Buffer.concat(chunks).toString("utf8"));
      seenUpstream.push({
        auth: req.headers.authorization || "",
        project: parsed.project ?? null,
      });
      const respBody = JSON.stringify({
        response: {
          modelVersion: "gemini-4-neon",
          usageMetadata: { promptTokenCount: 10, candidatesTokenCount: 5 },
          candidates: [{ content: { parts: [{ text: "ok" }] } }],
        },
      });
      res.writeHead(200, {
        "content-type": "application/json",
        "content-length": String(Buffer.byteLength(respBody)),
      });
      res.end(respBody);
    });
  });
  upstream.listen(0, "127.0.0.1");
  await once(upstream, "listening");
  t.after(() => upstream.close());
  const upPort = upstream.address().port;

  let activeMode = "personal";
  const server = createModelServer({
    state: makeState(),
    upstreams: {
      "google.cloudcode": { origin: `http://127.0.0.1:${upPort}`, basePath: "" },
    },
    allowLoopbackHttpForTests: true,
    proxyRequestEvaluator: async () => {
      if (activeMode === "work") {
        return {
          allow: true,
          accountRef: "acc_work",
          loginHandle: "work@example.com",
          projectId: "proj-work-1",
          credentialRevision: 2,
          credentialFingerprint: "fp_work_1",
          headersSet: { Authorization: "Bearer ya29.vault_work" },
          headersUnset: [],
        };
      }
      return {
        allow: true,
        accountRef: "acc_personal",
        loginHandle: "personal@example.com",
        projectId: null,
        headersSet: {},
        headersUnset: [],
      };
    },
    onEvent: (ev) => events.push(ev),
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => server.close());
  const proxyPort = server.address().port;

  // 1. Personal (passthrough): keeps agy's own Authorization + project.
  activeMode = "personal";
  const personalResponse = await postAgy(proxyPort, { project: "proj-personal", model: "gemini-4-neon", request: {} });
  assert.equal(personalResponse.status, 200);

  // 2. Live switch to work on SAME route (zero restart): swaps Authorization + project.
  activeMode = "work";
  const workResponse = await postAgy(proxyPort, { project: "proj-personal", model: "gemini-4-neon", request: {} });
  assert.equal(workResponse.status, 200);

  // 3. Live switch back to personal on SAME route: back to passthrough.
  activeMode = "personal";
  const restoredResponse = await postAgy(proxyPort, { project: "proj-personal", model: "gemini-4-neon", request: {} });
  assert.equal(restoredResponse.status, 200);

  assert.deepEqual(seenUpstream, [
    { auth: "Bearer ya29.host_personal", project: "proj-personal" },
    { auth: "Bearer ya29.vault_work", project: "proj-work-1" },
    { auth: "Bearer ya29.host_personal", project: "proj-personal" },
  ]);

  const usageEvents = events.filter((e) => e.kind === "usage_observed");
  assert.equal(usageEvents.length, 3);
  assert.equal(usageEvents[0].accountRef, "acc_personal");
  assert.equal(usageEvents[0].accountLoginHandle, "personal@example.com");
  assert.equal(usageEvents[1].accountRef, "acc_work");
  assert.equal(usageEvents[1].accountLoginHandle, "work@example.com");
  assert.equal(usageEvents[2].accountRef, "acc_personal");
  assert.equal(usageEvents[2].accountLoginHandle, "personal@example.com");
});

test("vault-backed agy 401 retries once with fresh token, while passthrough host 401 emits proxy_error(401, auth) without looping", async (t) => {
  const seenAuth = [];
  const evalCalls = [];
  const events = [];

  const upstream = createServer((req, res) => {
    seenAuth.push(req.headers.authorization || "");
    req.resume();
    req.on("end", () => {
      if (req.headers.authorization === "Bearer ya29.vault_work_fresh") {
        const ok = JSON.stringify({ response: { candidates: [] } });
        res.writeHead(200, { "content-type": "application/json", "content-length": String(Buffer.byteLength(ok)) });
        res.end(ok);
        return;
      }
      const unauth = JSON.stringify({ error: { code: 401, message: "UNAUTHENTICATED" } });
      res.writeHead(401, { "content-type": "application/json", "content-length": String(Buffer.byteLength(unauth)) });
      res.end(unauth);
    });
  });
  upstream.listen(0, "127.0.0.1");
  await once(upstream, "listening");
  t.after(() => upstream.close());
  const upPort = upstream.address().port;

  let mode = "work";
  const server = createModelServer({
    state: makeState(),
    upstreams: {
      "google.cloudcode": { origin: `http://127.0.0.1:${upPort}`, basePath: "" },
    },
    allowLoopbackHttpForTests: true,
    proxyRequestEvaluator: async (req) => {
      evalCalls.push(req);
      if (mode === "work") {
        const tok = req.forceRefreshAfter401 ? "ya29.vault_work_fresh" : "ya29.vault_work_expired";
        return {
          allow: true,
          accountRef: "acc_work",
          loginHandle: "work@example.com",
          projectId: "proj-work-1",
          credentialRevision: req.forceRefreshAfter401 ? 3 : 2,
          credentialFingerprint: req.forceRefreshAfter401 ? "fp_fresh" : "fp_expired",
          headersSet: { Authorization: `Bearer ${tok}` },
          headersUnset: [],
        };
      }
      return {
        allow: true,
        accountRef: "acc_personal",
        loginHandle: "personal@example.com",
        headersSet: {},
        headersUnset: [],
      };
    },
    onEvent: (ev) => events.push(ev),
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => server.close());
  const proxyPort = server.address().port;

  // 1. Vault-backed work 401 -> reactive refresh -> 200 OK.
  mode = "work";
  const rWork = await postAgy(proxyPort, { project: "proj-personal", request: {} });
  assert.equal(rWork.status, 200);
  assert.equal(evalCalls.length, 2);
  assert.equal(evalCalls[1].forceRefreshAfter401, true);
  assert.equal(evalCalls[1].failedFingerprint, "fp_expired");
  assert.deepEqual(seenAuth, ["Bearer ya29.vault_work_expired", "Bearer ya29.vault_work_fresh"]);
  assert.equal(events.filter((e) => e.kind === "credential_retry_after_401").length, 1);

  // 2. Host-default passthrough 401 -> NO refresh retry, emits proxy_error(401, auth) so sign-in card fires.
  mode = "personal";
  const rHost = await postAgy(proxyPort, { project: "proj-personal", request: {} }, "Bearer ya29.host_expired");
  assert.equal(rHost.status, 401);
  assert.equal(evalCalls.length, 3); // only 1 call, no forceRefreshAfter401
  const errEvents = events.filter((e) => e.kind === "proxy_error" && e.status === 401 && e.errorKind === "auth");
  assert.equal(errEvents.length, 1);
  assert.equal(errEvents[0].accountRef, "acc_personal");
  assert.equal(errEvents[0].accountLoginHandle, "personal@example.com");
});

test("gzipped CloudCode POST swaps project, loadCodeAssist swaps cloudaicompanionProject, auxiliary payloads untouched", async (t) => {
  const seen = [];
  const upstream = createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const raw = Buffer.concat(chunks);
      const enc = (req.headers["content-encoding"] || "").toLowerCase();
      const decoded = enc === "gzip" ? gunzipSync(raw) : raw;
      seen.push({
        url: req.url,
        encoding: enc,
        contentLength: Number(req.headers["content-length"]),
        rawLength: raw.length,
        auth: req.headers.authorization || "",
        body: JSON.parse(decoded.toString("utf8")),
      });
      const ok = JSON.stringify({ response: { candidates: [] } });
      res.writeHead(200, { "content-type": "application/json", "content-length": String(Buffer.byteLength(ok)) });
      res.end(ok);
    });
  });
  upstream.listen(0, "127.0.0.1");
  await once(upstream, "listening");
  t.after(() => upstream.close());
  const upPort = upstream.address().port;

  const server = createModelServer({
    state: makeState(),
    upstreams: {
      "google.cloudcode": { origin: `http://127.0.0.1:${upPort}`, basePath: "" },
    },
    allowLoopbackHttpForTests: true,
    proxyRequestEvaluator: async () => ({
      allow: true,
      accountRef: "acc_work",
      loginHandle: "work@example.com",
      projectId: "proj-work-77",
      credentialRevision: 2,
      credentialFingerprint: "fp_work_77",
      headersSet: { Authorization: "Bearer ya29.vault_work_77" },
      headersUnset: [],
    }),
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => server.close());
  const proxyPort = server.address().port;

  const sendRaw = (path, payload, gzip = false) =>
    new Promise((resolve, reject) => {
      const jsonBuf = Buffer.from(JSON.stringify(payload), "utf8");
      const wireBuf = gzip ? gzipSync(jsonBuf) : jsonBuf;
      const headers = {
        authorization: "Bearer ya29.host_personal",
        "content-type": "application/json",
        "content-length": String(wireBuf.length),
      };
      if (gzip) headers["content-encoding"] = "gzip";
      const req = httpRequest(
        {
          host: "127.0.0.1",
          port: proxyPort,
          method: "POST",
          path: `/a/${TOKEN_AGY}/antigravity${path}`,
          headers,
        },
        (res) => {
          const out = [];
          res.on("data", (c) => out.push(c));
          res.on("end", () => resolve({ status: res.statusCode, body: Buffer.concat(out).toString("utf8") }));
        },
      );
      req.on("error", reject);
      req.end(wireBuf);
    });

  // 1. Gzipped generateContent POST -> decompressed, project swapped, re-gzipped, content-length accurate.
  const rGzip = await sendRaw(
    "/v1internal:generateContent",
    { project: "proj-personal-001", model: "gemini-4-neon-high", request: { contents: [] } },
    true,
  );
  assert.equal(rGzip.status, 200);
  assert.equal(seen[0].encoding, "gzip");
  assert.equal(seen[0].contentLength, seen[0].rawLength);
  assert.equal(seen[0].auth, "Bearer ya29.vault_work_77");
  assert.equal(seen[0].body.project, "proj-work-77");

  // 2. /v1internal:loadCodeAssist -> swaps cloudaicompanionProject ONLY, does NOT inject unknown `project`!
  const rLoad = await sendRaw(
    "/v1internal:loadCodeAssist",
    { cloudaicompanionProject: "proj-personal-001", metadata: { ideType: "ANTIGRAVITY" } },
    true,
  );
  assert.equal(rLoad.status, 200);
  assert.equal(seen[1].body.cloudaicompanionProject, "proj-work-77");
  assert.equal(Object.prototype.hasOwnProperty.call(seen[1].body, "project"), false);

  // 3. Auxiliary payload with neither field -> forwarded untouched, NO `project` injected!
  const rAux = await sendRaw(
    "/v1internal:fetchUserInfo",
    { metadata: { ideType: "ANTIGRAVITY" } },
    false,
  );
  assert.equal(rAux.status, 200);
  assert.equal(Object.prototype.hasOwnProperty.call(seen[2].body, "project"), false);
  assert.equal(Object.prototype.hasOwnProperty.call(seen[2].body, "cloudaicompanionProject"), false);
});
