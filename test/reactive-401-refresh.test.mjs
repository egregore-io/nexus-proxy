import test from "node:test";
import assert from "node:assert/strict";
import { createServer, request as httpRequest } from "node:http";
import { once } from "node:events";

import { createModelServer } from "./model-server.mjs";

const TOKEN_A = "b".repeat(64);
const BINDING_A = {
  bindingId: "2".repeat(32),
  agentId: "agent-refresh-401",
  sessionId: "sess-refresh-401",
  runtimeId: "rt-refresh-401",
  incarnation: 1,
  launchGeneration: 1,
  harness: "claude",
  accountRef: "acc_refresh_claude",
};

function makeState() {
  return {
    async admitModelRequest(token, _bodyHash, { expectedHarness }) {
      assert.equal(token, TOKEN_A);
      assert.equal(expectedHarness, "claude");
      const controller = new AbortController();
      return {
        binding: BINDING_A,
        signal: controller.signal,
        claim() {
          return { binding: BINDING_A };
        },
        release() {},
      };
    },
  };
}

function postJson(port, path, body) {
  return new Promise((resolve, reject) => {
    const buf = Buffer.from(body, "utf8");
    const req = httpRequest(
      {
        hostname: "127.0.0.1",
        port,
        path,
        method: "POST",
        agent: false,
        headers: {
          "content-type": "application/json",
          "content-length": String(buf.length),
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

test("upstream 401 triggers single forceRefreshAfter401 and retries once to 200 OK without leaking tokens", async (t) => {
  const seenAuthHeaders = [];
  const evaluatorCalls = [];
  const events = [];

  const upstream = createServer((req, res) => {
    seenAuthHeaders.push(req.headers.authorization || "");
    req.resume();
    req.on("end", () => {
      if (req.headers.authorization === "Bearer sk-ant-oat01-EXPIRED") {
        const body = JSON.stringify({ error: { type: "authentication_error", message: "OAuth token expired" } });
        res.writeHead(401, {
          "content-type": "application/json",
          "content-length": String(Buffer.byteLength(body)),
        });
        res.end(body);
        return;
      }
      assert.equal(req.headers.authorization, "Bearer sk-ant-oat01-REFRESHED");
      const body = JSON.stringify({ id: "msg_ok", type: "message", content: [] });
      res.writeHead(200, {
        "content-type": "application/json",
        "content-length": String(Buffer.byteLength(body)),
      });
      res.end(body);
    });
  });
  upstream.listen(0, "127.0.0.1");
  await once(upstream, "listening");
  t.after(() => {
    upstream.closeAllConnections?.();
    upstream.close();
  });

  const proxy = createModelServer({
    state: makeState(),
    upstreams: {
      "anthropic.messages": {
        origin: `http://127.0.0.1:${upstream.address().port}`,
        basePath: "",
      },
    },
    allowLoopbackHttpForTests: true,
    proxyRequestEvaluator: async (ctx) => {
      evaluatorCalls.push(ctx);
      if (ctx.forceRefreshAfter401) {
        assert.equal(ctx.failedFingerprint, "fp_expired_01");
        return {
          allow: true,
          accountRef: "acc_refresh_claude",
          credentialRevision: 2,
          credentialFingerprint: "fp_fresh_02",
          headersSet: { Authorization: "Bearer sk-ant-oat01-REFRESHED" },
          headersUnset: ["x-api-key"],
        };
      }
      return {
        allow: true,
        accountRef: "acc_refresh_claude",
        credentialRevision: 1,
        credentialFingerprint: "fp_expired_01",
        headersSet: { Authorization: "Bearer sk-ant-oat01-EXPIRED" },
        headersUnset: ["x-api-key"],
      };
    },
    onEvent: (evt) => events.push(evt),
  });
  proxy.listen(0, "127.0.0.1");
  await once(proxy, "listening");
  t.after(async () => {
    await proxy.closeModel();
    proxy.close();
  });

  const resp = await postJson(
    proxy.address().port,
    `/a/${TOKEN_A}/claude/v1/messages`,
    JSON.stringify({ model: "claude-sonnet-4-6", messages: [{ role: "user", content: "hi" }] }),
  );
  assert.equal(resp.status, 200);
  assert.deepEqual(seenAuthHeaders, [
    "Bearer sk-ant-oat01-EXPIRED",
    "Bearer sk-ant-oat01-REFRESHED",
  ]);
  assert.equal(evaluatorCalls.length, 2);
  assert.equal(evaluatorCalls[0].forceRefreshAfter401, undefined);
  assert.equal(evaluatorCalls[1].forceRefreshAfter401, true);

  const retryEvt = events.find((e) => e.event === "proxy.credential.retry_after_401");
  assert.ok(retryEvt, "expected proxy.credential.retry_after_401 event");
  assert.equal(retryEvt.accountRef, "acc_refresh_claude");
  assert.equal(retryEvt.revision, 2);

  // G2 secret-lint: no token string may appear anywhere in emitted events!
  const serialized = JSON.stringify(events);
  assert.ok(!serialized.includes("sk-ant-oat01-EXPIRED"));
  assert.ok(!serialized.includes("sk-ant-oat01-REFRESHED"));
});

test("persistent 401 after single retry stops immediately (no retry loop) and surfaces proxy_error", async (t) => {
  let upstreamHits = 0;
  const events = [];

  const upstream = createServer((req, res) => {
    upstreamHits += 1;
    req.resume();
    req.on("end", () => {
      const body = JSON.stringify({ error: { type: "authentication_error", message: "revoked" } });
      res.writeHead(401, {
        "content-type": "application/json",
        "content-length": String(Buffer.byteLength(body)),
      });
      res.end(body);
    });
  });
  upstream.listen(0, "127.0.0.1");
  await once(upstream, "listening");
  t.after(() => {
    upstream.closeAllConnections?.();
    upstream.close();
  });

  const proxy = createModelServer({
    state: makeState(),
    upstreams: {
      "anthropic.messages": {
        origin: `http://127.0.0.1:${upstream.address().port}`,
        basePath: "",
      },
    },
    allowLoopbackHttpForTests: true,
    proxyRequestEvaluator: async (ctx) => ({
      allow: true,
      accountRef: "acc_refresh_claude",
      credentialRevision: ctx.forceRefreshAfter401 ? 2 : 1,
      credentialFingerprint: "fp_revoked",
      refreshFailureKind: ctx.forceRefreshAfter401 ? "revoked" : null,
      headersSet: { Authorization: "Bearer sk-ant-oat01-REVOKED" },
      headersUnset: ["x-api-key"],
    }),
    onEvent: (evt) => events.push(evt),
  });
  proxy.listen(0, "127.0.0.1");
  await once(proxy, "listening");
  t.after(async () => {
    await proxy.closeModel();
    proxy.close();
  });

  const resp = await postJson(
    proxy.address().port,
    `/a/${TOKEN_A}/claude/v1/messages`,
    JSON.stringify({ model: "claude-sonnet-4-6", messages: [{ role: "user", content: "hi" }] }),
  );
  assert.equal(resp.status, 401);
  assert.equal(upstreamHits, 2, "must attempt initial + exactly 1 retry, never loop");
  const errEvt = events.find((e) => e.kind === "proxy_error" && e.status === 401);
  assert.ok(errEvt, "expected final 401 proxy_error event for daemon sign-in card");
});

test("evaluator throw or deny during forceRefreshAfter401 still emits proxy_error(401, auth)", async (t) => {
  const events = [];
  const upstream = createServer((req, res) => {
    req.resume();
    req.on("end", () => {
      const body = JSON.stringify({ error: { type: "authentication_error", message: "expired" } });
      res.writeHead(401, {
        "content-type": "application/json",
        "content-length": String(Buffer.byteLength(body)),
      });
      res.end(body);
    });
  });
  upstream.listen(0, "127.0.0.1");
  await once(upstream, "listening");
  t.after(() => {
    upstream.closeAllConnections?.();
    upstream.close();
  });

  const proxy = createModelServer({
    state: makeState(),
    upstreams: {
      "anthropic.messages": {
        origin: `http://127.0.0.1:${upstream.address().port}`,
        basePath: "",
      },
    },
    allowLoopbackHttpForTests: true,
    proxyRequestEvaluator: async (ctx) => {
      if (ctx.forceRefreshAfter401) {
        throw new Error("accounts worker unavailable");
      }
      return {
        allow: true,
        accountRef: "acc_refresh_claude",
        credentialRevision: 1,
        credentialFingerprint: "fp_expired",
        headersSet: { Authorization: "Bearer sk-ant-oat01-EXPIRED" },
        headersUnset: ["x-api-key"],
      };
    },
    onEvent: (evt) => events.push(evt),
  });
  proxy.listen(0, "127.0.0.1");
  await once(proxy, "listening");
  t.after(async () => {
    await proxy.closeModel();
    proxy.close();
  });

  const resp = await postJson(
    proxy.address().port,
    `/a/${TOKEN_A}/claude/v1/messages`,
    JSON.stringify({ model: "claude-sonnet-4-6", messages: [{ role: "user", content: "hi" }] }),
  );
  assert.equal(resp.status, 503);
  const errEvt = events.find((e) => e.kind === "proxy_error" && e.status === 401 && e.errorKind === "auth");
  assert.ok(errEvt, "expected proxy_error(401, auth) even when reactive refresh throws");
});
