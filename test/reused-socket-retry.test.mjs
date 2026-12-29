import test from "node:test";
import assert from "node:assert/strict";
import { createServer, request as httpRequest } from "node:http";
import { once } from "node:events";

import { createModelServer } from "./model-server.mjs";

const TOKEN_A = "a".repeat(64);
const BINDING_A = {
  bindingId: "1".repeat(32),
  agentId: "agent-socket-retry",
  sessionId: "sess-socket-retry",
  runtimeId: "rt-socket-retry",
  incarnation: 1,
  launchGeneration: 1,
  harness: "claude",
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

test("pass-through default does not retry a dropped reused socket and emits proxy_error(network)", async (t) => {
  let connectionSeq = 0;
  let requestSeq = 0;
  const events = [];

  const upstream = createServer((req, res) => {
    requestSeq += 1;
    const reqNum = requestSeq;
    if (reqNum === 2) {
      req.socket.destroy();
      return;
    }
    req.resume();
    req.on("end", () => {
      const payload = JSON.stringify({ ok: true, seq: reqNum, conn: connectionSeq });
      res.writeHead(200, {
        "content-type": "application/json",
        "content-length": String(Buffer.byteLength(payload)),
      });
      res.end(payload);
    });
  });
  upstream.on("connection", () => {
    connectionSeq += 1;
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
    onEvent: (evt) => events.push(evt),
  });
  proxy.listen(0, "127.0.0.1");
  await once(proxy, "listening");
  t.after(async () => {
    await proxy.closeModel();
    proxy.close();
  });

  const path = `/a/${TOKEN_A}/claude/v1/messages`;
  const firstResponse = await postJson(proxy.address().port, path, JSON.stringify({ model: "claude-sonnet-4-6", n: 1 }));
  assert.equal(firstResponse.status, 200);
  assert.equal(JSON.parse(firstResponse.body).seq, 1);
  assert.equal(connectionSeq, 1);

  // In pass-through default mode, the proxy never retries on behalf of the client.
  const secondResponse = await postJson(proxy.address().port, path, JSON.stringify({ model: "claude-sonnet-4-6", n: 2 }));
  assert.equal(secondResponse.status, 503);
  assert.equal(requestSeq, 2);
  assert.equal(
    events.filter((e) => e.kind === "proxy_error" && e.errorKind === "network").length,
    1,
  );
});

test("fresh socket failure does not trigger reused-socket fast retry when maxRetries=0, and retries with backoff when enabled", async (t) => {
  let requestSeq = 0;
  const events = [];

  const upstream = createServer((req, _res) => {
    requestSeq += 1;
    req.socket.destroy();
  });
  upstream.listen(0, "127.0.0.1");
  await once(upstream, "listening");
  t.after(() => {
    upstream.closeAllConnections?.();
    upstream.close();
  });

  // 1. With backoff retries disabled (maxRetries: 0), fresh socket failure must NOT trigger
  // the reused-socket fast-retry path.
  const proxyNoRetry = createModelServer({
    state: makeState(),
    upstreams: {
      "anthropic.messages": {
        origin: `http://127.0.0.1:${upstream.address().port}`,
        basePath: "",
      },
    },
    allowLoopbackHttpForTests: true,
    rateLimit: { maxRetries: 0 },
    onEvent: (evt) => events.push(evt),
  });
  proxyNoRetry.listen(0, "127.0.0.1");
  await once(proxyNoRetry, "listening");
  t.after(async () => {
    await proxyNoRetry.closeModel();
    proxyNoRetry.close();
  });

  const path = `/a/${TOKEN_A}/claude/v1/messages`;
  const noRetryResponse = await postJson(proxyNoRetry.address().port, path, JSON.stringify({ model: "claude-sonnet-4-6", n: 1 }));
  assert.equal(noRetryResponse.status, 503);
  assert.equal(requestSeq, 1, "reused-socket fast path must not retry a fresh socket when maxRetries=0");
  assert.equal(
    events.filter((e) => e.kind === "proxy_error" && e.errorKind === "network").length,
    1,
  );

  // 2. With backoff retries enabled, fresh pre-byte socket failures retry with backoff
  // and emit rate_limit_wait + final proxy_error(network, retriesExhausted: true) on exhaustion.
  requestSeq = 0;
  events.length = 0;
  const proxyWithBackoff = createModelServer({
    state: makeState(),
    upstreams: {
      "anthropic.messages": {
        origin: `http://127.0.0.1:${upstream.address().port}`,
        basePath: "",
      },
    },
    allowLoopbackHttpForTests: true,
    rateLimit: { enabled: true, maxRetries: 2, maxWaitMs: 5_000, transientBackoffBaseMs: 25, minSpacingMs: 0, randomIntFn: () => 0 },
    onEvent: (evt) => events.push(evt),
  });
  proxyWithBackoff.listen(0, "127.0.0.1");
  await once(proxyWithBackoff, "listening");
  t.after(async () => {
    await proxyWithBackoff.closeModel();
    proxyWithBackoff.close();
  });

  const backoffResponse = await postJson(proxyWithBackoff.address().port, path, JSON.stringify({ model: "claude-sonnet-4-6", n: 2 }));
  assert.equal(backoffResponse.status, 503);
  assert.equal(requestSeq, 3, "expected 1 initial + 2 backoff retries on fresh pre-byte socket drop");
  assert.equal(events.filter((e) => e.kind === "rate_limit_wait" && e.errorKind === "network").length, 2);
  const finalErr = events.find((e) => e.kind === "proxy_error" && e.errorKind === "network");
  assert.ok(finalErr, "exhausted network retries must emit proxy_error(network)");
  assert.equal(finalErr.retriesExhausted, true);
  assert.equal(finalErr.midStream, false);
  assert.equal(finalErr.retryCount, 2);
});

test("upstreamIdleTimeoutMs expires idle free sockets before upstream closes them", async (t) => {
  let connectionSeq = 0;

  const upstream = createServer((req, res) => {
    req.resume();
    req.on("end", () => {
      const payload = JSON.stringify({ ok: true, conn: connectionSeq });
      res.writeHead(200, {
        "content-type": "application/json",
        "content-length": String(Buffer.byteLength(payload)),
      });
      res.end(payload);
    });
  });
  upstream.on("connection", () => {
    connectionSeq += 1;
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
    upstreamIdleTimeoutMs: 120,
  });
  proxy.listen(0, "127.0.0.1");
  await once(proxy, "listening");
  t.after(async () => {
    await proxy.closeModel();
    proxy.close();
  });

  const path = `/a/${TOKEN_A}/claude/v1/messages`;
  const warmResponse = await postJson(proxy.address().port, path, JSON.stringify({ model: "claude-sonnet-4-6", n: 1 }));
  assert.equal(warmResponse.status, 200);
  assert.equal(connectionSeq, 1);

  await new Promise((r) => setTimeout(r, 250));

  const freshResponse = await postJson(proxy.address().port, path, JSON.stringify({ model: "claude-sonnet-4-6", n: 2 }));
  assert.equal(freshResponse.status, 200);
  assert.equal(connectionSeq, 2, "expired free socket should be replaced by a fresh connection");
});
