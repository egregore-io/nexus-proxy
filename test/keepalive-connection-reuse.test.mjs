import test from "node:test";
import assert from "node:assert/strict";
import { Agent as HttpAgent, createServer, request as httpRequest } from "node:http";
import { once } from "node:events";

import { createModelServer } from "./model-server.mjs";

const TOKEN_A = "a".repeat(64);
const BINDING_A = {
  bindingId: "1".repeat(32),
  agentId: "agent-keepalive",
  sessionId: "sess-keepalive",
  runtimeId: "rt-keepalive",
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

function postJson(port, path, body, agent) {
  return new Promise((resolve, reject) => {
    const buf = Buffer.from(body, "utf8");
    const req = httpRequest(
      {
        hostname: "127.0.0.1",
        port,
        path,
        method: "POST",
        agent,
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

test("model proxy reuses both upstream and client-side keep-alive TCP connections", async (t) => {
  let upstreamConnections = 0;
  let upstreamRequests = 0;
  const upstream = createServer((req, res) => {
    upstreamRequests += 1;
    req.resume();
    req.on("end", () => {
      const payload = JSON.stringify({ ok: true, seq: upstreamRequests });
      res.writeHead(200, {
        "content-type": "application/json",
        "content-length": String(Buffer.byteLength(payload)),
      });
      res.end(payload);
    });
  });
  upstream.on("connection", () => {
    upstreamConnections += 1;
  });
  upstream.listen(0, "127.0.0.1");
  await once(upstream, "listening");
  t.after(() => {
    upstream.closeAllConnections?.();
    upstream.close();
  });
  const upstreamPort = upstream.address().port;

  let proxyClientConnections = 0;
  const proxy = createModelServer({
    state: makeState(),
    upstreams: {
      "anthropic.messages": {
        origin: `http://127.0.0.1:${upstreamPort}`,
        basePath: "",
      },
    },
    allowLoopbackHttpForTests: true,
  });
  proxy.on("connection", () => {
    proxyClientConnections += 1;
  });
  proxy.listen(0, "127.0.0.1");
  await once(proxy, "listening");
  t.after(async () => {
    await proxy.closeModel();
    proxy.close();
  });
  const proxyPort = proxy.address().port;

  const clientAgent = new HttpAgent({ keepAlive: true, maxSockets: 1 });
  t.after(() => clientAgent.destroy());

  const path = `/a/${TOKEN_A}/claude/v1/messages`;
  for (let i = 1; i <= 4; i++) {
    const res = await postJson(proxyPort, path, JSON.stringify({ n: i }), clientAgent);
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.body), { ok: true, seq: i });
  }

  assert.equal(upstreamRequests, 4);
  assert.equal(
    upstreamConnections,
    1,
    "all 4 sequential requests must reuse a single pooled upstream connection",
  );
  assert.equal(
    proxyClientConnections,
    1,
    "all 4 sequential requests from a keep-alive client must reuse a single loopback socket",
  );
});
