import test from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { createServer, request as httpRequest } from "node:http";
import { createModelServer } from "./model-server.mjs";
import { ProxyControlError } from "../src/control-auth.mjs";

const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const SRC_DIR = join(REPO_ROOT, "src");
const EMPTY_CATCH_RE = /\bcatch\s*(?:\([^)]*\))?\s*\{\s*\}/g;

test("lint: zero bare empty catch blocks in nexus-proxy/src", () => {
  const violations = [];
  for (const name of readdirSync(SRC_DIR).sort()) {
    if (!name.endsWith(".mjs") && !name.endsWith(".js")) continue;
    const text = readFileSync(join(SRC_DIR, name), "utf8");
    for (const m of text.matchAll(EMPTY_CATCH_RE)) {
      const line = text.slice(0, m.index).split("\n").length;
      violations.push(`src/${name}:${line}: bare empty catch block`);
    }
  }
  assert.deepEqual(violations, []);
});

test(">3 upstream 5xx errors in 2 min emit upstream_degraded with needsAttention", async () => {
  const upstream = createServer((_req, res) => {
    res.writeHead(502, { "content-type": "application/json" });
    res.end(JSON.stringify({ error: "bad_gateway" }));
  });
  await new Promise(resolve => upstream.listen(0, "127.0.0.1", resolve));
  const upstreamPort = upstream.address().port;

  let clock = 100_000;
  const events = [];
  const fakeState = {
    admitModelRequest: async () => ({
      binding: {
        bindingId: "b_degraded",
        agentId: "a_degraded",
        sessionId: "s_degraded",
        harness: "claude",
      },
      claim: () => ({
        binding: {
          bindingId: "b_degraded",
          agentId: "a_degraded",
          sessionId: "s_degraded",
          harness: "claude",
        },
      }),
      signal: new AbortController().signal,
      release: () => {},
    }),
  };

  const model = createModelServer({
    state: fakeState,
    upstreams: { "anthropic.messages": { origin: `http://127.0.0.1:${upstreamPort}`, basePath: "" } },
    allowLoopbackHttpForTests: true,
    onEvent: evt => events.push(evt),
    now: () => clock,
    rateLimit: { maxRetries: 0 },
    degradedAlertThreshold: 3,
    degradedAlertWindowMs: 120_000,
    degradedAlertCooldownMs: 60_000,
  });
  await new Promise(resolve => model.listen(0, "127.0.0.1", resolve));
  const modelPort = model.address().port;

  const postOnce = () => new Promise((resolve, reject) => {
    const req = httpRequest(
      `http://127.0.0.1:${modelPort}/a/${"a".repeat(64)}/claude/v1/messages`,
      {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-api-key": "route-token-1",
        },
      },
      res => {
        res.resume();
        res.once("end", () => resolve(res.statusCode));
      },
    );
    req.once("error", reject);
    req.end(JSON.stringify({ model: "claude-sonnet-4", messages: [] }));
  });

  try {
    for (let i = 0; i < 3; i++) {
      assert.equal(await postOnce(), 502);
      clock += 1_000;
    }
    assert.equal(events.filter(e => e.errorKind === "upstream_degraded").length, 0);

    // 4th 5xx within 2 minutes triggers upstream_degraded with needsAttention: true.
    assert.equal(await postOnce(), 502);
    const alerts = events.filter(e => e.errorKind === "upstream_degraded");
    assert.equal(alerts.length, 1);
    assert.equal(alerts[0].needsAttention, true);
    assert.equal(alerts[0].trigger, "upstream_5xx");
    assert.equal(alerts[0].count, 4);
  } finally {
    await model.closeModel();
    await new Promise(resolve => model.close(resolve));
    await new Promise(resolve => upstream.close(resolve));
  }
});

test(">3 proxy_route_expired rejections in 2 min emit upstream_degraded with needsAttention", async () => {
  let clock = 200_000;
  const events = [];
  const fakeState = {
    admitModelRequest: async () => {
      throw new ProxyControlError("proxy_route_expired");
    },
  };
  const model = createModelServer({
    state: fakeState,
    upstreams: { "anthropic.messages": { origin: "http://127.0.0.1:9", basePath: "" } },
    allowLoopbackHttpForTests: true,
    onEvent: evt => events.push(evt),
    now: () => clock,
    rateLimit: { maxRetries: 0 },
    degradedAlertThreshold: 3,
    degradedAlertWindowMs: 120_000,
    degradedAlertCooldownMs: 60_000,
  });
  await new Promise(resolve => model.listen(0, "127.0.0.1", resolve));
  const modelPort = model.address().port;

  const postOnce = () => new Promise((resolve, reject) => {
    const req = httpRequest(
      `http://127.0.0.1:${modelPort}/a/${"a".repeat(64)}/claude/v1/messages`,
      {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-api-key": "route-token-expired",
        },
      },
      res => {
        res.resume();
        res.once("end", () => resolve(res.statusCode));
      },
    );
    req.once("error", reject);
    req.end(JSON.stringify({ model: "claude-sonnet-4", messages: [] }));
  });

  try {
    for (let i = 0; i < 4; i++) {
      assert.equal(await postOnce(), 503);
      clock += 1_000;
    }
    const alerts = events.filter(e => e.errorKind === "upstream_degraded");
    assert.equal(alerts.length, 1);
    assert.equal(alerts[0].needsAttention, true);
    assert.equal(alerts[0].trigger, "proxy_route_expired");
    assert.equal(alerts[0].count, 4);
  } finally {
    await model.closeModel();
    await new Promise(resolve => model.close(resolve));
  }
});
