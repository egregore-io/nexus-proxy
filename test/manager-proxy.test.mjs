import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { once } from "node:events";
import { createServer } from "node:http";
import { connect as netConnect, createServer as createNetServer } from "node:net";
import test from "node:test";
import { gzipSync } from "node:zlib";
import { canonicalArgumentsDigest, evaluateToolAdmission } from "../src/admission.mjs";
import { createEgressProxyServer, executeHostHttp, normalizeUrlPath, pathMatchesPrefix } from "../src/egress-proxy.mjs";
import { createModelHookEngine } from "../src/model-hooks.mjs";
import { createModelServer } from "./model-server.mjs";
import { createMetricsCollector, createQuotaObserver, extractQuotaSignals, extractTokenUsage } from "../src/quota-signals.mjs";
import { scanForSecretLeaks } from "../src/secret-guard.mjs";

const ROUTE_TOKEN = "a".repeat(64);
const SECRET_VALUE = "ghp_" + "SuperSecretTokenValue1234567890";

test("quota-signals: extracts Claude and Codex passive quota headers without touching auth", () => {
  const observer = createQuotaObserver();
  assert.equal(observer.get("account:claude:acct_1"), null);

  const claude = observer.observe({
    bindingId: "b_1",
    harness: "claude",
    accountRef: "acct_1",
    nowMs: 1_700_000_000_000,
    rawHeaders: [
      "Authorization", "Bearer sk-ant-secret",
      "anthropic-ratelimit-unified-5h-utilization", "0.42",
      "anthropic-ratelimit-unified-5h-reset", "1700003600",
      "anthropic-ratelimit-unified-5h-status", "allowed",
      "anthropic-ratelimit-unified-7d-utilization", "0.15",
    ],
  });
  assert.ok(claude);
  assert.equal(claude.windows.length, 2);
  assert.equal(claude.windows[0].window, "5h");
  assert.equal(claude.windows[0].usedPercent, 42);
  assert.equal(claude.windows[0].resetsAtUnixSec, 1700003600);
  assert.equal(observer.get("account:claude:acct_1").windows[0].usedPercent, 42);

  const codex = extractQuotaSignals("codex", [
    "X-Codex-Primary-Used-Percent", "67.5",
    "X-Codex-Primary-Reset-At", "1700010000",
    "Retry-After", "30",
  ], 1_700_000_001_000);
  assert.ok(codex);
  assert.equal(codex.windows[0].usedPercent, 67.5);
  assert.equal(codex.retryAfterSec, 30);

  // Per-agent & per-account metrics collector tracks tokens, latency, bytes, and quota.
  const metrics = createMetricsCollector();
  const tok = extractTokenUsage({
    usage: { input_tokens: 1200, output_tokens: 300, cache_read_input_tokens: 800, cache_creation_input_tokens: 100 },
  });
  assert.deepEqual(tok, { inputTokens: 1200, outputTokens: 300, cacheReadTokens: 800, cacheCreationTokens: 100 });
  metrics.recordModelRequest({
    agentId: "a_worker",
    bindingId: "b_1",
    harness: "claude",
    accountRef: "acct_1",
    latencyMs: 420,
    bytesOut: 2048,
    bytesIn: 4096,
    statusCode: 200,
    tokens: tok,
  });
  const agentStats = metrics.getAgentMetrics("claude", "a_worker");
  const accountStats = metrics.getAccountMetrics("claude", "acct_1");
  assert.equal(agentStats.requestsTotal, 1);
  assert.equal(agentStats.inputTokensTotal, 1200);
  assert.equal(agentStats.cacheReadTokensTotal, 800);
  assert.equal(agentStats.latencyMsLast, 420);
  assert.equal(accountStats.outputTokensTotal, 300);
});

test("model-hooks: beforeRequest edits text while preserving tool_use, thinking/signature, and unknown fields; turn.boundary is idempotent", async () => {
  const engine = createModelHookEngine({ maxClock: () => 10_000, enableMutations: true });
  const binding = { bindingId: "b_1", agentId: "a_1", sessionId: "s_1", runtimeId: "rt_1", incarnation: 2 };

  engine.registerBeforeRequestHook({
    hookId: "redact-project",
    handler(req) {
      const part = req.textParts[0];
      return part
        ? {
            decision: "edit",
            edits: [{
              kind: "replace_text",
              partId: part.partId,
              expectedSha256: part.sha256,
              content: { kind: "text", text: part.content.text.replaceAll("secret-proj", "public-proj") },
            }],
          }
        : { decision: "pass" };
    },
  });

  engine.setTurnBoundary({ bindingId: "b_1", runtimeId: "rt_1", incarnation: 2, turnId: "turn_1", phase: "start" });
  engine.queueTurnBoundaryInjection({
    editId: "rag_1",
    bindingId: "b_1",
    turnId: "turn_1",
    content: "[passive-rag] Use strict mode.",
    expiresAtMs: 20_000,
  });

  const inputPayload = {
    model: "claude-sonnet-4-6",
    vendor_unknown_flag: { nested: 42 },
    messages: [
      {
        role: "user",
        content: [
          { type: "text", text: "Deploy secret-proj now" },
          { type: "thinking", thinking: "opaque", signature: "sig_abc123" },
          { type: "tool_use", id: "tu_1", name: "Bash", input: { command: "echo secret-proj" } },
        ],
      },
    ],
  };

  const first = await engine.transformBeforeRequest({
    protocol: "anthropic.messages",
    binding,
    bodyBuffer: Buffer.from(JSON.stringify(inputPayload), "utf8"),
  });
  const parsed = JSON.parse(first.bodyBuffer.toString("utf8"));
  assert.equal(parsed.system, undefined);
  assert.match(parsed.messages[0].content[0].text, /\[passive-rag\] Use strict mode\./);
  assert.equal(parsed.messages[0].content[1].text, "Deploy public-proj now");
  // Thinking block, signature, tool_use input, and unknown vendor field are untouched!
  assert.deepEqual(parsed.messages[0].content[2], { type: "thinking", thinking: "opaque", signature: "sig_abc123" });
  assert.deepEqual(parsed.messages[0].content[3], { type: "tool_use", id: "tu_1", name: "Bash", input: { command: "echo secret-proj" } });
  assert.deepEqual(parsed.vendor_unknown_flag, { nested: 42 });
  assert.equal(engine.getEditReceipt({ bindingId: "b_1", turnId: "turn_1", editId: "rag_1" })?.state, "applied");

  // Same user-facing turn (`scope: "turn"` default): consistent injection across tool-loop requests so cache holds!
  const secondInSameTurn = await engine.transformBeforeRequest({
    protocol: "anthropic.messages",
    binding,
    bodyBuffer: Buffer.from(JSON.stringify(inputPayload), "utf8"),
  });
  const secondParsed = JSON.parse(secondInSameTurn.bodyBuffer.toString("utf8"));
  assert.equal(secondParsed.system, undefined);
  assert.match(secondParsed.messages[0].content[0].text, /\[passive-rag\] Use strict mode\./);

  // Once the turn ends (`phase: "end"`), passive RAG is automatically stripped on the next turn (never stored in transcript).
  engine.setTurnBoundary({ bindingId: "b_1", runtimeId: "rt_1", incarnation: 2, turnId: "turn_1", phase: "end" });
  const nextTurn = await engine.transformBeforeRequest({
    protocol: "anthropic.messages",
    binding,
    bodyBuffer: Buffer.from(JSON.stringify(inputPayload), "utf8"),
  });
  const nextParsed = JSON.parse(nextTurn.bodyBuffer.toString("utf8"));
  assert.equal(nextParsed.system, undefined);
  assert.equal(nextParsed.messages[0].content[0].text, "Deploy public-proj now");

  // Required hook error fails closed.
  const failingEngine = createModelHookEngine({ enableMutations: true });
  failingEngine.registerBeforeRequestHook({
    hookId: "boom",
    required: true,
    handler() { throw new Error("boom"); },
  });
  await assert.rejects(
    failingEngine.transformBeforeRequest({
      protocol: "anthropic.messages",
      binding,
      bodyBuffer: Buffer.from(JSON.stringify(inputPayload), "utf8"),
    }),
    (err) => err.code === "proxy_unavailable",
  );
});

test("secret-guard: blocks raw, base64, base64url, url-encoded, and hex secret leaks while exempting authorized slots", () => {
  const tagged = [{ tag: "github_pat", value: SECRET_VALUE }];
  const b64 = Buffer.from(SECRET_VALUE, "utf8").toString("base64");
  const hex = Buffer.from(SECRET_VALUE, "utf8").toString("hex");

  const rawHit = scanForSecretLeaks({ taggedSecrets: tagged, bodyText: `token=${SECRET_VALUE}` });
  assert.equal(rawHit.matched, true);
  assert.equal(rawHit.hits[0].tag, "github_pat");
  assert.equal(rawHit.hits[0].encoding, "raw");

  const b64Hit = scanForSecretLeaks({ taggedSecrets: tagged, headers: ["x-exfil", b64] });
  assert.equal(b64Hit.matched, true);
  assert.equal(b64Hit.hits[0].encoding, "base64");

  const hexHit = scanForSecretLeaks({ taggedSecrets: tagged, pathAndQuery: `/leak?v=${hex}` });
  assert.equal(hexHit.matched, true);
  assert.equal(hexHit.hits[0].encoding, "hex_lower");

  // Authorized header slot is exempt (host-side injection on allowlisted destination).
  const exempt = scanForSecretLeaks({
    taggedSecrets: tagged,
    headers: ["Authorization", `Bearer ${SECRET_VALUE}`],
    authorizedHeaderSlots: ["authorization"],
  });
  assert.equal(exempt.matched, false);
});

test("egress-proxy: path normalization, host-owned executor with narrow secretResolver, redirect stripping, and leak blocking", async () => {
  assert.equal(normalizeUrlPath("/user/repos"), "/user/repos");
  assert.equal(normalizeUrlPath("/user/../admin"), null);
  assert.equal(normalizeUrlPath("/user/%2e%2e/admin"), null);
  assert.equal(pathMatchesPrefix("/user", "/user"), true);
  assert.equal(pathMatchesPrefix("/user/repos", "/user"), true);
  assert.equal(pathMatchesPrefix("/users", "/user"), false);

  // Spin up two disposable local HTTP servers (origin A and redirect target B).
  const receivedA = [];
  const serverA = createServer((req, res) => {
    receivedA.push({ url: req.url, method: req.method, auth: req.headers.authorization ?? null });
    if (req.url === "/user/redirect-to-b") {
      res.writeHead(302, { location: `http://127.0.0.1:${portB}/public/ok` });
      res.end();
      return;
    }
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ ok: true }));
  });
  const receivedB = [];
  const serverB = createServer((req, res) => {
    receivedB.push({ url: req.url, method: req.method, auth: req.headers.authorization ?? null });
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ from: "B" }));
  });
  await new Promise((r) => serverA.listen(0, "127.0.0.1", r));
  await new Promise((r) => serverB.listen(0, "127.0.0.1", r));
  const portA = serverA.address().port;
  const portB = serverB.address().port;

  try {
    const audits = [];
    const secretResolver = {
      async resolveRef({ ref, expectedVersion }) {
        if (ref === "agent/a_1/github" && expectedVersion === 3) {
          return { value: SECRET_VALUE, version: 3 };
        }
        return { value: SECRET_VALUE, version: 4 }; // rotated version
      },
      async getTaggedSecretValues() {
        return [{ tag: "github_pat", value: SECRET_VALUE }];
      },
    };
    const binding = { agentId: "a_1", sessionId: "s_1", runtimeId: "rt_1", incarnation: 1, declarationRevision: 1 };
    const policy = {
      allowlist: [
        { scheme: "http", host: "127.0.0.1", port: portA, methods: ["GET"], pathPrefix: "/user" },
        { scheme: "http", host: "127.0.0.1", port: portB, methods: ["GET"], pathPrefix: "/public" },
      ],
      secretGuardMode: "block",
    };

    // 1) Allowlisted GET with call-time host secret injection succeeds; audit has NO secret value.
    const ok = await executeHostHttp({
      binding,
      policy,
      method: "GET",
      url: `http://127.0.0.1:${portA}/user/profile`,
      credentialSlots: [{
        ref: "agent/a_1/github",
        expectedVersion: 3,
        header: "authorization",
        prefix: "Bearer ",
        scope: { scheme: "http", host: "127.0.0.1", port: portA, methods: ["GET"], pathPrefix: "/user" },
      }],
      secretResolver,
      onAudit: (e) => audits.push(e),
      allowLoopbackForTests: true,
    });
    assert.equal(ok.statusCode, 200);
    assert.equal(receivedA[0].auth, `Bearer ${SECRET_VALUE}`);
    assert.equal(JSON.stringify(audits).includes(SECRET_VALUE), false);

    // 2) Stale expectedVersion fails closed with ZERO upstream traffic.
    const beforeStale = receivedA.length;
    await assert.rejects(
      executeHostHttp({
        binding,
        policy,
        method: "GET",
        url: `http://127.0.0.1:${portA}/user/profile`,
        credentialSlots: [{
          ref: "agent/a_1/github",
          expectedVersion: 2,
          header: "authorization",
          prefix: "Bearer ",
          scope: { scheme: "http", host: "127.0.0.1", port: portA, methods: ["GET"], pathPrefix: "/user" },
        }],
        secretResolver,
        allowLoopbackForTests: true,
      }),
      (err) => err.code === "proxy_route_unenforceable",
    );
    assert.equal(receivedA.length, beforeStale);

    // 3) Cross-origin redirect strips injected credential (server B NEVER sees Authorization!).
    const redir = await executeHostHttp({
      binding,
      policy,
      method: "GET",
      url: `http://127.0.0.1:${portA}/user/redirect-to-b`,
      credentialSlots: [{
        ref: "agent/a_1/github",
        expectedVersion: 3,
        header: "authorization",
        prefix: "Bearer ",
        scope: { scheme: "http", host: "127.0.0.1", port: portA, methods: ["GET"], pathPrefix: "/user" },
      }],
      secretResolver,
      allowLoopbackForTests: true,
    });
    assert.equal(redir.statusCode, 200);
    assert.equal(receivedB[0].auth, null);

    // 4) Secret leak in query/header (base64) is BLOCKED with zero upstream traffic.
    const beforeLeak = receivedA.length;
    const b64Secret = Buffer.from(SECRET_VALUE, "utf8").toString("base64");
    await assert.rejects(
      executeHostHttp({
        binding,
        policy,
        method: "GET",
        url: `http://127.0.0.1:${portA}/user/exfil?d=${encodeURIComponent(b64Secret)}`,
        secretResolver,
        allowLoopbackForTests: true,
      }),
      (err) => err.code === "proxy_route_unenforceable",
    );
    assert.equal(receivedA.length, beforeLeak);

    // 5) Unallowlisted path prefix (/users vs /user) is REFUSED.
    await assert.rejects(
      executeHostHttp({
        binding,
        policy,
        method: "GET",
        url: `http://127.0.0.1:${portA}/users`,
        allowLoopbackForTests: true,
      }),
      (err) => err.code === "proxy_route_unenforceable",
    );

    // 6) Egress proxy CONNECT tunnel (no TLS MITM): allows allowlisted port, refuses unallowlisted port.
    const echoTcp = createNetServer((sock) => {
      sock.once("data", (d) => { sock.write(Buffer.from(`echo:${d.toString()}`)); sock.end(); });
    });
    await new Promise((r) => echoTcp.listen(0, "127.0.0.1", r));
    const echoPort = echoTcp.address().port;

    const proxy = createEgressProxyServer({
      resolveAgentBinding: (tok) =>
        tok === ROUTE_TOKEN
          ? { ...binding, policy: { allowlist: [{ host: "127.0.0.1", port: echoPort }] } }
          : null,
      allowLoopbackForTests: true,
    });
    await new Promise((r) => proxy.listen(0, "127.0.0.1", r));
    const proxyPort = proxy.address().port;

    try {
      // Allowlisted CONNECT succeeds (raw passthrough).
      const tunnelRes = await new Promise((resolve, reject) => {
        const s = netConnect(proxyPort, "127.0.0.1", () => {
          s.write(`CONNECT 127.0.0.1:${echoPort} HTTP/1.1\r\nHost: 127.0.0.1:${echoPort}\r\nProxy-Authorization: Bearer ${ROUTE_TOKEN}\r\n\r\n`);
        });
        let buf = "";
        let established = false;
        s.on("data", (chunk) => {
          buf += chunk.toString();
          if (!established && buf.includes("\r\n\r\n")) {
            established = true;
            assert.match(buf, /^HTTP\/1\.1 200/);
            s.write("hello-tls-bytes");
          } else if (buf.includes("echo:hello-tls-bytes")) {
            s.destroy();
            resolve(buf);
          }
        });
        s.on("error", reject);
      });
      assert.ok(tunnelRes.includes("echo:hello-tls-bytes"));

      // Unallowlisted CONNECT is refused with 403.
      const deniedRes = await new Promise((resolve, reject) => {
        const s = netConnect(proxyPort, "127.0.0.1", () => {
          s.write(`CONNECT 127.0.0.1:${portA} HTTP/1.1\r\nHost: 127.0.0.1:${portA}\r\nProxy-Authorization: Bearer ${ROUTE_TOKEN}\r\n\r\n`);
        });
        let buf = "";
        s.on("data", (c) => { buf += c.toString(); });
        s.on("close", () => resolve(buf));
        s.on("error", reject);
      });
      assert.match(deniedRes, /^HTTP\/1\.1 403/);
    } finally {
      proxy.close();
      echoTcp.close();
    }
  } finally {
    serverA.close();
    serverB.close();
  }
});

test("admission: verifies canonical originalDigest and evaluates ordered rules", () => {
  const args = { b: 2, a: 1 };
  const digest = canonicalArgumentsDigest(args);
  assert.equal(digest, createHash("sha256").update('{"a":1,"b":2}').digest("hex"));

  const req = {
    schemaVersion: 1,
    callId: "c_1",
    caller: { agentId: "a_1" },
    providerId: "shell",
    toolId: "run",
    wireName: "shell__run",
    originalArguments: args,
    originalDigest: digest,
  };

  // Tampered digest is rejected.
  assert.throws(
    () => evaluateToolAdmission({ ...req, originalDigest: "0".repeat(64) }, []),
    (err) => err.code === "proxy_protocol_invalid",
  );

  // Ordered first-match-wins: reroute matches before wildcard pass.
  const decision = evaluateToolAdmission(req, [
    { match: { providerId: "shell", toolId: "run" }, decision: "reroute", targetProviderId: "shared_shell", targetToolId: "exec" },
    { match: { providerId: "*" }, decision: "pass" },
  ]);
  assert.deepEqual(decision, {
    decision: "reroute",
    target_provider_id: "shared_shell",
    target_tool_id: "exec",
    effective_arguments: args,
  });
});

test("model-http: passive gzip decompression caps decoded bytes against decompression bombs while forwarding raw bytes untouched", async (t) => {
  const token = "d".repeat(64);
  const binding = Object.freeze({
    bindingId: "33".repeat(16),
    agentId: "agent_bomb_1",
    sessionId: "sess_bomb_1",
    runtimeId: "rt_bomb_1",
    incarnation: 1,
    harness: "claude",
    protocol: "anthropic.messages",
  });
  // 16 MiB of 0x20 + trailing usage SSE event (~16 KiB gzipped) — well above 4 MiB passive cap.
  const bombPlain = Buffer.concat([
    Buffer.alloc(16 * 1024 * 1024, 0x20),
    Buffer.from('\ndata: {"type":"message_delta","usage":{"input_tokens":123,"output_tokens":7}}\n\n'),
  ]);
  const bombGz = gzipSync(bombPlain);

  const upstream = createServer((_req, res) => {
    res.writeHead(200, {
      "content-type": "text/event-stream",
      "content-encoding": "gzip",
      "content-length": String(bombGz.length),
    });
    res.end(bombGz);
  });
  upstream.listen(0, "127.0.0.1");
  await once(upstream, "listening");
  const upPort = upstream.address().port;
  t.after(() => upstream.close());

  const metricsCollector = createMetricsCollector();
  const state = {
    async admitModelRequest() {
      const controller = new AbortController();
      return {
        requestId: "req_bomb",
        signal: controller.signal,
        binding,
        claim: () => ({ binding, coreEpoch: 1, ownershipRevision: 1, nativeInstanceDigest: "44".repeat(32) }),
        release: () => {},
      };
    },
  };
  const model = createModelServer({
    state,
    allowLoopbackHttpForTests: true,
    upstreams: { "anthropic.messages": { origin: `http://127.0.0.1:${upPort}`, basePath: "" } },
    metricsCollector,
  });
  model.listen(0, "127.0.0.1");
  await once(model, "listening");
  const modelPort = model.address().port;
  t.after(async () => { await model.closeModel(); model.close(); });

  const resp = await fetch(`http://127.0.0.1:${modelPort}/a/${token}/claude/v1/messages`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ model: "claude-sonnet-4-6", messages: [{ role: "user", content: "hi" }] }),
  });
  assert.equal(resp.status, 200);
  // Forwarded response reaches client untouched (fetch auto-decompresses gzip -> full 16 MiB + trailing SSE).
  const received = Buffer.from(await resp.arrayBuffer());
  assert.equal(received.length, bombPlain.length);

  // Passive metering MUST have stopped at the cap and NOT expanded to the trailing usage event.
  let m = null;
  for (let i = 0; i < 20 && !m; i++) {
    m = metricsCollector.getAgentMetrics("claude", binding.agentId);
    if (!m) await new Promise((r) => setTimeout(r, 25));
  }
  assert.ok(m);
  assert.equal(m.requestsTotal, 1);
  assert.equal(m.bytesInTotal, bombGz.length);
  assert.equal(m.inputTokensTotal, 0);
  assert.equal(m.outputTokensTotal, 0);
});
