/**
 * The same requests through the JavaScript and the named version, both started
 * as programs. Compared are the bytes to the client, the bytes to the provider
 * without the headers of one connection, and the events for the daemon.
 * NEXUS_PROXY_MEASURE=1 also prints the added delay.
 */
import assert from "node:assert/strict";
import { once } from "node:events";
import { request } from "node:http";
import { Agent, request as httpsRequest } from "node:https";
import { connect, createServer } from "node:net";
import test from "node:test";
import { constants, createBrotliCompress, createGzip, createZstdCompress, gzipSync } from "node:zlib";
import { controlClient, proxyChild } from "./process-control-fixture.mjs";
import { processFixture } from "./process-fixture.mjs";
import { pause, skip, until, world } from "./two-versions.mjs";

const sse = events => Buffer.from(events.map(event => `event: ${event.type}\ndata: ${JSON.stringify(event)}\n\n`).join(""));
const start = (id, usage = { input_tokens: 100, output_tokens: 1, cache_read_input_tokens: 50, cache_creation_input_tokens: 5 }) =>
  ({ type: "message_start", message: { id, model: "claude-opus-4-6", usage } });
const end = output => [{ type: "message_delta", delta: { stop_reason: "end_turn" }, usage: { output_tokens: output } }, { type: "message_stop" }];
const text = (index, ...parts) => [{ type: "content_block_start", index, content_block: { type: "text", text: "" } },
  ...parts.map(part => ({ type: "content_block_delta", index, delta: { type: "text_delta", text: part } })), { type: "content_block_stop", index }];
const turn = (words, extra = {}) => JSON.stringify({ model: "claude-opus-4-6", stream: true, system: "fixture", messages: [{ role: "user", content: words }], ...extra });

/** Events without what differs by nature, live text joined. */
function comparable(events) {
  const shown = new Map(), out = [];
  for (const { ts, latencyMs, ...event } of structuredClone(events)) {
    assert.equal(typeof ts, "number"); if (event.kind === "usage_observed") assert.equal(typeof latencyMs, "number");
    if (/^tr_proxy_[0-9a-f]{12}$/.test(event.traceId ?? "")) event.traceId = "new";
    if (event.nativePosition) { assert.equal(typeof event.nativePosition.tsMs, "number"); delete event.nativePosition.tsMs; }
    if (event.kind !== "text_preview") { out.push(event); continue; }
    const text = shown.get(event.previewId) ?? { kind: "text_preview", id: event.previewId, sessionId: event.sessionId, agentId: event.agentId, text: "" };
    assert.equal(event.offset, [...text.text].length, "the offset counts characters");
    text.text += event.delta; text.done = event.done; shown.set(event.previewId, text);
  }
  return [...out, ...shown.values()].map(event => JSON.stringify(event, Object.keys(event).sort().concat(event.windows ? event.windows.flatMap(Object.keys) : [], ["index"]))).sort();
}

const THINKING = Array.from({ length: 1_500 }, (_, index) => ({ type: "content_block_delta", index: 0, delta: { type: "thinking_delta", thinking: `step ${index} ` } }));
const tool = (index, name) => [{ type: "content_block_start", index, content_block: { type: "tool_use", id: `tu_${index}`, name, input: {} } },
  { type: "content_block_delta", index, delta: { type: "input_json_delta", partial_json: '{"command":' } },
  { type: "content_block_delta", index, delta: { type: "input_json_delta", partial_json: '"ls"}' } }, { type: "content_block_stop", index }];
const LIMITS = { "anthropic-ratelimit-unified-5h-utilization": "0.4215", "anthropic-ratelimit-unified-5h-reset": "1800000000", "anthropic-ratelimit-unified-5h-status": "allowed", "anthropic-ratelimit-unified-7d-utilization": "1.2" };
const stream = { "Content-Type": "text/event-stream; charset=utf-8", "Request-Id": "req_1", "X-Vendor": "kept" };
const packed = (encoding, make) => ({ async provider(_req, res) {
  res.writeHead(200, { ...stream, "content-encoding": encoding, ...LIMITS });
  const out = make(); out.on("data", piece => res.write(piece)); out.once("end", () => res.end());
  for (const event of [start(`msg_${encoding}`), ...text(0, "packed ", "words"), ...end(9)]) { out.write(sse([event])); await new Promise(resolve => out.flush(resolve)); await pause(3); }
  out.end();
} });

const SCENES = {
  "an answer in tiny pieces": { async provider(_req, res) {
    res.writeHead(200, { ...stream, ...LIMITS });
    const whole = sse([start("msg_1"), ...text(0, "Hello ", "there, all in plain letters"), ...end(12)]);
    for (let at = 0; at < whole.length; at += 7) { res.write(whole.subarray(at, at + 7)); if (at % 70 === 0) await pause(1); }
    res.end();
  } },
  "a long thinking block": { provider(_req, res) {
    res.writeHead(200, stream); res.end(sse([start("msg_2"), { type: "content_block_start", index: 0, content_block: { type: "thinking", thinking: "" } }, ...THINKING,
      { type: "content_block_delta", index: 0, delta: { type: "signature_delta", signature: "opaque==" } }, { type: "content_block_stop", index: 0 }, ...text(1, "done"), ...end(3_000)]));
  } },
  "several tool calls": { provider(_req, res) {
    res.writeHead(200, stream); res.end(sse([start("msg_3"), ...text(0, "Looking."), ...tool(1, "Bash"), ...tool(2, "Read"), ...tool(3, "Bash"), ...end(77)]));
  } },
  "429 with its headers": { provider(_req, res) {
    res.writeHead(429, { "content-type": "application/json", "retry-after": "17", "x-should-retry": "true", ...LIMITS }); res.end('{"type":"error","error":{"type":"rate_limit_error","message":"slow down"}}');
  } },
  "529 with its headers": { provider(_req, res) {
    res.writeHead(529, "Overloaded", { "content-type": "application/json", "retry-after": "Wed, 21 Oct 2015 07:28:00 GMT" }); res.end('{"type":"error","error":{"type":"overloaded_error"}}');
  } },
  "a connection that breaks in the middle": { broken: true, async provider(_req, res) {
    res.writeHead(200, stream); res.write(sse([start("msg_4"), ...text(0, "Half a sen").slice(0, 2)])); await pause(40); res.socket.destroy();
  } },
  "an answer packed with gzip": packed("gzip", createGzip),
  "an answer packed with br": packed("br", () => createBrotliCompress({ params: { [constants.BROTLI_PARAM_QUALITY]: 4 } })),
  "an answer packed with zstd": packed("zstd", createZstdCompress),
  "an answer that is one JSON text": { provider(_req, res) {
    res.writeHead(200, { "content-type": "application/json", "set-cookie": ["a=1", "b=2"] }); res.end(JSON.stringify({ type: "message", model: "claude-haiku", content: [], usage: { input_tokens: 4, output_tokens: 2 } }));
  } },
  "a packed request": { body: gzipSync(turn("packed question")), headers: { "content-encoding": "gzip" }, provider(_req, res) { res.writeHead(200, stream); res.end(sse([start("msg_5"), ...end(1)])); } },
  "a side call": { body: turn("Generate a short title for this", { max_tokens: 32, stream: false }), provider(_req, res) { res.end(JSON.stringify({ usage: { input_tokens: 1, output_tokens: 1 } })); } },
  "the question about the allowance": { method: "GET", address: "claude/api/oauth/usage?x=1", body: "", provider(_req, res) {
    res.writeHead(200, { "content-type": "application/json" }); res.end(JSON.stringify({ five_hour: { utilization: 12.5, resets_at: "2026-12-24T10:00:00.5+00:00" }, seven_day: { utilization: 100, resets_at: null }, extra_usage: { is_enabled: true, utilization: 3 } }));
  } },
  "an unknown address": { address: "claude/v1/complete", provider() { throw new Error("must not arrive"); } },
  "a redirect": { provider(_req, res) { res.writeHead(302, { location: "https://elsewhere.example.test/" }); res.end(); } },
  "tags from Nexus": { headers: { "x-nexus-client-message-id": "cm_1", "x-nexus-trace-id": "tr_given", "Accept-Encoding": "gzip, br", Via: "secret-hop" }, provider(_req, res) { res.writeHead(200, stream); res.end(sse([start("msg_6"), ...end(2)])); } },
};

for (const [name, scene] of Object.entries(SCENES)) test(`both versions agree: ${name}`, { skip }, async t => {
  const results = [];
  for (const version of ["javascript", "program"]) {
    const w = await world(t, version); await w.use(); w.provider = scene.provider;
    const answer = await w.send(scene.body ?? turn(`words for ${name}`), scene);
    await pause(250);
    results.push({ client: { status: answer.status, headers: answer.headers, end: answer.end, body: answer.body?.toString("base64") },
      provider: w.seen.map(({ line, headers, body }) => ({ line, headers, body: body.toString("base64") })), events: comparable(w.events) });
  }
  const [javascript, program] = results;
  if (scene.broken) { assert.notEqual(program.client.end, "complete"); assert.equal(program.client.body, javascript.client.body); }
  else assert.deepEqual(program.client, javascript.client);
  assert.deepEqual(program.provider, javascript.provider); assert.deepEqual(program.events, javascript.events);
  t.diagnostic(`${program.events.length} events, ${program.provider.length} requests to the provider`);
});

/** The program keeps the agent's spelling of a name whose value it replaces; upper and lower case mean the same. */
const plain = header => header.replace(/^[^:]+/, name => name.toLowerCase());
test("both versions agree: an attached account", { skip }, async t => {
  const results = [];
  for (const version of ["javascript", "program"]) {
    const w = await world(t, version, { account: "acc_1" }); await w.use();
    w.provider = (_req, res) => { res.writeHead(200, stream); res.end(sse([start("msg_7"), ...text(0, "hi"), ...end(2)])); };
    const answer = await w.send(turn("with an account")); await pause(250);
    results.push({ client: [answer.status, answer.body.toString()], provider: w.seen.map(({ line, headers, body }) => [line, headers.map(plain).sort(), body.toString()]), events: comparable(w.events),
      questions: w.questions.map(({ upstreamHost, accountComesWithLogin, ...question }) => question) });
  }
  assert.deepEqual(results[1], results[0]);
  assert.ok(results[1].provider[0][1].includes("authorization: Bearer of-the-account")); assert.ok(!JSON.stringify(results[1].provider).includes("agent-key"));
});

for (const kind of ["with its length", "in chunks"]) test(`a 10 MB request ${kind} leaves piece by piece`, { skip }, async t => {
  const body = Buffer.from(turn("x".repeat(10 * 1024 * 1024))), half = body.length >> 1;
  for (const version of ["javascript", "program"]) {
    const w = await world(t, version); await w.use(); w.provider = (_req, res) => { res.writeHead(200, stream); res.end(sse([start("msg_8"), ...end(1)])); };
    let early = 0;
    const answer = await w.send(async outgoing => {
      outgoing.write(body.subarray(0, half));
      // The second half stays here until the first has reached the provider.
      await until(() => w.seen[0]?.bytes >= half - 65_536, `${version}: the first half at the provider`);
      early = w.seen[0].bytes; outgoing.end(body.subarray(half));
    }, { headers: kind === "in chunks" ? { "transfer-encoding": "chunked" } : { "content-length": body.length } });
    assert.equal(answer.status, 200, version); assert.ok(w.seen[0].body.equals(body), `${version}: every byte arrives`);
    assert.ok(early < body.length); t.diagnostic(`${version}: ${early} of ${body.length} bytes had arrived before the rest was sent`);
  }
});

test("a 10 MB first request arrives whole after its confirmation", { skip }, async t => {
  const body = Buffer.from(turn("y".repeat(10 * 1024 * 1024)));
  for (const version of ["javascript", "program"]) {
    const w = await world(t, version); w.provider = (_req, res) => res.end("{}");
    const pending = w.send(body); await w.confirm(); assert.equal((await pending).status, 200); assert.ok(w.seen[0].body.equals(body), version);
  }
});

test("a client that goes away ends the request at the provider", { skip }, async t => {
  for (const version of ["javascript", "program"]) {
    for (const when of ["before the answer", "in the answer", "in the request"]) {
      const w = await world(t, version); await w.use(); let gone;
      w.provider = async (_req, res) => { if (when === "in the answer") { res.writeHead(200, stream); res.write(sse([start("msg_9"), ...text(0, "one").slice(0, 2)])); } };
      const leave = outgoing => { gone = performance.now(); outgoing.destroy(); };
      if (when === "in the request") {
        void w.send(async outgoing => { outgoing.write("{"); await until(() => w.seen.length, "the request"); leave(outgoing); }, { headers: { "content-length": 1_000 } });
      } else if (when === "in the answer") void w.send(turn("leave"), { onPiece: (_piece, outgoing) => { if (!gone) leave(outgoing); } });
      else void w.send(outgoing => { outgoing.end(turn("leave")); void until(() => w.seen[0]?.body, "the request").then(() => leave(outgoing)); }, { headers: { "transfer-encoding": "chunked" } });
      await until(() => w.closed > 0, `${version}: the end at the provider, ${when}`);
      const took = performance.now() - gone; assert.ok(took < 1_000); await pause(150);
      const errors = w.events.filter(event => event.kind === "proxy_error").length;
      if (version === "program") assert.equal(errors, 0, "an agent that leaves is no fault of the provider");
      t.diagnostic(`${version}, ${when}: ended after ${took.toFixed(1)} ms, ${errors} reported as an error`);
    }
  }
});

test("a request with more than 16 KiB of headers", { skip }, async t => {
  const large = { "x-large-1": "a".repeat(9_000), "x-large-2": "b".repeat(9_000), "x-large-3": "c".repeat(9_000) };
  for (const version of ["javascript", "program"]) {
    const w = await world(t, version); await w.use(); w.provider = (_req, res) => res.end('{"ok":true}');
    const answer = await w.send("{}", { headers: large });
    if (version === "program") {
      assert.equal(answer.status, 200); assert.equal(answer.body.toString(), '{"ok":true}');
      for (const [name, value] of Object.entries(large)) assert.ok(w.seen[0].headers.includes(`${name}: ${value}`), name);
    } else assert.equal(w.seen.length, 0, "the JavaScript version refuses it");
    t.diagnostic(`${version}: ${answer.status ?? answer.error}`);
  }
});

test("text cut inside a character is shown whole", { skip }, async t => {
  for (const version of ["javascript", "program"]) {
    const w = await world(t, version); await w.use(); const words = "Grüße an 🚀 und 日本";
    w.provider = async (_req, res) => { res.writeHead(200, stream); for (const byte of sse([start("msg_a"), ...text(0, words), ...end(1)])) { res.write(Buffer.from([byte])); if (byte > 127) await pause(2); } res.end(); };
    const answer = await w.send(turn("umlauts")); await pause(250); assert.ok(answer.body.toString().includes(words));
    const shown = w.events.filter(event => event.kind === "text_preview").map(event => event.delta).join("");
    if (version === "program") assert.equal(shown, words);
    t.diagnostic(`${version}: ${shown === words ? "whole" : `damaged: ${shown}`}`);
  }
});

/** What the two sides really agree on, read from the plain part of the handshake. */
const GROUPS = { 0x11ec: "X25519MLKEM768", 0x001d: "X25519", 0x0017: "P-256", 0x0018: "P-384", 0x0019: "P-521", 0x001e: "X448", 0x0100: "ffdhe2048", 0x0101: "ffdhe3072", 0x11eb: "SecP256r1MLKEM768", 0x11ed: "SecP384r1MLKEM1024", 0x0200: "MLKEM512", 0x0201: "MLKEM768", 0x0202: "MLKEM1024" };
const SUITES = { 0x1301: "AES_128_GCM", 0x1302: "AES_256_GCM", 0x1303: "CHACHA20_POLY1305" };
function hello(record) {
  const server = record[5] === 2; let at = 9 + 2 + 32; at += 1 + record[at];
  let suite; if (server) { suite = record.readUInt16BE(at); at += 3; } else { at += 2 + record.readUInt16BE(at); at += 1 + record[at]; }
  const stop = at + 2 + record.readUInt16BE(at), out = { suite: SUITES[suite] ?? suite }; at += 2;
  while (at < stop) {
    const type = record.readUInt16BE(at), size = record.readUInt16BE(at + 2), data = record.subarray(at + 4, at + 4 + size); at += 4 + size;
    const groups = buffer => { const list = []; for (let i = 0; i + 1 < buffer.length; i += 2) list.push(GROUPS[buffer.readUInt16BE(i)] ?? `0x${buffer.readUInt16BE(i).toString(16)}`); return list; };
    if (type === 10) out.offered = groups(data.subarray(2));
    if (type === 51) out.key = GROUPS[data.readUInt16BE(server ? 0 : 2)];
    if (type === 43) out.version = server ? data.readUInt16BE(0).toString(16) : undefined;
  }
  return out;
}
test("the handshake with a stand-in provider", { skip }, async t => {
  const keys = [];
  for (const version of ["javascript", "program"]) {
    const w = await world(t, version); w.provider = (_req, res) => res.end("{}"); let toServer = Buffer.alloc(0), toClient = Buffer.alloc(0);
    const relay = createServer(socket => { const onward = connect(w.upstreamPort, "127.0.0.1"); for (const s of [socket, onward]) s.on("error", () => {});
      socket.on("data", bytes => { toServer = Buffer.concat([toServer, bytes]); onward.write(bytes); }); onward.on("data", bytes => { toClient = Buffer.concat([toClient, bytes]); socket.write(bytes); });
      socket.on("close", () => onward.destroy()); onward.on("close", () => socket.destroy()); });
    relay.listen(0, "127.0.0.1"); await once(relay, "listening"); t.after(() => relay.close());
    const w2 = await handshakeWorld(t, version, relay.address().port, w.tls); await w2.close();
    const client = hello(toServer), server = hello(toClient);
    t.diagnostic(`${version}: offers ${client.offered.join(", ")}; agreed on ${server.key} with ${server.suite}, version ${server.version === "304" ? "TLS 1.3" : server.version}`);
    assert.equal(server.version, "304"); keys.push(server.key);
  }
  assert.equal(keys[1], keys[0], "the same strength of the key exchange");
});
async function handshakeWorld(t, version, port, tls) {
  const f = await processFixture(t), previous = process.env.NEXUS_PROXY_TEST_PROGRAM, origin = `https://127.0.0.1:${port}`;
  f.configuration.upstreams = { "anthropic.messages": { origin, basePath: "" }, "openai.responses": { origin, basePath: "/v1" } }; f.save();
  if (version === "javascript") delete process.env.NEXUS_PROXY_TEST_PROGRAM;
  const child = await proxyChild(f, { ca: tls.ca }).finally(() => { process.env.NEXUS_PROXY_TEST_PROGRAM = previous; }); f.endFirst.push(child.close);
  const control = controlClient(f, child), routeToken = "ee".repeat(32), bindingId = "ef".repeat(16);
  await control.send("health", {}, { instanceId: null });
  await control.send("launch", { binding: { bindingId, agentId: "a", sessionId: "s", runtimeId: "r", incarnation: 1, launchGeneration: 1, harness: "claude" }, routeToken,
    protocol: "anthropic.messages", routeSuffix: "claude", nativeInstanceDigest: null, ownershipRevision: 1, leaseExpiresAtMs: Date.now() + 60_000 });
  await control.send("renew", { bindingId, ownershipRevision: 1, nativeInstanceDigest: "aa".repeat(32), leaseExpiresAtMs: Date.now() + 60_000 });
  const outgoing = request({ host: "127.0.0.1", port: f.modelPort, method: "POST", path: `/a/${routeToken}/claude/v1/messages`, agent: false, headers: { "content-length": 2 } }); outgoing.on("error", () => {}); outgoing.end("{}");
  const { payload } = await control.send("witness.next", { bindingId, afterWitnessId: null, waitMs: 2_000 });
  await control.send("witness.ack", { bindingId, ownershipRevision: 1, witnessId: payload.witness.witnessId });
  await pause(300); outgoing.destroy(); return child;
}

test("the added delay", { skip: skip || !process.env.NEXUS_PROXY_MEASURE && "only when NEXUS_PROXY_MEASURE is set" }, async t => {
  const at = (list, part) => list.toSorted((a, b) => a - b)[Math.floor(list.length * part)], show = list => `${at(list, 0.5).toFixed(2)} ms (95 %: ${at(list, 0.95).toFixed(2)})`;
  const body = Buffer.from(turn("z".repeat(200_000)));
  for (const version of ["direct", "javascript", "program", "javascript", "program", "direct"]) {
    const w = await world(t, version === "direct" ? "program" : version); await w.use();
    const firsts = [], gaps = []; let written = [];
    w.provider = async (req, res) => {
      res.writeHead(200, stream); written = [performance.now()]; res.write("data: 00\n\n");
      if (req.url.includes("slow")) for (let i = 1; i < 200; i++) { await pause(3); written[i] = performance.now(); res.write(`data: ${String(i).padStart(2, "0")}\n\n`); }
      res.end();
    };
    const agent = version === "direct" ? new Agent({ keepAlive: true, ca: await import("node:fs").then(fs => fs.readFileSync(w.tls.ca)) }) : new (await import("node:http")).Agent({ keepAlive: true });
    const send = onPiece => version !== "direct" ? w.send(body, { agent, address: `claude/v1/messages${onPiece ? "?slow" : ""}`, onPiece }) : new Promise((resolve, reject) => {
      const answer = {}, outgoing = httpsRequest({ host: "127.0.0.1", port: w.upstreamPort, method: "POST", agent, path: onPiece ? "/v1/messages?slow" : "/v1/messages", headers: { "content-length": body.length } }, incoming => {
        incoming.on("data", piece => { answer.first ??= performance.now(); onPiece?.(piece); }); incoming.once("end", () => resolve(answer)); });
      outgoing.once("error", reject); outgoing.end(body);
    });
    for (let i = 0; i < 230; i++) { const begun = performance.now(), answer = await send(); if (i >= 30) firsts.push(answer.first - begun); }
    let count = 0; await send(piece => { const now = performance.now(); for (let i = 0; i < piece.toString().split("data: ").length - 1; i++) gaps.push(now - written[count++]); });
    t.diagnostic(`${version}: first byte ${show(firsts)}, each piece ${show(gaps)}`); agent.destroy();
  }
});
