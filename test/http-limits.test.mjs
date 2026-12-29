import assert from "node:assert/strict";
import { createServer } from "node:http";
import { connect } from "node:net";
import test from "node:test";
import { setTimeout as delay } from "node:timers/promises";
import { createControlServer } from "../src/control-http.mjs";
import { installHttpSocketLimits } from "../src/http-limits.mjs";

async function listen(server) {
  await new Promise((resolve, reject) => {
    server.once("error", reject); server.listen(0, "127.0.0.1", resolve);
  });
  return server.address().port;
}
function peer(port) {
  const socket = connect({ host: "127.0.0.1", port });
  const connected = new Promise((resolve, reject) => { socket.once("connect", resolve); socket.once("error", reject); });
  const closed = new Promise(resolve => socket.once("close", resolve));
  // Rejection is observed by connected; a reset after connection has no raw output.
  socket.on("error", () => {});
  return { socket, connected, closed };
}
async function bounded(promise) {
  let timer;
  try {
    return await Promise.race([promise, new Promise((_, reject) => {
      timer = setTimeout(() => reject(new Error("fixture_timeout")), 2000);
    })]);
  } finally { clearTimeout(timer); }
}
async function until(check) {
  for (let index = 0; index < 200 && !check(); index++) await delay(5);
  assert.ok(check(), "fixture condition reached");
}
async function fixture(t, options) {
  let effects = 0;
  const server = createServer((_req, res) => { effects++; res.end("ok"); });
  const limits = installHttpSocketLimits(server, options);
  const live = new Set();
  server.on("connection", socket => {
    live.add(socket); socket.once("close", () => live.delete(socket));
  });
  const port = await listen(server);
  t.after(async () => {
    limits.close(); server.closeAllConnections();
    await new Promise(resolve => server.close(resolve));
  });
  return { port, server, limits, effects: () => effects, live: () => live.size };
}

test("socket limits reject invalid configuration without reflecting it", () => {
  const server = createServer();
  for (const options of [null, 1, "private fixture", [], { maximumSockets: 0 }, { maximumSockets: 4097 },
    { maximumSockets: 1.5 }, { timeoutMs: 0 }, { timeoutMs: 120001 },
    { timeoutMs: NaN }, { maximumSockets: "64" }, { get timeoutMs() { throw new Error("private fixture"); } }]) {
    assert.throws(() => installHttpSocketLimits(server, options),
      error => error instanceof TypeError && error.message === "proxy_protocol_invalid");
  }
  assert.throws(() => installHttpSocketLimits({}, {}),
    error => error.message === "proxy_protocol_invalid");
});

test("idle sockets consume capacity before sending even one header byte", async t => {
  const { port, effects, live } = await fixture(t, { maximumSockets: 1, timeoutMs: 1000 });
  const idle = peer(port); await idle.connected;
  const excess = peer(port); await excess.connected; await bounded(excess.closed);
  assert.equal(idle.socket.destroyed, false);
  assert.equal(effects(), 0);
  idle.socket.destroy(); await idle.closed; await until(() => live() === 0);
  const replacement = peer(port); await replacement.connected; await delay(20);
  assert.equal(replacement.socket.destroyed, false);
  assert.equal(effects(), 0);
  replacement.socket.destroy(); await replacement.closed;
});

test("pre-header deadlines close idle sockets and release their capacity", async t => {
  const { port, effects, live } = await fixture(t, { maximumSockets: 1, timeoutMs: 40 });
  const idle = peer(port); await idle.connected; await bounded(idle.closed); await until(() => live() === 0);
  const replacement = peer(port); await replacement.connected;
  assert.equal(replacement.socket.destroyed, false);
  await bounded(replacement.closed);
  assert.equal(effects(), 0);
});

test("partial-header activity cannot extend the first-header deadline", async t => {
  const { port, effects } = await fixture(t, { maximumSockets: 1, timeoutMs: 80 });
  const partial = peer(port); await partial.connected;
  partial.socket.write("POST /nexus/v1/health HTTP/1.1\r\nX-Slow: ");
  const interval = setInterval(() => { if (!partial.socket.destroyed) partial.socket.write("a"); }, 10);
  try { await bounded(partial.closed); }
  finally { clearInterval(interval); }
  assert.equal(effects(), 0);
});

test("complete request headers release only the deadline, while active streams still consume capacity", async t => {
  let effects = 0;
  const server = createServer((_req, res) => {
    effects++; res.writeHead(200, { "content-type": "text/event-stream" }); res.flushHeaders();
  });
  const limits = installHttpSocketLimits(server, { maximumSockets: 1, timeoutMs: 40 });
  const port = await listen(server);
  t.after(async () => {
    limits.close(); server.closeAllConnections();
    await new Promise(resolve => server.close(resolve));
  });
  const stream = peer(port); await stream.connected;
  // Consume response headers so remote FIN/close is observable by this net
  // fixture instead of being held behind an intentionally paused readable.
  stream.socket.resume();
  stream.socket.write("GET /events HTTP/1.1\r\nHost: localhost\r\n\r\n");
  await until(() => effects === 1);
  await delay(100);
  assert.equal(stream.socket.destroyed, false);
  const excess = peer(port); await excess.connected; await bounded(excess.closed);
  assert.equal(effects, 1);
  limits.close(); await bounded(stream.closed);
});

test("closing destroys all owned sockets and permanently refuses new ones", async t => {
  const { port, limits, effects } = await fixture(t, { maximumSockets: 2, timeoutMs: 1000 });
  const idle = peer(port), partial = peer(port);
  await Promise.all([idle.connected, partial.connected]);
  partial.socket.write("POST / HTTP/1.1\r\n");
  limits.close(); limits.close();
  await bounded(Promise.all([idle.closed, partial.closed]));
  const later = peer(port); await later.connected; await bounded(later.closed);
  assert.equal(effects(), 0);
});

test("control close destroys pre-header peers before draining without state effects", async t => {
  let effects = 0;
  const state = { readEpoch: () => 0, assertOpen() {}, validateAcknowledgement() {},
    async execute() { effects++; throw new Error("fixture must not execute"); } };
  const server = createControlServer({ grantId: "ab".repeat(16), manifestDigest: "cd".repeat(32),
    instanceId: "ef".repeat(16), key: Buffer.alloc(32, 0x11), state, maximumSockets: 1,
    requestTimeoutMs: 1000 });
  const port = await listen(server);
  t.after(async () => {
    await server.closeControl(); server.closeAllConnections();
    await new Promise(resolve => server.close(resolve));
  });
  const idle = peer(port); await idle.connected;
  const excess = peer(port); await excess.connected; await bounded(excess.closed);
  await bounded(server.closeControl());
  await bounded(idle.closed);
  const later = peer(port); await later.connected; await bounded(later.closed);
  assert.equal(effects, 0);
});
