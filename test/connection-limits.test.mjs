/** What the proxy lets through, and how it notices that an agent has gone. */
import assert from "node:assert/strict";
import { once } from "node:events";
import { connect, createServer } from "node:net";
import test from "node:test";
import { VERSIONS, pause, skip, until, world } from "./two-versions.mjs";

const many = (count, length) => Object.fromEntries(Array.from({ length: count }, (_, index) => [`x-many-${index}`, String(index).padStart(length, "0")]));
const arrived = headers => headers.filter(header => /^x-many-/.test(header));

/** The other version ends at 16 KiB. Node, which plays both ends here, keeps no more than about 1,000. */
for (const [count, length, versions] of [[101, 1, VERSIONS], [500, 1, VERSIONS], [900, 40, ["program"]]]) {
  test(`${count} headers with ${length} characters each pass in both directions`, { skip }, async t => {
    const headers = many(count, length), expected = Object.entries(headers).map(([name, value]) => `${name}: ${value}`);
    for (const version of versions) {
      const w = await world(t, version); await w.use();
      w.provider = (_req, res) => { res.writeHead(200, headers); res.end("done"); };
      const answer = await w.send("{}", { headers });
      assert.equal(answer.status, 200, version); assert.equal(answer.body.toString(), "done");
      assert.deepEqual(arrived(w.seen[0].headers), expected, `${version}: request`); assert.deepEqual(arrived(answer.headers), expected, `${version}: answer`);
    }
  });
}

/**
 * An agent that breaks a request off closes its connection. The computer then
 * sends the same sign as for "I have nothing more to send, but I listen": the
 * two cannot be told apart until something is sent. A request nobody waits for
 * would go on at the provider, and be paid for. So the sign ends the request.
 */
test("leaving and only listening look the same from this side", async t => {
  const signs = [];
  const server = createServer({ allowHalfOpen: true }, socket => {
    const seen = []; signs.push(seen); t.after(() => socket.destroy());
    socket.on("data", () => {}); for (const sign of ["end", "error", "close"]) socket.on(sign, () => seen.push(sign));
  });
  server.listen(0, "127.0.0.1"); await once(server, "listening"); t.after(() => server.close());
  for (const leave of [socket => socket.destroy(), socket => socket.end()]) {
    const socket = connect({ port: server.address().port, host: "127.0.0.1", allowHalfOpen: true }); await once(socket, "connect");
    t.after(() => socket.destroy()); socket.write("POST / HTTP/1.1\r\n\r\n"); await pause(50); leave(socket);
  }
  await pause(300); assert.deepEqual(signs, [["end"], ["end"]]);
});

for (const [how, leave] of [["closes its connection", socket => socket.destroy()], ["closes only its sending side", socket => socket.end()]]) {
  test(`the request at the provider ends when the agent ${how} before the answer`, { skip }, async t => {
    for (const version of VERSIONS) {
      const w = await world(t, version); await w.use(); w.provider = () => {};
      const socket = connect({ port: w.port, host: "127.0.0.1", allowHalfOpen: true }); socket.on("error", () => {}); t.after(() => socket.destroy()); await once(socket, "connect");
      socket.write(`POST /a/${w.token}/claude/v1/messages HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\n\r\n{}`);
      await until(() => w.seen[0]?.body, "the request"); const left = performance.now(); leave(socket);
      await until(() => w.closed, `${version}: the end at the provider`, 1_000);
      t.diagnostic(`${version}: after ${(performance.now() - left).toFixed(1)} ms`); assert.equal(w.seen.length, 1);
    }
  });
}

test("a connection to the provider that nobody uses is closed before the provider would do it", { skip }, async t => {
  await Promise.all(VERSIONS.map(async version => {
    const w = await world(t, version); await w.use(); w.provider = (_req, res) => res.end("{}"); let closed = 0;
    w.upstream.keepAliveTimeout = 0;
    await w.send("{}"); const idle = performance.now(); w.connections.at(-1).once("close", () => { closed = performance.now() - idle; });
    await until(() => closed, `${version}: the end of the connection`, 40_000);
    t.diagnostic(`${version}: after ${(closed / 1_000).toFixed(1)} s`); assert.ok(closed > 15_000 && closed < 30_000, version);
    // The next request finds a fresh one.
    assert.equal((await w.send("{}")).status, 200);
  }));
});
