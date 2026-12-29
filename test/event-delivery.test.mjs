/** What the proxy has seen reaches the daemon, also when one of the two stops, crashes or fails in between. */
import assert from "node:assert/strict";
import { existsSync, mkdirSync, readFileSync, rmdirSync } from "node:fs";
import test from "node:test";
import { SILENCE, TAKEN, VERSIONS, pause, skip, until, world } from "./two-versions.mjs";

const turn = words => JSON.stringify({ model: "claude-opus-4-6", stream: true, messages: [{ role: "user", content: words }] });
const usage = (_req, res) => { res.writeHead(200, { "content-type": "application/json" }); res.end(JSON.stringify({ model: "claude-opus-4-6", usage: { input_tokens: 1, output_tokens: 1 } })); };
const refused = code => () => ({ error: { code, message: "no" } }), taken = () => TAKEN;
const ids = events => events.map(event => `${event.kind} ${event.clientMessageId ?? event.traceId}`);
const tags = id => ({ headers: { "x-nexus-client-message-id": id, "x-nexus-trace-id": id } });
const onDisk = w => existsSync(w.queueFile) ? readFileSync(w.queueFile, "utf8").split("\n").filter(Boolean).map(line => JSON.parse(line).event) : [];

/** `javascript` says whether that version manages it too. */
function scene(name, { javascript }, steps) {
  test(name, { skip }, async t => {
    for (const version of VERSIONS) {
      const w = await world(t, version); await w.use(); w.provider = usage;
      try { await steps(w); t.diagnostic(`${version}: as it should be`); }
      catch (error) { if (version === "program" || javascript) throw error; t.diagnostic(`${version}: ${error.message.split("\n")[0]}`); }
      await w.end();
    }
  });
}

scene("a crash while the daemon is away loses nothing", { javascript: true }, async w => {
  w.eventsAway(); await w.send(turn("one"), tags("first")); await until(() => onDisk(w).length === 2, "the first events on disk");
  // By now the proxy waits longer and longer between its tries.
  await pause(1_300); await w.send(turn("two"), tags("second")); await pause(150);
  await w.kill(); w.eventsBack(); await w.startAgain();
  await until(() => w.events.length >= 4, "all events"); await pause(100);
  assert.deepEqual(ids(w.events).sort(), ["input_seen first", "input_seen second", "usage_observed first", "usage_observed second"]);
});

scene("a daemon that fails after it has received an event gets it again", { javascript: false }, async w => {
  let calls = 0; w.event = () => ++calls === 1 ? refused(-32603)() : taken();
  await w.send(turn("one"), tags("first")); await until(() => w.events.length >= 3, "the event a second time", 2_000); await pause(100);
  assert.deepEqual(ids(w.events), ["input_seen first", "input_seen first", "usage_observed first"]); assert.deepEqual(onDisk(w), []);
});

scene("an event without an answer survives a crash", { javascript: false }, async w => {
  w.event = () => SILENCE; await w.send(turn("one"), tags("first")); await until(() => w.events.length, "the event"); await pause(100);
  await w.kill(); w.clear(); w.event = taken; await w.startAgain();
  await until(() => w.events.length >= 2, "both events", 2_000); assert.deepEqual(ids(w.events).sort(), ["input_seen first", "usage_observed first"]);
});

scene("an event the daemon will never take does not hold up the others", { javascript: true }, async w => {
  w.event = event => event.kind === "input_seen" ? refused(-32602)() : taken();
  await w.send(turn("one"), tags("first")); await until(() => w.events.some(event => event.kind === "usage_observed"), "the other event", 1_000);
  await pause(400); assert.deepEqual(ids(w.events), ["input_seen first", "usage_observed first"]); assert.deepEqual(onDisk(w), []);
});

scene("events are written as soon as the disk works again", { javascript: false }, async w => {
  mkdirSync(`${w.queueFile}.tmp`); w.eventsAway();
  await w.send(turn("one"), tags("first")); await pause(450); assert.deepEqual(onDisk(w), []); rmdirSync(`${w.queueFile}.tmp`);
  await until(() => onDisk(w).length === 2, "the events on disk", 2_000);
});

scene("what was seen just before the stop is kept", { javascript: false }, async w => {
  // Reading this request takes longer than answering it.
  const words = [...Array(280_000)].map(() => ({ type: "text", text: "x" }));
  w.eventsAway(); await w.send(JSON.stringify({ model: "claude-opus-4-6", messages: [{ role: "user", content: words }] }), tags("first")); await w.close();
  assert.deepEqual(ids(onDisk(w)).sort(), ["input_seen first", "usage_observed first"]);
});

scene("a stop still hands over what is waiting", { javascript: false }, async w => {
  w.eventsAway(); await w.send(turn("one"), tags("first")); await until(() => onDisk(w).length === 2, "the events on disk");
  await pause(800); w.eventsBack(); w.clear(); await w.close();
  assert.deepEqual(ids(w.events).sort(), ["input_seen first", "usage_observed first"]); assert.deepEqual(onDisk(w), []);
});

test("an event the daemon keeps failing on is given up after eight tries, and says so", { skip }, async t => {
  const w = await world(t, "program"); await w.use(); w.provider = usage;
  w.event = event => event.kind === "input_seen" ? refused(-32603)() : taken();
  await w.send(turn("one"), tags("first")); await until(() => w.events.some(event => event.kind === "usage_observed"), "the other event", 40_000); await pause(100);
  assert.equal(w.events.filter(event => event.kind === "input_seen").length, 8); assert.deepEqual(onDisk(w), []);
  assert.match(w.log(), /proxy\.event\.lost.*"reason":"refused"/);
});

/** Only the program from here on: the other version never looks at the answer. */
const only = (name, steps) => test(name, { skip }, async t => { const w = await world(t, "program"); await w.use(); w.provider = usage; await steps(w, t); });

only("only a yes to this very event counts", async w => {
  const answers = [() => ({ result: { accepted: false } }), () => ({ requestId: "proxy_ev_of_another", ...TAKEN }), () => ({ result: {} }), taken];
  let calls = 0; w.event = event => event.kind === "input_seen" ? answers[Math.min(calls++, 3)]() : taken();
  await w.send(turn("one"), tags("first")); await until(() => w.events.some(event => event.kind === "usage_observed"), "the other event", 10_000);
  assert.equal(calls, 4); assert.deepEqual(onDisk(w), []);
});

only("each event has tries of its own", async w => {
  let second = 0;
  w.event = event => event.kind === "usage_observed" ? refused(-32603)() : event.clientMessageId === "second" && ++second < 3 ? refused(-32603)() : taken();
  await w.send(turn("one"), tags("first")); const tries = () => w.events.filter(event => event.kind === "usage_observed").length;
  await until(() => tries() === 7, "seven tries", 30_000);
  // This one overtakes the one that is about to be given up.
  await w.send(turn("two"), tags("second")); await until(() => second === 3, "the third try of the second event", 25_000);
});

only("what tells that a message arrived outlasts usage, and every loss is written down", async (w, t) => {
  w.eventsAway(); const count = 560, sent = [];
  for (let index = 0; index < count; index++) { sent.push(`m_${index}`); assert.equal((await w.send(turn("x"), tags(`m_${index}`))).status, 200); }
  w.clear(); w.eventsBack(); await until(() => onDisk(w).length === 0, "an empty queue", 30_000);
  const seen = w.events.filter(event => event.kind === "input_seen").map(event => event.clientMessageId);
  assert.deepEqual(seen.sort(), sent.sort());
  const lost = w.log().split("\n").filter(line => line.includes('"proxy.event.lost"')).map(line => JSON.parse(line));
  const usages = new Set(w.events.filter(event => event.kind === "usage_observed").map(event => event.traceId));
  t.diagnostic(`${lost.length} of ${2 * count} events lost, all of them usage`);
  assert.ok(lost.length); assert.ok(lost.every(line => line.kind === "usage_observed" && line.reason === "queue_full"));
  assert.deepEqual(lost.map(line => line.trace_id).sort(), sent.filter(id => !usages.has(id)).sort());
});
