/** Messages of the daemon and of plugins may quote anything. They never reach a log or an output of the proxy. */
import assert from "node:assert/strict";
import test from "node:test";
import { workerTranscript } from "./plugin-calls.mjs";
import { VERSIONS, composed, pause, skip, until, world } from "./two-versions.mjs";

const SECRET = "sk-quoted-by-a-plugin", failure = code => ({ error: { code, message: `could not use Bearer ${SECRET}` } });
const account = { result: composed("acc_1", { "x-api-key": "key-old" }) };
const CASES = {
  "for an attached account": { options: { account: "acc_1", decide: () => account }, during: w => { w.decide = () => failure(-32603); }, reason: "attached_account_unavailable" },
  "for an agent without one": { during: w => { w.decide = () => failure(-32603); }, reason: "permit_evaluator_error_unattached" },
  "while a login is renewed": { options: { account: "acc_1", decide: () => account }, reason: "attached_account_refresh_failed",
    during: w => { w.decide = question => question.forceRefreshAfter401 ? failure(-32000) : account; w.provider = (_req, res) => { res.statusCode = 401; res.end("{}"); }; } },
  "for an event it cannot take now": { during: w => { w.event = () => failure(-32603); }, reason: "delivery.proxy.ipc_error" },
  "for an event it never takes": { during: w => { w.event = () => failure(-32602); }, reason: "proxy.event.lost" },
};

for (const [name, { options, during, reason }] of Object.entries(CASES)) test(`an error of the daemon ${name}`, { skip }, async t => {
  for (const version of VERSIONS) {
    const w = await world(t, version, options); await w.use(); w.provider = (_req, res) => res.end("{}"); during(w);
    const answer = await w.send("{}"); await pause(200);
    if (version === "program") await until(() => w.log().includes(reason), reason);
    await w.end();
    const written = w.log() + w.output() + (answer.body ?? ""), quoted = written.includes(SECRET);
    t.diagnostic(`${version}: ${quoted ? "quotes the message" : "does not quote the message"}`);
    if (version === "program") { assert.ok(!quoted); assert.match(w.log(), /-32\d{3}/, "the number of the error helps"); }
  }
});

test("an error of the database in the plugin's own output", { skip }, async () => {
  const fails = async () => { throw new Error(`could not use Bearer ${SECRET}`); };
  const rows = async () => ({ rows: [] });
  for (const client of [{ query: fails, execute: fails }, { query: rows, execute: fails }]) {
    const written = await workerTranscript({ id: 1, method: "proxy.route_request", params: { agentId: "a_1", harness: "claude" } }, client);
    assert.match(written, /permit_audit.failed|plugin.rpc.error/); assert.ok(!written.includes(SECRET), written);
  }
});

test("what goes wrong at the provider names neither a login nor a place", { skip }, async t => {
  for (const version of VERSIONS) {
    const w = await world(t, version); await w.use(); w.provider = (_req, res) => res.socket.destroy();
    const answer = await w.send(JSON.stringify({ messages: [{ role: "user", content: "private words" }] })); await pause(200); await w.end();
    assert.equal(answer.status, 503); assert.deepEqual(JSON.parse(answer.body), { error: { code: "proxy_unavailable" } });
    const written = w.log() + w.output() + JSON.stringify(w.events);
    for (const secret of ["of-the-agent", "agent-key", "private words", w.token, `127.0.0.1:${w.upstreamPort}`]) assert.ok(!written.includes(secret), `${version}: ${secret}`);
  }
});
