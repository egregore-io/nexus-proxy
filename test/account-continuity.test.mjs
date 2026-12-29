/**
 * An agent with an account never falls back to the login of this computer
 * because somebody is silent, forgetful or late, and gets its own login back
 * once the account is really taken away. The daemon's answers have the shape
 * Nexus gives them.
 */
import assert from "node:assert/strict";
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";
import { dispatchRpcRequest } from "./plugin-calls.mjs";
import { GONE, SILENCE, UNKNOWN_METHOD, VERSIONS, chained, composed, pause, skip, until, world } from "./two-versions.mjs";

const LOGIN = { Authorization: "Bearer of-the-account" }, attached = { result: composed("acc_live", LOGIN) }, unattached = { result: composed() };
const failing = { error: { code: -32603, message: "fail-closed plugin 'accounts' on 'proxy.request': timed out" } };
const onRecord = accountId => ({ result: { bindings: accountId ? [{ agentId: "a_1", harness: "claude", accountId, status: "active" }] : [] } });
const logins = w => w.seen.map(({ headers }) => headers.find(header => /^authorization:/i.test(header)).replace(/^[^:]+: Bearer /, ""));
const OWN = "of-the-agent", ACCOUNT = "of-the-account";

/** Runs `steps` against both versions. The JavaScript one is only recorded: it differs on purpose. */
function scene(name, options, steps) {
  test(name, { skip }, async t => {
    for (const version of VERSIONS) {
      const w = await world(t, version, options), check = version === "program" ? assert : null;
      const send = async (status, sent, what) => {
        w.seen.length = 0; const answer = await w.send("{}");
        t.diagnostic(`${version}, ${what}: ${answer.status}, sent with ${logins(w).join(", ") || "nothing"}`);
        check?.equal(answer.status, status, what); check?.deepEqual(logins(w), sent, what);
      };
      await w.use(); w.provider = (_req, res) => res.end("{}");
      await steps({ w, send, check });
      await w.end();
    }
  });
}

scene("the proxy has started again since an account was attached to a running agent", { decide: () => attached }, async ({ w, send }) => {
  await send(200, [ACCOUNT], "attached");
  w.decide = () => failing; await w.close(); await w.startAgain();
  await send(504, [], "after the start, plugins fail");
  w.decide = () => SILENCE; w.daemonAway();
  await send(503, [], "after the start, no daemon");
  w.daemonBack(); w.decide = () => attached;
  await send(200, [ACCOUNT], "plugins work again");
});

scene("one request learns of the account while another waits in vain", { decide: () => unattached }, async ({ w, check }) => {
  let asked = 0;
  w.decide = async () => { if (asked++) return attached; await pause(400); return failing; };
  const late = w.send("{}"); await pause(100); const first = await w.send("{}");
  check?.equal(first.status, 200); check?.equal((await late).status, 504); check?.deepEqual(logins(w), [ACCOUNT]);
  await late;
});

for (const known of [false, true]) {
  scene(`a no that comes late does not undo a newer yes, ${known ? "account known before" : "account new"}`, { decide: () => known ? attached : unattached }, async ({ w, check }) => {
    let asked = 0;
    w.decide = () => asked++ ? attached : unattached; w.binding = async () => { await pause(400); return onRecord(null); };
    const late = w.send("{}"); await pause(150); const first = await w.send("{}");
    check?.equal(first.status, 200); check?.equal((await late).status, 200); check?.deepEqual(logins(w), [ACCOUNT, ACCOUNT]); await late;
    w.seen.length = 0; w.decide = () => failing; const after = await w.send("{}"); check?.equal(after.status, 504, "the account is still known"); check?.deepEqual(logins(w), []);
  });
}

scene("a route that ends while Nexus is asked", { decide: () => unattached }, async ({ w, check }) => {
  w.binding = async () => { await pause(900); return onRecord(null); }; await w.renew(500);
  const answer = await w.send("{}"); check?.equal(answer.status, 503); check?.deepEqual(logins(w), []);
});

scene("an account was attached and no request has gone out since", { decide: () => unattached }, async ({ w, send, check }) => {
  w.decide = () => failing;
  w.binding = () => onRecord("acc_live"); await send(504, [], "Nexus has an account on record");
  check?.deepEqual(w.records, [{ agentId: "a_1", harness: "claude" }]);
  // From here on Nexus has just said that there is none, and then no longer
  // says it. It is there and answers, so its earlier word does not count.
  const from = async (decide, binding, status, what) => {
    w.decide = () => unattached; w.binding = () => onRecord(null); await send(200, [OWN], `${what}: before`);
    w.decide = decide; w.binding = binding; await send(status, [], what);
  };
  for (const [plugins, decide] of [["plugins fail", () => failing], ["an empty permission", () => unattached], ["no such question about plugins", () => UNKNOWN_METHOD]]) {
    const late = plugins === "plugins fail";
    await from(decide, () => UNKNOWN_METHOD, late ? 504 : 503, `${plugins}, Nexus does not know the question`);
    await from(decide, () => failing, 504, `${plugins}, Nexus fails as well`);
    await from(decide, () => ({ result: {} }), late ? 504 : 503, `${plugins}, Nexus answers without saying it`);
    await from(decide, () => ({ requestId: "of_another_question", ...onRecord(null) }), late ? 504 : 503, `${plugins}, the answer belongs to another question`);
    await from(decide, () => onRecord("acc_live"), { "plugins fail": 504, "an empty permission": 403 }[plugins] ?? 503, `${plugins}, Nexus has an account on record`);
  }
});

scene("an account is taken away from a running agent", { decide: () => attached }, async ({ w, send }) => {
  w.decide = () => unattached;
  w.binding = () => onRecord("acc_live"); await send(403, [], "Nexus still has it on record");
  w.binding = () => ({ error: { code: -32603, message: "database is locked" } }); await send(403, [], "Nexus cannot say");
  w.binding = () => UNKNOWN_METHOD; await send(403, [], "an older Nexus does not say");
  w.binding = () => onRecord(null); await send(200, [OWN], "Nexus has none on record");
  w.decide = () => failing; await send(200, [OWN], "plugins fail later");
  await w.close(); await w.startAgain(); await send(200, [OWN], "and after a new start");
});

scene("an account is taken away while a person has set an address for the agent", { decide: () => attached }, async ({ w, send, check }) => {
  w.decide = () => ({ result: chained(unattached.result, { allow: true, upstreamOverride: `https://127.0.0.1:${w.upstreamPort}/own` }) });
  w.binding = () => onRecord(null); await send(200, [OWN], "Nexus has none on record"); check?.equal(w.seen[0].line, "POST /own/v1/messages?beta=true");
});

scene("an agent started with an account keeps to it", { account: "acc_live", decide: () => attached }, async ({ w, send, check }) => {
  w.decide = () => unattached; w.binding = () => onRecord(null); await send(403, [], "the account is gone");
  check?.deepEqual(w.records, [], "its start says it all");
});

/** Every way in which Nexus can be away. */
const AWAY = {
  "its address is gone": w => w.daemonAway(),
  "nobody listens at its address": w => { w.daemonAway(); writeFileSync(join(w.directory, "daemon-ipc-endpoint.json"), JSON.stringify({ version: 1, path: join(w.directory, "nobody.sock"), token: "old" }), { mode: 0o600 }); },
  "its address is only half written": w => { w.daemonAway(); writeFileSync(join(w.directory, "daemon-ipc-endpoint.json"), '{"version":1,"pa', { mode: 0o600 }); },
  "it ends while it is asked": w => { w.decide = w.binding = () => GONE; },
};

for (const [how, leave] of Object.entries(AWAY)) test(`an agent without an account works on while Nexus is away: ${how}`, { skip }, async t => {
  const sent = [], body = '{"model":"claude-opus-4-6","custom":{"keep": true},  "messages":[{"role":"user","content":"untouched 🚀"}]}';
  for (const version of VERSIONS) {
    const w = await world(t, version, { decide: () => unattached }); await w.use(); w.provider = (_req, res) => { res.writeHead(200, { "x-vendor": "kept" }); res.end('{"ok": true}'); };
    leave(w); const answers = [await w.send(body), await w.send(body)];
    // A new start of the proxy forgets nothing.
    await w.close(); await w.startAgain(); answers.push(await w.send(body));
    for (const answer of answers) { assert.equal(answer.status, 200, version); assert.equal(answer.body.toString(), '{"ok": true}'); }
    assert.deepEqual(logins(w), [OWN, OWN, OWN]); assert.ok(w.seen.every(request => request.body.toString() === body));
    sent.push(w.seen.map(({ line, headers, body }) => [line, headers, body.toString()]));
    if (version === "program") {
      assert.match(w.log(), /"proxy.permit.passthrough_on_error".*"reason":"no_account_confirmed_before"/);
      // It is asked again as soon as it is back.
      w.decide = () => attached; w.binding = () => onRecord("acc_live"); w.daemonBack(); w.seen.length = 0;
      assert.equal((await w.send(body)).status, 200); assert.deepEqual(logins(w), [ACCOUNT]);
    }
    await w.end();
  }
  assert.deepEqual(sent[1], sent[0], "the same bytes as from the other version");
});

test("a Nexus that hangs is waited for once, not twice", { skip }, async t => {
  const w = await world(t, "program", { decide: () => unattached }); await w.use(); w.provider = (_req, res) => res.end("{}");
  w.decide = w.binding = () => SILENCE; const begun = performance.now();
  assert.equal((await w.send("{}")).status, 200); assert.deepEqual(logins(w), [OWN]);
  const took = performance.now() - begun; t.diagnostic(`${(took / 1_000).toFixed(1)} s`); assert.ok(took < 19_000);
});

test("a route nobody has said anything about yet is refused while Nexus is away", { skip }, async t => {
  const w = await world(t, "program", { decide: () => unattached }); w.provider = (_req, res) => res.end("{}"); w.daemonAway();
  const pending = w.send("{}"); await w.confirm();
  assert.equal((await pending).status, 503); assert.deepEqual(logins(w), []); assert.match(w.log(), /"reason":"account_unconfirmed"/);
});

scene("an account that was attached ends the earlier no", { decide: () => unattached }, async ({ w, send }) => {
  await send(200, [OWN], "no account");
  w.decide = () => attached; await send(200, [ACCOUNT], "attached, seen by a request");
  w.daemonAway(); await send(503, [], "Nexus is away"); w.daemonBack();
  w.decide = () => unattached; await send(200, [OWN], "taken away again");
  w.daemonAway(); await send(200, [OWN], "Nexus is away again"); w.daemonBack();
  w.decide = () => failing; w.binding = () => onRecord("acc_live"); await send(504, [], "attached, seen only on the record of Nexus");
  w.daemonAway(); await send(503, [], "Nexus is away once more");
});

/** It may be the one the accounts plugin takes for everybody. Nexus has none of those on record. */
scene("a known account counts until the plugins work and name nobody", { decide: () => attached }, async ({ w, send }) => {
  w.binding = () => onRecord(null); w.decide = () => failing; await send(504, [], "plugins fail, Nexus has none on record");
  w.decide = () => unattached; await send(200, [OWN], "plugins work and name nobody");
});

scene("plugins fail for an agent without an account", { decide: () => unattached }, async ({ w, send }) => {
  w.decide = () => failing; await send(200, [OWN], "Nexus has none on record");
});

scene("a Nexus that answers with an error is not away", { decide: () => unattached }, async ({ w, send }) => {
  w.decide = () => failing; w.binding = () => ({ error: { code: -32603, message: "database is locked" } }); await send(504, [], "it cannot say");
});

/** What the program cannot know: Nexus tells it nothing about attaching. */
scene("known gap: attached after the last request, and Nexus gone right then", { decide: () => unattached }, async ({ w, send }) => {
  w.decide = () => attached; w.binding = () => onRecord("acc_live"); w.daemonAway(); await send(200, [OWN], "the earlier no still holds");
});

/** What the proxy's own plugin answers to a question of the program. `row` is its stored route. */
const route = async (row, question, client = {}) => (await dispatchRpcRequest({ id: 1, method: "proxy.route_request", params: question },
  { query: async () => ({ rows: row ? [row] : [] }), execute: async () => ({}), ...client })).result;

test("the account of a request is the one whose login it carries", { skip }, async t => {
  const usage = (_req, res) => { res.writeHead(200, { "content-type": "application/json" }); res.end(JSON.stringify({ model: "claude", usage: { input_tokens: 1, output_tokens: 1 } })); };
  const old = ["acc_other", null, "active"];
  // The whole way: accounts plugin, proxy plugin, Nexus, proxy. The person
  // switches to another account after the accounts plugin has answered.
  let now = "acc_live";
  const w = await world(t, "program", { decide: async question => {
    const first = composed(now, LOGIN); now = "acc_other";
    return { result: chained(first, await route(old, question, { accountOnRecord: () => now })) };
  } });
  await w.use(); w.clear(); w.provider = usage; now = "acc_live";
  assert.equal((await w.send("{}")).status, 200); await until(() => w.events.some(event => event.kind === "usage_observed"), "the usage");
  assert.deepEqual(logins(w), [ACCOUNT]); assert.equal(w.events.find(event => event.kind === "usage_observed").accountRef, "acc_live");
  // Alone, the stored route names nobody; the address in it still counts.
  assert.equal((await route(old, w.questions[0])).accountRef, undefined);
  assert.equal((await route(["acc_other", "https://models.example.test", "active"], w.questions[0])).upstreamOverride, "https://models.example.test");
});
