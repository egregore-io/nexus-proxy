/** The one second try with a new login, after the provider has refused the one of an attached account. */
import assert from "node:assert/strict";
import test from "node:test";
import { VERSIONS, composed, pause, skip, world } from "./two-versions.mjs";

const LARGE = 33 * 1024 * 1024;
const old = { ...composed("acc_1", { "x-api-key": "key-old" }), credentialFingerprint: "f_old" }, renewed = composed("acc_1", { "x-api-key": "key-new" });
const keys = w => w.seen.map(({ headers }) => headers.find(header => /^x-api-key:/i.test(header)).slice(11));
const refuseOld = (req, res) => { res.statusCode = req.headers["x-api-key"] === "key-old" ? 401 : 200; res.end("{}"); };

test("a route that ends while the login is renewed sends nothing more", { skip }, async t => {
  for (const version of VERSIONS) {
    const w = await world(t, version, { decide: () => ({ result: old }) }); await w.use(); w.provider = refuseOld;
    w.decide = async question => { if (!question.forceRefreshAfter401) return { result: old }; await pause(900); return { result: renewed }; };
    await w.renew(600);
    const answer = await w.send("{}"); await pause(100);
    t.diagnostic(`${version}: ${answer.status}, sent with ${keys(w).join(", ")}`);
    if (version === "program") { assert.equal(answer.status, 503); assert.deepEqual(keys(w), ["key-old"]); }
  }
});

test("a first request above 32 MiB is sent again whole with the new login", { skip }, async t => {
  const body = Buffer.alloc(LARGE, "a");
  for (const version of VERSIONS) {
    const w = await world(t, version, { decide: question => ({ result: question.forceRefreshAfter401 ? renewed : old }) }); w.provider = refuseOld;
    const pending = w.send(body); await w.confirm(); const answer = await pending;
    t.diagnostic(`${version}: ${answer.status}, sent with ${keys(w).join(", ")}`);
    assert.equal(answer.status, 200, version); assert.deepEqual(keys(w), ["key-old", "key-new"]); assert.ok(w.seen[1].body.equals(body));
  }
});

test("a later request above 32 MiB is not kept, and the refusal goes to the agent", { skip }, async t => {
  for (const version of VERSIONS) {
    const w = await world(t, version, { decide: question => ({ result: question.forceRefreshAfter401 ? renewed : old }) }); await w.use(); w.provider = refuseOld;
    const answer = await w.send(Buffer.alloc(LARGE, "a"));
    t.diagnostic(`${version}: ${answer.status}, sent with ${keys(w).join(", ")}`);
    if (version === "program") { assert.equal(answer.status, 401); assert.deepEqual(keys(w), ["key-old"]); }
  }
});
