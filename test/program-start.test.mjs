/** Starting and stopping, for either version, from outside. */
import assert from "node:assert/strict";
import { once } from "node:events";
import { createServer } from "node:http";
import test from "node:test";
import { controlClient, proxyChild } from "./process-control-fixture.mjs";
import { processFixture } from "./process-fixture.mjs";

const refused = port => assert.rejects(fetch(`http://127.0.0.1:${port}/`, { signal: AbortSignal.timeout(1_000) }));

test("a second start fails and leaves the first one its routes and its ports", async t => {
  const f = await processFixture(t), first = await proxyChild(f), control = controlClient(f, first);
  assert.equal((await control.send("health", {})).payload.instanceId, first.instanceId);
  const unknown = await fetch(`http://127.0.0.1:${f.modelPort}/a/${"aa".repeat(32)}/claude/v1/messages`, { method: "POST", body: "{}" });
  assert.notEqual(unknown.status, 200); assert.ok(!(await unknown.text()).includes("aa".repeat(32)));
  await assert.rejects(proxyChild(f));
  assert.equal((await control.send("health", {})).status, 200);
  await first.close(); await refused(f.controlPort); await refused(f.modelPort);
});

test("a control port in use closes only the new model listener", async t => {
  const f = await processFixture(t), foreign = createServer((_req, res) => res.end("foreign"));
  foreign.listen(f.controlPort, "127.0.0.1"); await once(foreign, "listening");
  t.after(() => new Promise(resolve => { foreign.closeAllConnections(); foreign.close(resolve); }));
  await assert.rejects(proxyChild(f));
  assert.equal(await (await fetch(`http://127.0.0.1:${f.controlPort}/`)).text(), "foreign"); await refused(f.modelPort);
});
