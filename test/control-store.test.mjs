import test from "node:test";
import assert from "node:assert/strict";
import {
  chmodSync, copyFileSync, linkSync, lstatSync, mkdirSync, mkdtempSync,
  readFileSync, realpathSync, renameSync, rmSync, symlinkSync, writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import { DatabaseSync } from "node:sqlite";
import { openControlStore } from "../src/control-store.mjs";
import { ProxyControlError } from "../src/control-auth.mjs";

const grantId = "1".repeat(32), manifestDigest = "2".repeat(64), instanceId = "3".repeat(32);
const bindingId = "4".repeat(32), nativeInstanceDigest = "5".repeat(64);
const token = "6".repeat(64);
const tokenDigest = createHash("sha256").update(token).digest("hex");
const witnessId = "7".repeat(32);
const storeURL = new URL("../src/control-store.mjs", import.meta.url).href;
const code = expected => error => error instanceof ProxyControlError && error.code === expected;

function bindingRecord(overrides = {}) {
  const id = overrides.bindingId ?? bindingId;
  return {
    bindingId: id, tokenDigest,
    binding: { bindingId: id, agentId: "agent:one", sessionId: "session:one", runtimeId: "runtime:one",
      incarnation: 1, launchGeneration: 1, harness: "codex" },
    nativeInstanceDigest: null, ownershipRevision: 1, firstRequestWitnessId: null,
    coreEpoch: 1, retired: false, ...overrides,
  };
}

function fixture(t, defaults = {}, parent = realpathSync(tmpdir())) {
  const directory = mkdtempSync(join(parent, "nexus-control-store-"));
  chmodSync(directory, 0o700);
  const stores = [];
  t.after(() => {
    for (const store of stores.reverse()) try { store.close(); } catch { /* A refused handle still closes. */ }
    rmSync(directory, { recursive: true, force: true });
  });
  return {
    directory,
    filename: join(directory, "control.sqlite3"),
    open(overrides = {}) {
      const store = openControlStore({ directory, grantId, manifestDigest, instanceId, ...defaults, ...overrides });
      stores.push(store);
      return store;
    },
  };
}

test("SQLite persists epoch, native proof and terminal tombstones across reopen", t => {
  const env = fixture(t), store = env.open();
  assert.equal(store.readEpoch(), 0);
  assert.equal(store.readBinding(bindingId), null);
  assert.equal(store.run(1, tx => { tx.put(bindingRecord()); return "committed"; }), "committed");
  const retired = bindingRecord({ nativeInstanceDigest, firstRequestWitnessId: witnessId,
    ownershipRevision: 2, coreEpoch: 9, retired: true });
  store.run(9, tx => tx.put(retired));
  store.close();
  const reopened = env.open({ instanceId: "8".repeat(32) });
  assert.equal(reopened.readEpoch(), 9);
  assert.deepEqual(reopened.readBinding(bindingId), retired);
  assert.throws(() => reopened.run(8, () => assert.fail("stale callback ran")), code("proxy_epoch_stale"));
  assert.throws(() => reopened.run(9, tx => tx.put({ ...retired, retired: false })), code("proxy_binding_conflict"));
  assert.equal(reopened.readBinding(bindingId).retired, true);
  assert.equal(lstatSync(env.filename).mode & 0o777, 0o600);
});

test("higher epochs remain durable after business refusal; no callback replay", t => {
  const env = fixture(t), store = env.open();
  let calls = 0;
  assert.throws(() => store.run(12, tx => {
    calls++;
    tx.put(bindingRecord({ coreEpoch: 12 }));
    throw new ProxyControlError("proxy_binding_conflict");
  }), code("proxy_binding_conflict"));
  assert.equal(calls, 1);
  assert.equal(store.readEpoch(), 12);
  assert.equal(store.readBinding(bindingId), null);
  assert.throws(() => store.run(11, () => calls++), code("proxy_epoch_stale"));
  assert.equal(calls, 1);
  store.close();
  const reopened = env.open();
  assert.equal(reopened.readEpoch(), 12);
  assert.equal(reopened.readBinding(bindingId), null);
});

test("callback exceptions roll back all writes and expose only closed refusal codes", t => {
  const env = fixture(t), store = env.open();
  assert.throws(() => store.run(2, tx => {
    tx.put(bindingRecord({ coreEpoch: 2 }));
    throw new Error("private exception text");
  }), code("proxy_unavailable"));
  assert.equal(store.readEpoch(), 2);
  assert.equal(store.readBinding(bindingId), null);
  assert.equal(store.run(2, tx => { tx.put(bindingRecord({ coreEpoch: 2 })); return 42; }), 42);
});

test("synchronous callbacks only, transaction capabilities expire after return", t => {
  const env = fixture(t), store = env.open();
  assert.throws(() => store.run(1, async tx => { tx.put(bindingRecord()); }), code("proxy_protocol_invalid"));
  assert.equal(store.readEpoch(), 1);
  assert.equal(store.readBinding(bindingId), null);
  assert.throws(() => store.run(2, () => ({ then() {} })), code("proxy_protocol_invalid"));
  let escaped;
  store.run(2, tx => { escaped = tx; });
  assert.throws(() => escaped.get(bindingId), code("proxy_unavailable"));
  assert.throws(() => escaped.put(bindingRecord({ coreEpoch: 2 })), code("proxy_unavailable"));
  assert.equal(store.readBinding(bindingId), null);
});

test("a caught tx refusal still aborts all writes", t => {
  const env = fixture(t), store = env.open({ maximumBindings: 1 });
  assert.throws(() => store.run(1, tx => {
    tx.put(bindingRecord());
    try { tx.put(bindingRecord({ bindingId: "a".repeat(32), tokenDigest: "b".repeat(64) })); }
    catch { /* The caller cannot salvage an incomplete transaction. */ }
  }), code("proxy_capacity"));
  assert.equal(store.readBinding(bindingId), null);
});

test("every new open fences old owners, including a repeated public instance ID", t => {
  const env = fixture(t), first = env.open();
  first.run(3, tx => tx.put(bindingRecord({ coreEpoch: 3 })));
  const second = env.open();
  assert.equal(second.readEpoch(), 3);
  for (const operation of [() => first.readEpoch(), () => first.readBinding(bindingId),
    () => first.assertCurrent(), () => first.run(4, () => assert.fail("old owner callback ran"))]) {
    assert.throws(operation, code("proxy_instance_changed"));
  }
  second.run(4, tx => tx.put(bindingRecord({ coreEpoch: 4, ownershipRevision: 2 })));
  first.close();
  assert.equal(second.readEpoch(), 4);
  second.assertCurrent();
});

test("a separate process claims the durable owner and fences a still-open process", t => {
  const env = fixture(t), store = env.open();
  store.run(4, () => {});
  const child = spawnSync(process.execPath, ["--input-type=module", "-e", `
    import { openControlStore } from ${JSON.stringify(storeURL)};
    const store = openControlStore(JSON.parse(process.argv[1]));
    store.run(5, () => {});
    process.stdout.write(String(store.readEpoch()));
    store.close();
  `, JSON.stringify({ directory: env.directory, grantId, manifestDigest, instanceId: "9".repeat(32) })],
  { encoding: "utf8", timeout: 10_000 });
  assert.equal(child.status, 0, child.stderr);
  assert.equal(child.stdout, "5");
  assert.throws(() => store.readEpoch(), code("proxy_instance_changed"));
  assert.equal(env.open().readEpoch(), 5);
});

test("an open under a different grant or manifest refuses without stealing ownership", t => {
  const env = fixture(t), store = env.open();
  assert.throws(() => env.open({ grantId: "a".repeat(32) }), code("proxy_grant_unknown"));
  store.assertCurrent();
  assert.throws(() => env.open({ manifestDigest: "b".repeat(64) }), code("proxy_manifest_changed"));
  store.assertCurrent();
});

test("capacity includes retired authority and never evicts tombstones", t => {
  const env = fixture(t), store = env.open({ maximumBindings: 1 });
  store.run(1, tx => tx.put(bindingRecord({ retired: true })));
  const another = bindingRecord({ bindingId: "a".repeat(32), tokenDigest: "b".repeat(64), coreEpoch: 2 });
  assert.throws(() => store.run(2, tx => tx.put(another)), code("proxy_capacity"));
  assert.equal(store.readEpoch(), 2);
  assert.equal(store.readBinding(another.bindingId), null);
  assert.equal(store.readBinding(bindingId).retired, true);
  store.close();
  const reopened = env.open({ maximumBindings: 1 });
  assert.throws(() => reopened.run(2, tx => tx.put(another)), code("proxy_capacity"));
  reopened.run(2, tx => tx.put(bindingRecord({ retired: true, coreEpoch: 2, ownershipRevision: 2 })));
});

test("token digest and stable binding cannot change, and tokens cannot be reused", t => {
  const env = fixture(t), store = env.open(), original = bindingRecord();
  store.run(1, tx => tx.put(original));
  const changes = [
    { tokenDigest: "a".repeat(64) },
    { binding: { ...original.binding, agentId: "other" } },
    { binding: { ...original.binding, sessionId: "other" } },
    { binding: { ...original.binding, runtimeId: "other" } },
    { binding: { ...original.binding, incarnation: 2 } },
    { binding: { ...original.binding, launchGeneration: 2 } },
    { binding: { ...original.binding, harness: "claude" } },
  ];
  for (const change of changes) {
    assert.throws(() => store.run(1, tx => tx.put({ ...original, ...change })), code("proxy_binding_conflict"));
  }
  assert.throws(() => store.run(1, tx => tx.put(bindingRecord({ bindingId: "a".repeat(32) }))), code("proxy_binding_conflict"));
  assert.deepEqual(store.readBinding(bindingId), original);
});

test("native identity and ownership counters cannot regress", t => {
  const env = fixture(t), store = env.open();
  const original = bindingRecord({ nativeInstanceDigest, ownershipRevision: 5, coreEpoch: 3 });
  store.run(3, tx => tx.put(original));
  for (const change of [{ nativeInstanceDigest: null }, { nativeInstanceDigest: "a".repeat(64) },
    { ownershipRevision: 4 }, { coreEpoch: 2 }, { coreEpoch: 4 }]) {
    assert.throws(() => store.run(3, tx => tx.put({ ...original, ...change })), code("proxy_binding_conflict"));
  }
  assert.deepEqual(store.readBinding(bindingId), original);
});

test("the first acknowledged witness is permanent through rebind and retirement", t => {
  const env = fixture(t), store = env.open();
  store.run(1, tx => tx.put(bindingRecord({ nativeInstanceDigest })));
  const acknowledged = bindingRecord({ nativeInstanceDigest, firstRequestWitnessId: witnessId });
  store.run(1, tx => tx.put(acknowledged));
  for (const firstRequestWitnessId of [null, "a".repeat(32)]) {
    assert.throws(() => store.run(2, tx => tx.put({ ...acknowledged, coreEpoch: 2,
      ownershipRevision: 2, firstRequestWitnessId })), code("proxy_binding_conflict"));
  }
  store.run(2, tx => tx.put({ ...acknowledged, coreEpoch: 2, ownershipRevision: 2, retired: true }));
  assert.equal(store.readBinding(bindingId).firstRequestWitnessId, witnessId);
  store.close();
  assert.equal(env.open().readBinding(bindingId).firstRequestWitnessId, witnessId);
});

test("record validation uses the exact binding schema and rejects extra secrets", t => {
  const env = fixture(t), store = env.open(), original = bindingRecord();
  const bad = [
    { ...original, routeToken: token }, { ...original, controlKey: token }, { ...original, modelBody: {} },
    { ...original, tokenDigest: tokenDigest.toUpperCase() },
    { ...original, bindingId: "a".repeat(32) },
    { ...original, ownershipRevision: 0 }, { ...original, ownershipRevision: Number.MAX_SAFE_INTEGER + 1 },
    { ...original, nativeInstanceDigest: "a" }, { ...original, firstRequestWitnessId: "a" },
    { ...original, retired: 1 }, { ...original, coreEpoch: 0 },
    { ...original, binding: { ...original.binding, agentId: "has spaces" } },
    { ...original, binding: { ...original.binding, extra: "no" } },
    { ...original, binding: { ...original.binding, incarnation: 0 } },
    { ...original, binding: { ...original.binding, launchGeneration: 1.1 } },
    { ...original, binding: { ...original.binding, harness: "other" } },
  ];
  for (const input of bad) assert.throws(() => store.run(1, tx => tx.put(input)), code("proxy_protocol_invalid"));
  const accessor = { ...original };
  Object.defineProperty(accessor, "tokenDigest", { enumerable: true, get() { assert.fail("getter evaluated"); } });
  assert.throws(() => store.run(1, tx => tx.put(accessor)), code("proxy_protocol_invalid"));
  assert.equal(store.readBinding(bindingId), null);
});

test("canonical binding JSON, copied records, and only digests reach durable storage", t => {
  const env = fixture(t), store = env.open();
  const original = bindingRecord();
  original.binding = Object.fromEntries(Object.entries(original.binding).reverse());
  store.run(1, tx => tx.put(original));
  original.binding.agentId = "mutated";
  const fetched = store.readBinding(bindingId);
  assert.equal(fetched.binding.agentId, "agent:one");
  fetched.binding.agentId = "also-mutated";
  assert.equal(store.readBinding(bindingId).binding.agentId, "agent:one");
  store.close();
  const db = new DatabaseSync(env.filename);
  try {
    const rows = db.prepare("SELECT * FROM control_bindings").all();
    assert.equal(rows.length, 1);
    const row = rows[0];
    const parsed = JSON.parse(row.binding_json);
    assert.equal(row.binding_json, JSON.stringify(Object.fromEntries(Object.keys(parsed).sort().map(key => [key, parsed[key]]))));
    assert.equal(row.token_digest, tokenDigest);
    assert.equal(JSON.stringify(rows).includes(token), false);
  } finally { db.close(); }
});

test("busy SQLite refuses immediately and never executes or retries the callback", t => {
  const env = fixture(t), store = env.open(), locker = new DatabaseSync(env.filename);
  let calls = 0;
  try {
    locker.exec("BEGIN IMMEDIATE");
    assert.throws(() => store.run(7, () => calls++), code("proxy_unavailable"));
    assert.equal(calls, 0);
    locker.exec("ROLLBACK");
  } finally { locker.close(); }
  assert.throws(() => store.readEpoch(), code("proxy_unavailable"));
  assert.equal(env.open().readEpoch(), 0);
});

test("a symlink database or sidecar refuses before touching its target", t => {
  for (const suffix of ["", "-wal", "-shm", "-journal"]) {
    const env = fixture(t), target = join(env.directory, "target");
    writeFileSync(target, "target must remain unchanged", { mode: 0o600 });
    symlinkSync(target, env.filename + suffix);
    assert.throws(() => env.open(), code("proxy_unavailable"));
    assert.equal(readFileSync(target, "utf8"), "target must remain unchanged");
  }
});

test("symlink directory roots and ancestors refuse", t => {
  const env = fixture(t), actual = join(env.directory, "actual"), link = join(env.directory, "link");
  mkdirSync(actual, { mode: 0o700 });
  mkdirSync(join(actual, "child"), { mode: 0o700 });
  symlinkSync(actual, link);
  for (const directory of [link, join(link, "child")]) {
    assert.throws(() => env.open({ directory }), code("proxy_unavailable"));
  }
  assert.equal(lstatSync(link).isSymbolicLink(), true);
});

test("a non-sticky writable ancestor refuses without touching its database target", t => {
  const env = fixture(t), shared = join(env.directory, "unsafe-parent");
  const directory = join(shared, "private-root");
  mkdirSync(shared, { mode: 0o700 });
  mkdirSync(directory, { mode: 0o700 });
  const target = join(directory, "control.sqlite3");
  writeFileSync(target, "existing target must remain unchanged", { mode: 0o600 });
  const identity = lstatSync(target);
  for (const mode of [0o777, 0o770]) {
    chmodSync(shared, mode);
    assert.throws(() => env.open({ directory }), code("proxy_unavailable"));
    assert.equal(readFileSync(target, "utf8"), "existing target must remain unchanged");
    assert.equal(lstatSync(target).ino, identity.ino);
  }
});

test("a writable ancestor changed after open fences the live handle", t => {
  const env = fixture(t), shared = join(env.directory, "parent"), directory = join(shared, "root");
  mkdirSync(shared, { mode: 0o700 });
  mkdirSync(directory, { mode: 0o700 });
  const store = env.open({ directory });
  chmodSync(shared, 0o777);
  assert.throws(() => store.run(1, () => assert.fail("unsafe ancestor admitted")), code("proxy_unavailable"));
  chmodSync(shared, 0o700);
  assert.throws(() => store.readEpoch(), code("proxy_unavailable"));
});

test("owned private descendants under a shared sticky ancestor work normally", t => {
  const env = fixture(t), shared = join(env.directory, "sticky-parent"), directory = join(shared, "private-root");
  mkdirSync(shared, { mode: 0o700 });
  chmodSync(shared, 0o1777);
  mkdirSync(directory, { mode: 0o700 });
  const store = env.open({ directory });
  store.run(1, tx => tx.put(bindingRecord()));
  assert.deepEqual(store.readBinding(bindingId), bindingRecord());
  store.close();
  assert.equal(env.open({ directory }).readEpoch(), 1);
});

test("a private root directly under the real sticky /tmp qualifies", t => {
  const parent = realpathSync("/tmp"), stat = lstatSync(parent);
  if ((stat.mode & 0o1777) !== 0o1777) {
    t.skip("this platform's /tmp is not a shared sticky directory");
    return;
  }
  const env = fixture(t, {}, parent), store = env.open();
  store.run(1, tx => tx.put(bindingRecord()));
  assert.deepEqual(store.readBinding(bindingId), bindingRecord());
});

test("nonregular, hardlinked and nonprivate database paths refuse", t => {
  for (const kind of ["directory", "hardlink", "permissions"]) {
    const env = fixture(t);
    if (kind === "directory") mkdirSync(env.filename, { mode: 0o700 });
    else {
      writeFileSync(env.filename, "", { mode: 0o600 });
      if (kind === "hardlink") linkSync(env.filename, join(env.directory, "other"));
      else chmodSync(env.filename, 0o640);
    }
    assert.throws(() => env.open(), code("proxy_unavailable"));
  }
});

test("public directory permissions refuse before database creation", t => {
  const env = fixture(t);
  chmodSync(env.directory, 0o750);
  assert.throws(() => env.open(), code("proxy_unavailable"));
  assert.throws(() => lstatSync(env.filename), { code: "ENOENT" });
});

test("database inode replacement permanently fences an open handle", t => {
  const env = fixture(t), store = env.open();
  store.run(2, tx => tx.put(bindingRecord({ coreEpoch: 2 })));
  renameSync(env.filename, env.filename + ".old");
  copyFileSync(env.filename + ".old", env.filename);
  chmodSync(env.filename, 0o600);
  assert.throws(() => store.readEpoch(), code("proxy_unavailable"));
  rmSync(env.filename);
  renameSync(env.filename + ".old", env.filename);
  assert.throws(() => store.run(3, () => assert.fail("refused handle revived")), code("proxy_unavailable"));
});

test("directory identity replacement refuses even with private replacement files", t => {
  const env = fixture(t), store = env.open(), moved = env.directory + ".old";
  t.after(() => rmSync(moved, { recursive: true, force: true }));
  renameSync(env.directory, moved);
  mkdirSync(env.directory, { mode: 0o700 });
  copyFileSync(join(moved, "control.sqlite3"), env.filename);
  chmodSync(env.filename, 0o600);
  assert.throws(() => store.assertCurrent(), code("proxy_unavailable"));
  assert.throws(() => store.readBinding(bindingId), code("proxy_unavailable"));
});

test("permission changes and newly unsafe sidecars refuse before callbacks", t => {
  for (const target of ["directory", "database", "sidecar"]) {
    const env = fixture(t), store = env.open();
    if (target === "directory") chmodSync(env.directory, 0o755);
    else if (target === "database") chmodSync(env.filename, 0o644);
    else {
      const sidecar = env.filename + "-journal";
      writeFileSync(sidecar, "", { mode: 0o600 });
      chmodSync(sidecar, 0o644);
    }
    assert.throws(() => store.run(2, () => assert.fail("unsafe callback ran")), code("proxy_unavailable"));
    assert.throws(() => store.readEpoch(), code("proxy_unavailable"));
  }
});

test("identity is rechecked before commit and callback writes roll back", t => {
  const env = fixture(t), store = env.open();
  assert.throws(() => store.run(4, tx => {
    tx.put(bindingRecord({ coreEpoch: 4 }));
    chmodSync(env.filename, 0o640);
  }), code("proxy_unavailable"));
  chmodSync(env.filename, 0o600);
  store.close();
  const reopened = env.open();
  assert.equal(reopened.readEpoch(), 4);
  assert.equal(reopened.readBinding(bindingId), null);
});

test("invalid public arguments and use after close yield only protocol refusals", t => {
  const env = fixture(t), store = env.open();
  for (const epoch of [0, -1, 1.5, NaN, Infinity, "1", Number.MAX_SAFE_INTEGER + 1]) {
    assert.throws(() => store.run(epoch, () => assert.fail("invalid epoch callback ran")), code("proxy_protocol_invalid"));
  }
  assert.throws(() => store.run(1, null), code("proxy_protocol_invalid"));
  assert.throws(() => store.readBinding("not-an-id"), code("proxy_protocol_invalid"));
  for (const changes of [{ directory: "." }, { grantId: "1" }, { instanceId: "1" },
    { manifestDigest: "1" }, { maximumBindings: 0 }, { maximumBindings: 1.1 }]) {
    assert.throws(() => env.open(changes), code("proxy_protocol_invalid"));
  }
  assert.throws(() => openControlStore(null), code("proxy_protocol_invalid"));
  store.close();
  store.close();
  for (const operation of [() => store.readEpoch(), () => store.readBinding(bindingId),
    () => store.assertCurrent(), () => store.run(1, () => {})]) {
    assert.throws(operation, code("proxy_unavailable"));
  }
});
