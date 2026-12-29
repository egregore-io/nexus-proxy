import {
  constants, closeSync, fstatSync, fsyncSync, lstatSync, openSync, realpathSync,
} from "node:fs";
import { isAbsolute, join, resolve } from "node:path";
import { randomBytes } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import { ProxyControlError } from "./control-auth.mjs";
import {
  assertPosixAncestors, buildWin32SecurityScript, collectWin32Ancestors,
  inspectWin32SecurityDefault, partitionWin32AncestorsAndTargets, privateFilePosix,
  privateFileWin32, protectWin32FileDefault, refuseWithWin32Diagnostic,
  requirePosixIdentity, win32SnapshotMatches, win32StatSnapshot, windowsForm,
} from "./private-files.mjs";
import { validateRequest } from "./protocol.mjs";

export { buildWin32SecurityScript };

const refuse = code => { throw new ProxyControlError(code); };
const opaque = value => typeof value === "string" && value.length === 32 && /^[0-9a-f]+$/u.test(value);
const digest = value => typeof value === "string" && value.length === 64 && /^[0-9a-f]+$/u.test(value);
const positive = value => Number.isSafeInteger(value) && value >= 1;
const sameFile = (left, right) => left.dev === right.dev && left.ino === right.ino;
const RECORD_KEYS = [
  "bindingId", "tokenDigest", "binding", "nativeInstanceDigest", "ownershipRevision",
  "firstRequestWitnessId", "coreEpoch", "retired",
];

function dataObject(value, keys, required = keys) {
  if (!value || typeof value !== "object" || Array.isArray(value)
      || ![Object.prototype, null].includes(Object.getPrototypeOf(value))) refuse("proxy_protocol_invalid");
  const actual = Reflect.ownKeys(value);
  if (actual.some(key => typeof key !== "string" || !keys.includes(key))
      || required.some(key => !Object.hasOwn(value, key))) refuse("proxy_protocol_invalid");
  for (const key of actual) {
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (!descriptor?.enumerable || !Object.hasOwn(descriptor, "value")) refuse("proxy_protocol_invalid");
  }
}

function bindingJSON(binding) {
  return JSON.stringify(Object.fromEntries(Object.keys(binding).sort().map(key => [key, binding[key]])));
}

function record(value) {
  try {
    dataObject(value, RECORD_KEYS);
    if (!opaque(value.bindingId) || !digest(value.tokenDigest)
        || !(value.nativeInstanceDigest === null || digest(value.nativeInstanceDigest))
        || !positive(value.coreEpoch) || typeof value.retired !== "boolean") refuse("proxy_protocol_invalid");
    // Reuse the authoritative binding, witness, digest and revision schemas.
    // The digest occupies the route-token-shaped field; no route token is stored.
    validateRequest("rebind", {
      binding: value.binding, routeToken: value.tokenDigest,
      nativeInstanceDigest: value.nativeInstanceDigest ?? "0".repeat(64),
      priorCoreEpoch: value.coreEpoch, ownershipRevision: value.ownershipRevision,
      leaseExpiresAtMs: 0, firstRequestWitnessId: value.firstRequestWitnessId,
    });
    if (value.binding.bindingId !== value.bindingId) refuse("proxy_protocol_invalid");
    return { ...value, binding: JSON.parse(bindingJSON(value.binding)) };
  } catch { refuse("proxy_protocol_invalid"); }
}

/**
 * A private directory and file identity are admission requirements, not a
 * secrecy claim against a same-user actor who already controls this directory.
 * On POSIX this uses UID/mode and O_NOFOLLOW; on Windows it verifies owner-only
 * DACLs, rejects reparse points, and verifies hard-link count and identity.
 */
export function openControlStore(options) {
  return openControlStoreForPlatform(options);
}

export function openControlStoreForPlatform(options, runtime = {}) {
  const platform = runtime.platform ?? process.platform;
  const isWin32 = platform === "win32";
  const inspectWin32Security = runtime.inspectWin32Security ?? inspectWin32SecurityDefault;
  const protectWin32File = runtime.protectWin32File ?? protectWin32FileDefault;
  let db, directoryFd, databaseFd;
  try {
    dataObject(options, ["directory", "grantId", "manifestDigest", "instanceId", "maximumBindings"],
      ["directory", "grantId", "manifestDigest", "instanceId"]);
    const { directory, grantId, manifestDigest, instanceId, maximumBindings = 1024 } = options;
    if (typeof directory !== "string" || directory.includes("\0") || !isAbsolute(directory) || resolve(directory) !== directory
        || !opaque(grantId) || !digest(manifestDigest) || !opaque(instanceId)
        || !positive(maximumBindings)) refuse("proxy_protocol_invalid");
    const uid = isWin32 ? null : requirePosixIdentity();
    const filename = join(directory, "control.sqlite3");
    const sidecars = ["-journal", "-wal", "-shm"].map(suffix => filename + suffix);
    const verifiedWin32 = new Map();
    const verifyWin32Now = (ancestorList, privateList, snapshots) => {
      let verdict;
      try {
        verdict = inspectWin32Security({ ancestors: ancestorList, privatePaths: privateList });
      } catch (error) {
        if (error?.diagnostic) throw error;
        refuseWithWin32Diagnostic({ ok: false, reason: "security_error" });
      }
      if (!verdict || verdict.ok !== true) refuseWithWin32Diagnostic(verdict);
      for (const [p, snap] of snapshots) verifiedWin32.set(p, snap);
    };
    const checkWin32Files = (forceAcl = false) => {
      const baseAncestors = collectWin32Ancestors(directory);
      const snapshots = new Map();
      let needAcl = forceAcl;
      for (const a of baseAncestors) {
        const stat = lstatSync(a.path, { bigint: true });
        if (stat.isSymbolicLink() || !stat.isDirectory()) {
          refuseWithWin32Diagnostic({
            ok: false,
            reason: stat.isSymbolicLink() ? "reparse_point" : "not_directory",
            path: a.path,
            isAncestor: true,
          });
        }
        const snap = win32StatSnapshot(stat);
        snapshots.set(a.path, snap);
        if (!win32SnapshotMatches(verifiedWin32.get(a.path), snap)) needAcl = true;
      }
      if (windowsForm(realpathSync(directory)) !== windowsForm(directory)) {
        refuseWithWin32Diagnostic({ ok: false, reason: "reparse_point", path: directory, isAncestor: false });
      }
      const root = lstatSync(directory, { bigint: true });
      privateFileWin32(root, true);
      if (rootIdentity && !sameFile(root, rootIdentity)) refuse("proxy_unavailable");
      const rootSnap = win32StatSnapshot(root);
      snapshots.set(directory, rootSnap);
      if (!win32SnapshotMatches(verifiedWin32.get(directory), rootSnap)) needAcl = true;
      const rawPrivateList = [{ path: directory, isDir: true }];
      if (databaseIdentity) {
        const file = lstatSync(filename, { bigint: true });
        privateFileWin32(file);
        if (!sameFile(file, databaseIdentity)
            || !sameFile(file, fstatSync(databaseFd, { bigint: true }))) refuse("proxy_unavailable");
        const fileSnap = win32StatSnapshot(file);
        snapshots.set(filename, fileSnap);
        if (!win32SnapshotMatches(verifiedWin32.get(filename), fileSnap)) needAcl = true;
        rawPrivateList.push({ path: filename, isDir: false });
      }
      const presentSidecars = new Set();
      for (const path of sidecars) {
        let stat;
        try { stat = lstatSync(path, { bigint: true }); }
        catch (error) { if (error.code === "ENOENT") continue; throw error; }
        privateFileWin32(stat);
        presentSidecars.add(path);
        const snap = win32StatSnapshot(stat);
        snapshots.set(path, snap);
        if (!win32SnapshotMatches(verifiedWin32.get(path), snap)) needAcl = true;
        rawPrivateList.push({ path, isDir: false });
      }
      for (const path of sidecars) {
        if (!presentSidecars.has(path)) verifiedWin32.delete(path);
      }
      const { ancestors: ancestorList, privatePaths: privateList } = partitionWin32AncestorsAndTargets(
        baseAncestors,
        rawPrivateList,
      );
      if (needAcl) verifyWin32Now(ancestorList, privateList, snapshots);
    };

    let rootIdentity;
    if (isWin32) {
      rootIdentity = lstatSync(directory, { bigint: true });
      privateFileWin32(rootIdentity, true);
    } else {
      assertPosixAncestors(directory, uid);
      rootIdentity = lstatSync(directory, { bigint: true });
      privateFilePosix(rootIdentity, BigInt(uid), true);
      directoryFd = openSync(directory, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW);
      if (!sameFile(rootIdentity, fstatSync(directoryFd, { bigint: true }))) refuse("proxy_unavailable");
    }
    let databaseIdentity;
    const checkFiles = (forceWin32Acl = false) => {
      if (isWin32) {
        checkWin32Files(forceWin32Acl);
        return;
      }
      assertPosixAncestors(directory, uid);
      const root = lstatSync(directory, { bigint: true });
      privateFilePosix(root, BigInt(uid), true);
      if (!sameFile(root, rootIdentity)
          || !sameFile(root, fstatSync(directoryFd, { bigint: true }))) refuse("proxy_unavailable");
      if (databaseIdentity) {
        const file = lstatSync(filename, { bigint: true });
        privateFilePosix(file, BigInt(uid));
        if (!sameFile(file, databaseIdentity)
            || !sameFile(file, fstatSync(databaseFd, { bigint: true }))) refuse("proxy_unavailable");
      }
      for (const path of sidecars) {
        let stat;
        try { stat = lstatSync(path, { bigint: true }); }
        catch (error) { if (error.code === "ENOENT") continue; throw error; }
        privateFilePosix(stat, BigInt(uid));
      }
    };
    // Inspect existing sidecars before opening even a newly created database.
    checkFiles(isWin32);
    const noFollow = isWin32 ? (constants.O_NOFOLLOW || 0) : constants.O_NOFOLLOW;
    let created = false;
    try {
      databaseFd = openSync(filename,
        constants.O_RDWR | constants.O_CREAT | constants.O_EXCL | noFollow, 0o600);
      created = true;
    } catch (error) {
      if (error.code !== "EEXIST") throw error;
      if (isWin32) privateFileWin32(lstatSync(filename, { bigint: true }));
      else privateFilePosix(lstatSync(filename, { bigint: true }), BigInt(uid));
      databaseFd = openSync(filename, constants.O_RDWR | noFollow);
    }
    if (created && isWin32) {
      try { protectWin32File(filename); } catch { refuse("proxy_unavailable"); }
    }
    databaseIdentity = fstatSync(databaseFd, { bigint: true });
    if (isWin32) privateFileWin32(databaseIdentity);
    else privateFilePosix(databaseIdentity, BigInt(uid));
    checkFiles(isWin32);
    if (created && !isWin32) { fsyncSync(databaseFd); fsyncSync(directoryFd); }
    else if (created) { fsyncSync(databaseFd); }
    db = new DatabaseSync(filename, { enableForeignKeyConstraints: true, enableDoubleQuotedStringLiterals: false });
    checkFiles();
    db.exec("PRAGMA busy_timeout = 0; PRAGMA trusted_schema = OFF; PRAGMA synchronous = FULL;");
    const journal = db.prepare("PRAGMA journal_mode = WAL").get();
    if (journal.journal_mode !== "wal") refuse("proxy_unavailable");
    const synchronous = db.prepare("PRAGMA synchronous").get();
    if (synchronous.synchronous !== 2) refuse("proxy_unavailable");
    checkFiles(isWin32);

    const claim = randomBytes(32).toString("hex");
    let inTransaction = false, active = false, closed = false, failure = null;
    const callbackFailures = new WeakSet();
    const mapError = error => error instanceof ProxyControlError ? error : new ProxyControlError("proxy_unavailable");
    const available = () => {
      if (closed) refuse("proxy_unavailable");
      if (failure) refuse(failure);
    };
    const metadata = () => {
      const meta = db.prepare("SELECT * FROM control_metadata WHERE singleton = ?").get(1);
      if (!meta || meta.format !== 1 || !opaque(meta.grant_id) || !digest(meta.manifest_digest)
          || !opaque(meta.instance_id) || !digest(meta.owner_claim)
          || !Number.isSafeInteger(meta.highest_epoch) || meta.highest_epoch < 0) refuse("proxy_unavailable");
      return meta;
    };
    const current = () => {
      available();
      checkFiles();
      const meta = metadata();
      if (meta.grant_id !== grantId || meta.manifest_digest !== manifestDigest) refuse("proxy_unavailable");
      if (meta.instance_id !== instanceId || meta.owner_claim !== claim) refuse("proxy_instance_changed");
      return meta;
    };
    const transaction = (callback, initializing = false) => {
      available();
      if (active) refuse("proxy_unavailable");
      active = true;
      try {
        checkFiles();
        db.exec("BEGIN IMMEDIATE");
        inTransaction = true;
        if (!initializing) current();
        const result = callback();
        if (!initializing) current();
        else checkFiles();
        db.exec("COMMIT");
        inTransaction = false;
        checkFiles();
        return result;
      } catch (error) {
        let mapped = mapError(error);
        if (inTransaction) {
          try { db.exec("ROLLBACK"); }
          catch { mapped = new ProxyControlError("proxy_unavailable"); }
          inTransaction = false;
        }
        // A broken file identity, lost owner or SQLite error cannot become
        // usable again merely because a later filesystem check happens to pass.
        if (!callbackFailures.has(mapped)
            && ["proxy_unavailable", "proxy_instance_changed"].includes(mapped.code)) failure = mapped.code;
        throw mapped;
      } finally { active = false; }
    };

    transaction(() => {
      const tables = db.prepare("SELECT name FROM sqlite_schema WHERE type = ? AND name IN (?, ?)")
        .all("table", "control_metadata", "control_bindings");
      if (tables.length !== 0 && tables.length !== 2) refuse("proxy_unavailable");
      db.exec(`
        CREATE TABLE IF NOT EXISTS control_metadata (
          singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
          format INTEGER NOT NULL CHECK (format = 1),
          grant_id TEXT NOT NULL, manifest_digest TEXT NOT NULL,
          instance_id TEXT NOT NULL, owner_claim TEXT NOT NULL,
          highest_epoch INTEGER NOT NULL CHECK (highest_epoch >= 0)
        ) STRICT;
        CREATE TABLE IF NOT EXISTS control_bindings (
          binding_id TEXT PRIMARY KEY, token_digest TEXT NOT NULL UNIQUE,
          binding_json TEXT NOT NULL, native_instance_digest TEXT,
          ownership_revision INTEGER NOT NULL CHECK (ownership_revision >= 1),
          first_request_witness_id TEXT,
          core_epoch INTEGER NOT NULL CHECK (core_epoch >= 1),
          retired INTEGER NOT NULL CHECK (retired IN (0, 1))
        ) STRICT;
      `);
      const existing = db.prepare("SELECT singleton FROM control_metadata WHERE singleton = ?").get(1);
      if (tables.length === 2 && !existing) refuse("proxy_unavailable");
      if (existing) {
        const meta = metadata();
        if (meta.grant_id !== grantId) refuse("proxy_grant_unknown");
        if (meta.manifest_digest !== manifestDigest) refuse("proxy_manifest_changed");
        db.prepare("UPDATE control_metadata SET instance_id = ?, owner_claim = ? WHERE singleton = ?")
          .run(instanceId, claim, 1);
      } else {
        db.prepare(`INSERT INTO control_metadata
          (singleton, format, grant_id, manifest_digest, instance_id, owner_claim, highest_epoch)
          VALUES (?, ?, ?, ?, ?, ?, ?)`)
          .run(1, 1, grantId, manifestDigest, instanceId, claim, 0);
      }
    }, true);

    const get = bindingId => {
      if (!opaque(bindingId)) refuse("proxy_protocol_invalid");
      const row = db.prepare("SELECT * FROM control_bindings WHERE binding_id = ?").get(bindingId);
      if (!row) return null;
      try {
        if (row.retired !== 0 && row.retired !== 1) throw new Error();
        return record({
          bindingId: row.binding_id, tokenDigest: row.token_digest, binding: JSON.parse(row.binding_json),
          nativeInstanceDigest: row.native_instance_digest, ownershipRevision: row.ownership_revision,
          firstRequestWitnessId: row.first_request_witness_id, coreEpoch: row.core_epoch,
          retired: row.retired === 1,
        });
      } catch { refuse("proxy_unavailable"); }
    };

    return Object.freeze({
      run(epoch, callback) {
        available();
        if (!positive(epoch) || typeof callback !== "function") refuse("proxy_protocol_invalid");
        // Commit the authenticated epoch before business logic. A rejected
        // binding operation must never permit an older Core to regain authority.
        transaction(() => {
          const meta = current();
          if (epoch < meta.highest_epoch) refuse("proxy_epoch_stale");
          if (epoch > meta.highest_epoch) {
            db.prepare("UPDATE control_metadata SET highest_epoch = ? WHERE singleton = ?").run(epoch, 1);
          }
        });
        return transaction(() => {
          if (epoch !== current().highest_epoch) refuse("proxy_epoch_stale");
          let live = true, operationFailure = null;
          const scope = () => {
            if (!live) refuse("proxy_unavailable");
            current();
          };
          const operation = callback => {
            try {
              scope();
              if (operationFailure) throw operationFailure;
              return callback();
            } catch (error) {
              operationFailure = mapError(error);
              throw operationFailure;
            }
          };
          const tx = Object.freeze({
            get(bindingId) { return operation(() => get(bindingId)); },
            put(input) { return operation(() => {
              const next = record(input);
              if (next.coreEpoch !== epoch) refuse("proxy_binding_conflict");
              const prior = get(next.bindingId);
              const serialized = bindingJSON(next.binding);
              if (prior && (prior.tokenDigest !== next.tokenDigest || bindingJSON(prior.binding) !== serialized
                  || prior.retired && !next.retired
                  || prior.nativeInstanceDigest !== null && prior.nativeInstanceDigest !== next.nativeInstanceDigest
                  || prior.firstRequestWitnessId !== null && prior.firstRequestWitnessId !== next.firstRequestWitnessId
                  || next.ownershipRevision < prior.ownershipRevision || next.coreEpoch < prior.coreEpoch)) {
                refuse("proxy_binding_conflict");
              }
              const tokenOwner = db.prepare("SELECT binding_id FROM control_bindings WHERE token_digest = ?").get(next.tokenDigest);
              if (tokenOwner && tokenOwner.binding_id !== next.bindingId) refuse("proxy_binding_conflict");
              if (!prior && db.prepare("SELECT count(*) AS count FROM control_bindings").get().count >= maximumBindings) {
                refuse("proxy_capacity");
              }
              db.prepare(`INSERT INTO control_bindings
                (binding_id, token_digest, binding_json, native_instance_digest, ownership_revision,
                 first_request_witness_id, core_epoch, retired)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(binding_id) DO UPDATE SET
                  token_digest = excluded.token_digest, binding_json = excluded.binding_json,
                  native_instance_digest = excluded.native_instance_digest,
                  ownership_revision = excluded.ownership_revision,
                  first_request_witness_id = excluded.first_request_witness_id,
                  core_epoch = excluded.core_epoch, retired = excluded.retired`)
                .run(next.bindingId, next.tokenDigest, serialized, next.nativeInstanceDigest,
                  next.ownershipRevision, next.firstRequestWitnessId, next.coreEpoch, Number(next.retired));
            }); },
          });
          try {
            let result;
            try { result = callback(tx); }
            catch (error) {
              if (operationFailure) throw operationFailure;
              const mapped = mapError(error);
              callbackFailures.add(mapped);
              throw mapped;
            }
            if (operationFailure) throw operationFailure;
            let thenable;
            try { thenable = result !== null && ["object", "function"].includes(typeof result) && typeof result.then === "function"; }
            catch { refuse("proxy_protocol_invalid"); }
            if (thenable) {
              // Avoid an unhandled rejected Promise while refusing async work.
              if (result instanceof Promise) Promise.prototype.then.call(result, undefined, () => {});
              refuse("proxy_protocol_invalid");
            }
            return result;
          } finally { live = false; }
        });
      },
      readEpoch() { return transaction(() => current().highest_epoch); },
      readBinding(bindingId) { return transaction(() => get(bindingId)); },
      assertCurrent() { transaction(() => { current(); }); },
      close() {
        if (closed) return;
        if (active) refuse("proxy_unavailable");
        closed = true;
        let failed = false;
        try { db.close(); } catch { failed = true; }
        for (const fd of [databaseFd, directoryFd]) {
          if (fd !== undefined) try { closeSync(fd); } catch { failed = true; }
        }
        if (failed) { failure = "proxy_unavailable"; refuse("proxy_unavailable"); }
      },
    });
  } catch (error) {
    try { db?.close(); } catch { /* Preserve the closed refusal. */ }
    for (const fd of [databaseFd, directoryFd]) {
      if (fd !== undefined) try { closeSync(fd); } catch { /* Best-effort handle cleanup. */ }
    }
    if (error instanceof ProxyControlError) throw error;
    refuse("proxy_unavailable");
  }
}
