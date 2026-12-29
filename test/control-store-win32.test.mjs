import test from "node:test";
import assert from "node:assert/strict";
import { chmodSync, linkSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createHash } from "node:crypto";
import {
  buildWin32ProtectScript,
  buildWin32SecurityScript,
  clearWin32VerifiedCacheForTests,
  clearWin32WarningsForTests,
  emitWin32Warnings,
  findWin32StrictRoot,
  inspectWin32SecurityDefault,
  partitionWin32AncestorsAndTargets,
  sanitizeWin32Diagnostic,
} from "../src/private-files.mjs";
import {
  openControlStoreForPlatform,
} from "../src/control-store.mjs";
import { loadProxyConfiguration } from "../src/process-config.mjs";
import { ProxyControlError } from "../src/control-auth.mjs";

const grantId = "1".repeat(32);
const manifestDigest = "2".repeat(64);
const instanceId = "3".repeat(32);
const bindingId = "4".repeat(32);
const tokenDigest = createHash("sha256").update("6".repeat(64)).digest("hex");
const code = expected => error => error instanceof ProxyControlError && error.code === expected;

function bindingRecord() {
  return {
    bindingId,
    tokenDigest,
    binding: {
      bindingId,
      agentId: "agent:one",
      sessionId: "session:one",
      runtimeId: "runtime:one",
      incarnation: 1,
      launchGeneration: 1,
      harness: "codex",
    },
    nativeInstanceDigest: null,
    ownershipRevision: 1,
    firstRequestWitnessId: null,
    coreEpoch: 1,
    retired: false,
  };
}

function makeRoom(t) {
  const directory = mkdtempSync(join(realpathSync(tmpdir()), "nexus-proxy-win32-"));
  chmodSync(directory, 0o700);
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  return directory;
}

test("win32 opens, protects, writes, and reopens control store when owner-only ACL checks pass", t => {
  const directory = makeRoom(t);
  const calls = [];
  const protectedPaths = [];
  const runtime = {
    platform: "win32",
    inspectWin32Security(req) {
      calls.push(req);
      return { ok: true };
    },
    protectWin32File(filePath) {
      protectedPaths.push(filePath);
    },
  };

  const store = openControlStoreForPlatform({ directory, grantId, manifestDigest, instanceId }, runtime);
  try {
    store.run(1, tx => tx.put(bindingRecord()));
    assert.equal(store.run(1, tx => tx.get(bindingId))?.bindingId, bindingId);
  } finally {
    store.close();
  }

  assert.ok(calls.length >= 3, "must verify ACLs on open, after DB creation, and after WAL creation");
  assert.deepEqual(protectedPaths, [join(directory, "control.sqlite3")]);

  const reopened = openControlStoreForPlatform(
    { directory, grantId, manifestDigest, instanceId: "8".repeat(32) },
    runtime,
  );
  try {
    assert.equal(reopened.run(2, tx => tx.get(bindingId))?.bindingId, bindingId);
  } finally {
    reopened.close();
  }
});

test("win32 fails closed on bad owner, untrusted ACE, error, or invalid ACL output", t => {
  const directory = makeRoom(t);
  for (const inspectWin32Security of [
    () => ({ ok: false, reason: "untrusted_ace" }),
    () => ({ ok: false, reason: "bad_owner" }),
    () => ({ ok: false, reason: "reparse_point" }),
    () => null,
    () => { throw new Error("powershell failed"); },
  ]) {
    assert.throws(
      () => openControlStoreForPlatform(
        { directory, grantId, manifestDigest, instanceId },
        { platform: "win32", inspectWin32Security, protectWin32File() {} },
      ),
      code("proxy_unavailable"),
    );
  }
});

test("win32 fails closed when protecting a newly created database throws", t => {
  const directory = makeRoom(t);
  assert.throws(
    () => openControlStoreForPlatform(
      { directory, grantId, manifestDigest, instanceId },
      {
        platform: "win32",
        inspectWin32Security: () => ({ ok: true }),
        protectWin32File() { throw new Error("Set-Acl denied"); },
      },
    ),
    code("proxy_unavailable"),
  );
});

test("win32 rejects hard-linked control database file", t => {
  const directory = makeRoom(t);
  const runtime = {
    platform: "win32",
    inspectWin32Security: () => ({ ok: true }),
    protectWin32File() {},
  };

  const store = openControlStoreForPlatform({ directory, grantId, manifestDigest, instanceId }, runtime);
  store.close();

  linkSync(join(directory, "control.sqlite3"), join(directory, "alias.sqlite3"));
  assert.throws(
    () => openControlStoreForPlatform({ directory, grantId, manifestDigest, instanceId }, runtime),
    code("proxy_unavailable"),
  );
});

test("win32 re-verifies ACLs when directory or file ctime changes", t => {
  const directory = makeRoom(t);
  let calls = 0;
  const runtime = {
    platform: "win32",
    inspectWin32Security() {
      calls += 1;
      return { ok: true };
    },
    protectWin32File() {},
  };

  const store = openControlStoreForPlatform({ directory, grantId, manifestDigest, instanceId }, runtime);
  try {
    const before = calls;
    store.assertCurrent();
    assert.equal(calls, before, "unchanged snapshot should not re-spawn ACL check");
    // Touching metadata bumps ctime on POSIX/NTFS and must trigger fresh ACL verification.
    utimesSync(join(directory, "control.sqlite3"), new Date(Date.now() + 1000), new Date(Date.now() + 1000));
    store.assertCurrent();
    assert.ok(calls > before, "metadata change must trigger fresh ACL verification");
  } finally {
    store.close();
  }
});

test("win32 ACL script enforces exact owner, DACL masks, reparse-point, and object ACE checks", () => {
  const script = buildWin32SecurityScript();
  assert.match(script, /ToUInt32\('F00D007F', 16\)/);
  assert.match(script, /ToUInt32\('500D0046', 16\)/);
  assert.match(script, /ToUInt32\('500D0042', 16\)/);
  assert.match(script, /BitConverter\]::ToUInt32\(\[BitConverter\]::GetBytes\(\[int32\]\$common\.AccessMask\), 0\)/);
  assert.doesNotMatch(script, /0x[0-9A-Fa-f]+L\b/, "must stay valid in Windows PowerShell 5.1");
  assert.doesNotMatch(script, /\[uint32\]0xF/i, "must avoid PS 5.1 signed int32 overflow cast");
  assert.match(script, /ReparsePoint/);
  assert.match(script, /null_dacl/);
  assert.match(script, /object_ace/);
  assert.match(script, /InheritOnly/);
  assert.match(script, /\[int\]\$ace\.AceFlags\s+-band\s+\[int\]\[System\.Security\.AccessControl\.AceFlags\]::InheritOnly/);
  assert.match(script, /\[int\]\$attrs\s+-band\s+\[int\]\[IO\.FileAttributes\]::ReparsePoint/);
  assert.match(script, /\[int\]\$attrs\s+-band\s+\[int\]\[IO\.FileAttributes\]::Directory/);
  assert.doesNotMatch(script, /\bGet-Acl\b/, "use .NET GetAccessControl to avoid PS 5.1 module autoload");
  assert.match(script, /\$ownerOk\s*=\s*\(\$fileOwner -eq \$userSid\)\s*-or\s*\(\$fileOwner -eq \$ownerSid\)\s*-or\s*\(\$fileOwner -eq \$systemSid\)\s*-or\s*\(\$fileOwner -eq \$adminsSid\)/);
  assert.match(script, /S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464/);
  const protectScript = buildWin32ProtectScript();
  assert.doesNotMatch(protectScript, /\bSet-Acl\b/, "Set-Acl requires SeSecurityPrivilege for non-elevated users");
  assert.match(protectScript, /AccessControlSections\]::Access/);
  assert.match(protectScript, /\[IO\.File\]::SetAccessControl/);
});

test("process-config loads under win32 via shared private-files check and fails closed", t => {
  const directory = makeRoom(t);
  const manifestPath = join(directory, "manifest.json");
  const controlKeyPath = join(directory, "control.key");
  const configPath = join(directory, "supervisor-config.json");
  const manifestBody = JSON.stringify({
    pluginInterface: 1,
    id: "egregore.proxy",
    package: "@egregore/nexus-proxy",
    version: "0.0.0-dev.1",
    controlEndpoint: { transport: "http", host: "127.0.0.1", port: 49745 },
    modelListener: { scheme: "http", host: "127.0.0.1", port: 49744 },
    capabilities: ["health", "model.proxy"],
    protocols: ["openai.chat"],
  });
  writeFileSync(manifestPath, manifestBody, { mode: 0o600 });
  writeFileSync(controlKeyPath, Buffer.alloc(32, 7), { mode: 0o600 });
  const digest = createHash("sha256").update(manifestBody).digest("hex");
  writeFileSync(configPath, JSON.stringify({
    pluginInterface: 1,
    grantId,
    manifestDigest: digest,
    manifestPath,
    controlKeyPath,
    stateDirectory: directory,
    upstreams: { "openai.chat": { origin: "https://api.openai.com", basePath: "/v1" } },
  }), { mode: 0o600 });

  const calls = [];
  const loaded = loadProxyConfiguration(configPath, {
    platform: "win32",
    inspectWin32Security(req) {
      calls.push(req);
      return { ok: true };
    },
  });
  assert.equal(loaded.grantId, grantId);
  assert.equal(calls.length, 3, "must verify config, manifest, and control key");

  assert.throws(
    () => loadProxyConfiguration(configPath, {
      platform: "win32",
      inspectWin32Security: () => ({ ok: false, reason: "untrusted_ace" }),
    }),
    code("proxy_unavailable"),
  );
});

test("only src/private-files.mjs accesses process.getuid directly", () => {
  const offenders = [];
  for (const dir of ["src", "bin"]) {
    const absDir = join(import.meta.dirname, "..", dir);
    for (const name of readdirSync(absDir)) {
      if (!name.endsWith(".mjs") && !name.endsWith(".js") && !name.endsWith(".cjs")) continue;
      if (dir === "src" && name === "private-files.mjs") continue;
      const body = readFileSync(join(absDir, name), "utf8");
      if (/\bgetuid\b/.test(body)) offenders.push(`${dir}/${name}`);
    }
  }
  assert.deepEqual(offenders, []);
});

test("win32 batch cache separates ancestor vs private_dir roles and rejects mid-check changes", t => {
  const directory = makeRoom(t);
  const controlFile = join(directory, "control.key");
  writeFileSync(controlFile, Buffer.alloc(32, 1), { mode: 0o600 });
  clearWin32VerifiedCacheForTests();
  t.after(() => clearWin32VerifiedCacheForTests());

  const calls = [];
  const runPs = (_script, env) => {
    const req = JSON.parse(env.NEXUS_PROXY_ACL_REQ);
    calls.push(req);
    return { ok: true };
  };

  // 1. Verify directory under weaker ancestor role.
  assert.equal(inspectWin32SecurityDefault({ ancestors: [{ path: directory, isRoot: false }], privatePaths: [] }, runPs).ok, true);
  assert.equal(calls.length, 1);

  // 2. Repeating ancestor role hits cache (0 new calls).
  assert.equal(inspectWin32SecurityDefault({ ancestors: [{ path: directory, isRoot: false }], privatePaths: [] }, runPs).ok, true);
  assert.equal(calls.length, 1);

  // 3. Stricter private_dir role MUST NOT reuse the ancestor cache entry.
  assert.equal(inspectWin32SecurityDefault({ ancestors: [], privatePaths: [{ path: directory, isDir: true }] }, runPs).ok, true);
  assert.equal(calls.length, 2);
  assert.deepEqual(calls[1].privatePaths.map(p => p.path), [directory, controlFile]);

  // 4. Subsequent private_file check for batched sibling hits cache (0 new calls).
  assert.equal(inspectWin32SecurityDefault({ ancestors: [], privatePaths: [{ path: controlFile, isDir: false }] }, runPs).ok, true);
  assert.equal(calls.length, 2);

  // 5. Post-cache metadata change invalidates cache and re-runs PowerShell.
  utimesSync(controlFile, new Date(Date.now() + 2000), new Date(Date.now() + 2000));
  assert.equal(inspectWin32SecurityDefault({ ancestors: [], privatePaths: [{ path: controlFile, isDir: false }] }, runPs).ok, true);
  assert.equal(calls.length, 3);

  // 6. Mid-check TOCTOU change prevents caching the new unverified metadata.
  const otherFile = join(directory, "manifest.json");
  writeFileSync(otherFile, "{}", { mode: 0o600 });
  const toctouRunPs = (_script, env) => {
    calls.push(JSON.parse(env.NEXUS_PROXY_ACL_REQ));
    if (calls.length === 4) {
      utimesSync(otherFile, new Date(Date.now() + 4000), new Date(Date.now() + 4000));
    }
    return { ok: true };
  };
  assert.equal(inspectWin32SecurityDefault({ ancestors: [], privatePaths: [{ path: otherFile, isDir: false }], includeStartupSiblings: false }, toctouRunPs).ok, true);
  assert.equal(calls.length, 4);
  assert.equal(inspectWin32SecurityDefault({ ancestors: [], privatePaths: [{ path: otherFile, isDir: false }], includeStartupSiblings: false }, toctouRunPs).ok, true);
  assert.equal(calls.length, 5, "mid-check modified file must not be cached");
});

test("win32 warns once above .nexus, keeps .nexus strict, refuses swap/junction and unknown ACEs inside .nexus, and preserves refusal diagnostic", t => {
  const targetFile = "C:\\Users\\operator\\.nexus\\runtime\\proxy\\control.sqlite3";
  assert.equal(findWin32StrictRoot(targetFile, null), "C:\\Users\\operator\\.nexus");
  assert.equal(
    findWin32StrictRoot("C:\\Users\\operator\\custom-home\\proxy\\control.sqlite3", "C:\\Users\\operator\\custom-home"),
    "C:\\Users\\operator\\custom-home",
  );

  // Opening only a file deep below .nexus keeps .nexus itself in strict privatePaths.
  const partitioned = partitionWin32AncestorsAndTargets(
    [
      { path: "C:\\", isRoot: true },
      { path: "C:\\Users", isRoot: false },
      { path: "C:\\Users\\operator", isRoot: false },
      { path: "C:\\Users\\operator\\.nexus", isRoot: false },
      { path: "C:\\Users\\operator\\.nexus\\runtime", isRoot: false },
      { path: "C:\\Users\\operator\\.nexus\\runtime\\proxy", isRoot: false },
    ],
    [{ path: targetFile, isDir: false }],
    { nexusHome: null },
  );
  assert.deepEqual(partitioned.ancestors, [
    { path: "C:\\", isRoot: true, externalAncestor: true },
    { path: "C:\\Users", isRoot: false, externalAncestor: true },
    { path: "C:\\Users\\operator", isRoot: false, externalAncestor: true },
  ]);
  assert.deepEqual(partitioned.privatePaths, [
    { path: "C:\\Users\\operator\\.nexus", isDir: true },
    { path: "C:\\Users\\operator\\.nexus\\runtime", isDir: true },
    { path: "C:\\Users\\operator\\.nexus\\runtime\\proxy", isDir: true },
    { path: targetFile, isDir: false },
  ]);

  // Verify script aligns with Gateway: externalAncestor warns on untrusted/object/unknown ACEs; strict paths refuse them.
  const script = buildWin32SecurityScript();
  assert.match(script, /\[bool\]\$externalAncestor = \$false/);
  assert.match(script, /-externalAncestor \(\[bool\]\$a\.externalAncestor\)/);
  assert.match(script, /-externalAncestor \$false/);
  assert.match(script, /\$warnings\.Add\(/);
  assert.match(script, /reason = 'unsupported_ace'/);
  assert.match(script, /reason = 'object_ace'/);

  // Deduplicated stderr warnings for unresolvable SID (0x001F01FF) and group write+delete (0x00110116).
  const written = [];
  const origWrite = process.stderr.write.bind(process.stderr);
  clearWin32WarningsForTests();
  process.stderr.write = chunk => { written.push(String(chunk)); return true; };
  try {
    emitWin32Warnings([
      { path: "C:\\Users\\operator", reason: "untrusted_ace", sid: "S-1-5-21-1-2-3-1002", maskHex: "0x001F01FF" },
      { path: "C:\\Users\\operator", reason: "untrusted_ace", sid: "S-1-5-21-1-2-3-1002", maskHex: "0x001F01FF" },
      { path: "C:\\Users\\operator", reason: "untrusted_ace", sid: "S-1-5-21-1-2-3-1005", maskHex: "0x00110116" },
    ]);
    emitWin32Warnings([]);
  } finally {
    process.stderr.write = origWrite;
    clearWin32WarningsForTests();
  }
  assert.equal(written.length, 2);
  assert.deepEqual(JSON.parse(written[0]), {
    warning: {
      code: "win32_ancestor_ace_ignored",
      path: "C:\\Users\\operator",
      reason: "untrusted_ace",
      sid: "S-1-5-21-1-2-3-1002",
      mask: "0x001F01FF",
    },
  });

  // Swap (bad_owner / reparse_point), untrusted_ace, and unsupported_ace inside .nexus fail closed with diagnostic details.
  const directory = makeRoom(t);
  for (const verdict of [
    { ok: false, reason: "bad_owner", path: "C:\\Users\\operator\\.nexus", isAncestor: false, sid: "S-1-5-21-9-9-9-1009" },
    { ok: false, reason: "reparse_point", path: "C:\\Users\\operator\\.nexus", isAncestor: false },
    { ok: false, reason: "untrusted_ace", path: "C:\\Users\\operator\\.nexus", isAncestor: false, sid: "S-1-5-21-1-2-3-1002", maskHex: "0x001F01FF" },
    { ok: false, reason: "unsupported_ace", path: "C:\\Users\\operator\\.nexus", isAncestor: false, aceType: "SystemAudit" },
  ]) {
    assert.throws(
      () => openControlStoreForPlatform(
        { directory, grantId, manifestDigest, instanceId },
        { platform: "win32", inspectWin32Security: () => verdict, protectWin32File() {} },
      ),
      error => error instanceof ProxyControlError
        && error.code === "proxy_unavailable"
        && error.diagnostic?.reason === verdict.reason
        && error.diagnostic?.path === verdict.path,
    );
  }
});

test("win32 enforces shared cross-repo ACL vectors: nested NEXUS_HOME picks outermost .nexus, raw null DACL precedes CommonSecurityDescriptor, and proxy-process preserves sanitized diagnostics", () => {
  // 1. Nested NEXUS_HOME under `.nexus` chooses outermost `.nexus` (never demotes `.nexus` to external).
  const nestedTarget = "C:\\Users\\Me\\.nexus\\profile\\control\\auth";
  const nestedHome = "C:\\Users\\Me\\.nexus\\profile";
  assert.equal(findWin32StrictRoot(nestedTarget, nestedHome), "C:\\Users\\Me\\.nexus");
  const nestedPart = partitionWin32AncestorsAndTargets(
    [
      { path: "C:\\", isRoot: true },
      { path: "C:\\Users", isRoot: false },
      { path: "C:\\Users\\Me", isRoot: false },
      { path: "C:\\Users\\Me\\.nexus", isRoot: false },
      { path: "C:\\Users\\Me\\.nexus\\profile", isRoot: false },
      { path: "C:\\Users\\Me\\.nexus\\profile\\control", isRoot: false },
    ],
    [{ path: nestedTarget, isDir: false }],
    { nexusHome: nestedHome },
  );
  assert.deepEqual(nestedPart.ancestors, [
    { path: "C:\\", isRoot: true, externalAncestor: true },
    { path: "C:\\Users", isRoot: false, externalAncestor: true },
    { path: "C:\\Users\\Me", isRoot: false, externalAncestor: true },
  ]);
  assert.deepEqual(nestedPart.privatePaths.map(p => p.path), [
    "C:\\Users\\Me\\.nexus",
    "C:\\Users\\Me\\.nexus\\profile",
    "C:\\Users\\Me\\.nexus\\profile\\control",
    nestedTarget,
  ]);

  // 2. RawSecurityDescriptor null-DACL check MUST appear before CommonSecurityDescriptor normalization.
  const script = buildWin32SecurityScript();
  const rawIdx = script.indexOf("RawSecurityDescriptor");
  const commonIdx = script.indexOf("CommonSecurityDescriptor");
  assert.ok(rawIdx > -1, "script must check RawSecurityDescriptor before normalization");
  assert.ok(commonIdx > rawIdx, "RawSecurityDescriptor check must precede CommonSecurityDescriptor");

  // 3. Diagnostic sanitizer keeps only safe fields and drops unexpected secret fields.
  assert.deepEqual(
    sanitizeWin32Diagnostic({
      reason: "untrusted_ace",
      path: "C:\\Users\\Me\\.nexus",
      isAncestor: false,
      sid: "S-1-5-21-1-2-3-1002",
      maskHex: "0x001F01FF",
      token: "secret-must-drop",
      secret: "never-log",
    }),
    {
      reason: "untrusted_ace",
      path: "C:\\Users\\Me\\.nexus",
      isAncestor: false,
      sid: "S-1-5-21-1-2-3-1002",
      mask: "0x001F01FF",
    },
  );

  // 4. proxy-process.mjs preserves sanitized diagnostic instead of dropping it on startup failure.
  const proxyProcessSrc = readFileSync(join(import.meta.dirname, "..", "src", "proxy-process.mjs"), "utf8");
  assert.match(proxyProcessSrc, /sanitizeWin32Diagnostic\(error\.diagnostic\)/);
});
