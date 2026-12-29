import {
  constants, closeSync, fstatSync, lstatSync, openSync, readdirSync, readSync, realpathSync,
} from "node:fs";
import { execFileSync } from "node:child_process";
import { dirname, isAbsolute, join, parse, posix, sep, win32 } from "node:path";
import { ProxyControlError } from "./control-auth.mjs";

const refuse = () => { throw new ProxyControlError("proxy_unavailable"); };

const sameSnapshot = (a, b) => a.dev === b.dev && a.ino === b.ino && a.size === b.size
  && a.mtimeNs === b.mtimeNs && a.ctimeNs === b.ctimeNs;

export function requirePosixIdentity() {
  if (typeof process.getuid !== "function" || !constants.O_NOFOLLOW || !constants.O_DIRECTORY) {
    refuse();
  }
  return process.getuid();
}

export function assertPosixAncestors(directory, uid) {
  const root = parse(directory).root;
  let current = root;
  const uidBig = BigInt(uid);
  const inspect = path => {
    const stat = lstatSync(path, { bigint: true });
    // Sticky shared directories protect the next owned component. An unrelated
    // directory owner could still chmod/rename it, so cannot qualify ancestry.
    if (!stat.isDirectory() || stat.uid !== 0n && stat.uid !== uidBig
        || (stat.mode & 0o022n) !== 0n && (stat.mode & 0o1000n) === 0n) refuse();
  };
  inspect(current);
  for (const component of directory.slice(root.length).split(sep).filter(Boolean)) {
    current = join(current, component);
    // lstat rejects links before realpath or callers can follow one.
    inspect(current);
  }
  if (realpathSync(directory) !== directory) refuse();
}

export function privateFilePosix(stat, uid, directory = false) {
  const uidBig = BigInt(uid);
  if (stat.uid !== uidBig || (stat.mode & 0o077n) !== 0n
      || (directory ? !stat.isDirectory() : !stat.isFile() || stat.nlink !== 1n)) refuse();
}

export function windowsForm(path) {
  let plain = path.startsWith("\\\\?\\UNC\\")
    ? "\\\\" + path.slice(8)
    : path.startsWith("\\\\?\\")
      ? path.slice(4)
      : path;
  plain = plain.replace(/\//gu, "\\").toLowerCase();
  while (plain.length > 3 && plain.endsWith("\\")) plain = plain.slice(0, -1);
  return plain;
}

export function collectWin32Ancestors(directory) {
  const isWinPath = /^[A-Za-z]:[\\/]/.test(directory);
  const impl = isWinPath ? win32 : (directory.startsWith("/") ? posix : { parse, join: win32.join });
  const root = impl.parse(directory).root;
  if (!root) return [];
  const list = [{ path: root, isRoot: true }];
  let current = root;
  for (const component of directory.slice(root.length).split(/[\\/]+/u).filter(Boolean)) {
    current = impl.join(current, component);
    list.push({ path: current, isRoot: false });
  }
  return list;
}

export function win32StatSnapshot(stat) {
  return {
    dev: stat.dev,
    ino: stat.ino,
    ctimeNs: stat.ctimeNs,
    nlink: stat.nlink,
    isDir: stat.isDirectory(),
    isFile: stat.isFile(),
  };
}

export function win32SnapshotMatches(a, b) {
  return Boolean(a && b)
    && a.dev === b.dev
    && a.ino === b.ino
    && a.ctimeNs === b.ctimeNs
    && a.nlink === b.nlink
    && a.isDir === b.isDir
    && a.isFile === b.isFile;
}

export function privateFileWin32(stat, directory = false) {
  if (stat.isSymbolicLink()
      || (directory ? !stat.isDirectory() : !stat.isFile() || stat.nlink !== 1n)) {
    refuse();
  }
}

export function sanitizeWin32Diagnostic(raw) {
  if (!raw || typeof raw !== "object") return undefined;
  const clip = (val, max = 512) => {
    if (typeof val !== "string" || val.length === 0) return undefined;
    const cleaned = val.replace(/[\x00-\x1f\x7f]/gu, "").trim();
    return cleaned ? cleaned.slice(0, max) : undefined;
  };
  const reason = clip(typeof raw.reason === "string" ? raw.reason : "security_error", 64);
  if (!reason) return undefined;
  const path = clip(raw.path, 1024);
  const sid = clip(raw.sid, 128);
  const mask = clip(raw.mask ?? raw.maskHex, 32);
  const aceType = clip(raw.aceType, 64);
  return {
    reason,
    ...(path ? { path } : {}),
    ...(typeof raw.isAncestor === "boolean" ? { isAncestor: raw.isAncestor } : {}),
    ...(sid ? { sid } : {}),
    ...(mask ? { mask } : {}),
    ...(aceType ? { aceType } : {}),
  };
}

export function refuseWithWin32Diagnostic(verdict) {
  const err = new ProxyControlError("proxy_unavailable");
  const diag = sanitizeWin32Diagnostic(verdict);
  if (diag) err.diagnostic = diag;
  throw err;
}

function isCanonicalEqualOrInside(candidate, parent) {
  const c = windowsForm(candidate);
  const p = windowsForm(parent);
  if (c === p) return true;
  if (p.endsWith("\\")) return c.startsWith(p);
  return c.startsWith(`${p}\\`);
}

/**
 * Identify the private `.nexus` / `NEXUS_HOME` root directory governing `targetPath`.
 * Paths strictly above this boundary are external OS ancestors; the boundary itself
 * and everything inside it stay fully strict.
 */
export function findWin32StrictRoot(targetPath, nexusHomeHint) {
  const isWinPath = /^[A-Za-z]:[\\/]/.test(targetPath);
  const impl = isWinPath ? win32 : (targetPath.startsWith("/") ? posix : { parse, join: win32.join });
  let envRoot = null;
  const envHome = nexusHomeHint !== undefined ? nexusHomeHint : process.env.NEXUS_HOME;
  if (envHome && typeof envHome === "string" && envHome.trim()) {
    const trimmed = envHome.trim();
    if (isCanonicalEqualOrInside(targetPath, trimmed)) {
      envRoot = isWinPath ? trimmed.replace(/\//gu, "\\").replace(/\\+$/u, "") || trimmed : trimmed;
    }
  }
  let dotNexusRoot = null;
  const root = impl.parse(targetPath).root;
  if (root) {
    const parts = targetPath.slice(root.length).split(/[\\/]+/u).filter(Boolean);
    let current = root;
    for (const part of parts) {
      current = impl.join(current, part);
      if (part.toLowerCase() === ".nexus") {
        dotNexusRoot = current;
        break;
      }
    }
  }
  if (envRoot && dotNexusRoot) {
    // Always pick the outermost private root so a nested NEXUS_HOME under `.nexus`
    // never demotes the enclosing `.nexus` directory to an external ancestor.
    return windowsForm(dotNexusRoot).length <= windowsForm(envRoot).length
      ? dotNexusRoot
      : envRoot;
  }
  return dotNexusRoot ?? envRoot;
}

/**
 * Partition ancestors and private targets so that:
 * - Directories strictly above `.nexus` / `NEXUS_HOME` are flagged `externalAncestor: true`.
 * - `.nexus` itself and every directory inside it are always placed in the strict
 *   `privatePaths` set, even when opening only a file deep below it.
 * - Paths with no recognized `.nexus` / `NEXUS_HOME` boundary keep strict ancestors.
 */
export function partitionWin32AncestorsAndTargets(inputAncestors, inputPrivatePaths, options = {}) {
  const ancestorMap = new Map();
  const privateMap = new Map();
  const recordAncestor = entry => {
    const key = windowsForm(entry.path);
    if (privateMap.has(key)) return;
    const prev = ancestorMap.get(key);
    if (!prev) {
      ancestorMap.set(key, { ...entry });
    } else if (entry.externalAncestor === false) {
      // Never let a weaker externalAncestor classification downgrade an explicit strict ancestor.
      prev.externalAncestor = false;
    } else if (prev.externalAncestor === undefined && entry.externalAncestor === true) {
      prev.externalAncestor = true;
    }
  };
  const recordPrivate = entry => {
    const key = windowsForm(entry.path);
    ancestorMap.delete(key);
    if (!privateMap.has(key)) {
      privateMap.set(key, { ...entry });
    }
  };

  for (const a of inputAncestors ?? []) {
    if (a.externalAncestor === true) {
      recordAncestor({ ...a, externalAncestor: true });
    } else if (a.externalAncestor === false) {
      recordAncestor({ ...a, externalAncestor: false });
    } else {
      recordAncestor({ ...a });
    }
  }

  for (const p of inputPrivatePaths ?? []) {
    const strictRoot = findWin32StrictRoot(p.path, options.nexusHome);
    if (strictRoot) {
      const rootCanon = windowsForm(strictRoot);
      const selfCanon = windowsForm(p.path);
      for (const a of collectWin32Ancestors(p.path)) {
        const aCanon = windowsForm(a.path);
        if (aCanon === selfCanon) continue;
        if (aCanon === rootCanon || isCanonicalEqualOrInside(aCanon, rootCanon)) {
          recordPrivate({ path: a.path, isDir: true });
        } else {
          recordAncestor({ ...a, externalAncestor: true });
        }
      }
    }
    recordPrivate({ ...p });
  }

  return {
    ancestors: [...ancestorMap.values()],
    privatePaths: [...privateMap.values()],
  };
}

const emittedWin32Warnings = new Set();

export function clearWin32WarningsForTests() {
  emittedWin32Warnings.clear();
}

export function emitWin32Warnings(warnings) {
  if (!Array.isArray(warnings) || warnings.length === 0) return;
  for (const w of warnings) {
    if (!w || typeof w !== "object" || !w.path || !w.reason) continue;
    const key = `${windowsForm(w.path)}|${w.reason}|${w.sid ?? ""}|${w.maskHex ?? ""}|${w.aceType ?? ""}`;
    if (emittedWin32Warnings.has(key)) continue;
    emittedWin32Warnings.add(key);
    process.stderr.write(JSON.stringify({
      warning: {
        code: "win32_ancestor_ace_ignored",
        path: w.path,
        reason: w.reason,
        ...(w.sid ? { sid: w.sid } : {}),
        ...(w.maskHex ? { mask: w.maskHex } : {}),
        ...(w.aceType ? { aceType: w.aceType } : {}),
      },
    }) + "\n");
  }
}

export function buildWin32SecurityScript() {
  // Mirrors the exact Win32 owner and DACL bitmasks in src/private_files.rs.
  return `
$ErrorActionPreference = 'Stop'
$req = $env:NEXUS_PROXY_ACL_REQ | ConvertFrom-Json
$id = [System.Security.Principal.WindowsIdentity]::GetCurrent()
$userSid = $id.User.Value
$ownerSid = if ($id.Owner) { $id.Owner.Value } else { $userSid }
$systemSid = 'S-1-5-18'
$adminsSid = 'S-1-5-32-544'
$trustedInstallerSid = 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
$privateDisallowed = [Convert]::ToUInt32('F00D007F', 16)
$ancestorDisallowed = [Convert]::ToUInt32('500D0046', 16)
$rootAncestorDisallowed = [Convert]::ToUInt32('500D0042', 16)
$warnings = New-Object System.Collections.ArrayList

function Test-PathSecurity([string]$p, [bool]$isAncestor, [bool]$isRoot, [bool]$expectDir, [bool]$externalAncestor = $false) {
  $attrs = [IO.File]::GetAttributes($p)
  if (([int]$attrs -band [int][IO.FileAttributes]::ReparsePoint) -ne 0) {
    return @{ ok = $false; reason = 'reparse_point'; path = $p; isAncestor = $isAncestor; warnings = @($warnings) }
  }
  $isDir = ([int]$attrs -band [int][IO.FileAttributes]::Directory) -ne 0
  if ($expectDir -and -not $isDir) { return @{ ok = $false; reason = 'not_directory'; path = $p; isAncestor = $isAncestor; warnings = @($warnings) } }
  if ((-not $expectDir) -and $isDir) { return @{ ok = $false; reason = 'not_file'; path = $p; isAncestor = $isAncestor; warnings = @($warnings) } }
  $acl = if ($isDir) { [IO.Directory]::GetAccessControl($p) } else { [IO.File]::GetAccessControl($p) }
  $raw = $acl.GetSecurityDescriptorBinaryForm()
  $rawSd = [System.Security.AccessControl.RawSecurityDescriptor]::new($raw, 0)
  $rawDaclPresent = (([int]$rawSd.ControlFlags -band [int][System.Security.AccessControl.ControlFlags]::DiscretionaryAclPresent) -ne 0) -and ($null -ne $rawSd.DiscretionaryAcl)
  if (-not $rawDaclPresent) { return @{ ok = $false; reason = 'null_dacl'; path = $p; isAncestor = $isAncestor; warnings = @($warnings) } }
  $sd = [System.Security.AccessControl.CommonSecurityDescriptor]::new($isDir, $false, $raw, 0)
  if (-not $sd.Owner) { return @{ ok = $false; reason = 'missing_owner'; path = $p; isAncestor = $isAncestor; warnings = @($warnings) } }
  $fileOwner = $sd.Owner.Value
  $ownerOk = ($fileOwner -eq $userSid) -or ($fileOwner -eq $ownerSid) -or ($fileOwner -eq $systemSid) -or ($fileOwner -eq $adminsSid)
  if ($isAncestor) {
    $ownerOk = $ownerOk -or ($fileOwner -eq $trustedInstallerSid)
  }
  if (-not $ownerOk) { return @{ ok = $false; reason = 'bad_owner'; path = $p; isAncestor = $isAncestor; sid = $fileOwner; warnings = @($warnings) } }
  $dacl = $sd.DiscretionaryAcl
  if ($null -eq $dacl) { return @{ ok = $false; reason = 'null_dacl'; path = $p; isAncestor = $isAncestor; warnings = @($warnings) } }
  $maskLimit = if ($isAncestor) { if ($isRoot) { $rootAncestorDisallowed } else { $ancestorDisallowed } } else { $privateDisallowed }
  foreach ($ace in $dacl) {
    if (([int]$ace.AceFlags -band [int][System.Security.AccessControl.AceFlags]::InheritOnly) -ne 0) { continue }
    $t = $ace.AceType
    if ($t -eq [System.Security.AccessControl.AceType]::AccessDenied -or
        $t -eq [System.Security.AccessControl.AceType]::AccessDeniedCallback -or
        $t -eq [System.Security.AccessControl.AceType]::AccessDeniedObject -or
        $t -eq [System.Security.AccessControl.AceType]::AccessDeniedCallbackObject) {
      continue
    }
    if ($t -eq [System.Security.AccessControl.AceType]::AccessAllowedObject -or
        $t -eq [System.Security.AccessControl.AceType]::AccessAllowedCallbackObject) {
      $objAce = $ace -as [System.Security.AccessControl.ObjectAce]
      $objSid = if ($null -ne $objAce -and $null -ne $objAce.SecurityIdentifier) { $objAce.SecurityIdentifier.Value } else { '' }
      $objMaskHex = if ($null -ne $objAce) { '0x{0:X8}' -f [BitConverter]::ToUInt32([BitConverter]::GetBytes([int32]$objAce.AccessMask), 0) } else { '' }
      if ($externalAncestor) {
        [void]$warnings.Add(@{ path = $p; reason = 'object_ace'; sid = $objSid; maskHex = $objMaskHex })
        continue
      }
      return @{ ok = $false; reason = 'object_ace'; path = $p; isAncestor = $isAncestor; sid = $objSid; maskHex = $objMaskHex; warnings = @($warnings) }
    }
    if ($t -ne [System.Security.AccessControl.AceType]::AccessAllowed -and
        $t -ne [System.Security.AccessControl.AceType]::AccessAllowedCallback) {
      if ($externalAncestor) {
        [void]$warnings.Add(@{ path = $p; reason = 'unsupported_ace'; aceType = [string]$t })
        continue
      }
      return @{ ok = $false; reason = 'unsupported_ace'; path = $p; isAncestor = $isAncestor; aceType = [string]$t; warnings = @($warnings) }
    }
    $common = $ace -as [System.Security.AccessControl.CommonAce]
    if ($null -eq $common -or $null -eq $common.SecurityIdentifier) {
      if ($externalAncestor) {
        [void]$warnings.Add(@{ path = $p; reason = 'unsupported_ace'; aceType = [string]$t })
        continue
      }
      return @{ ok = $false; reason = 'unsupported_ace'; path = $p; isAncestor = $isAncestor; aceType = [string]$t; warnings = @($warnings) }
    }
    $mask = [BitConverter]::ToUInt32([BitConverter]::GetBytes([int32]$common.AccessMask), 0)
    if (($mask -band $maskLimit) -eq 0) { continue }
    $sid = $common.SecurityIdentifier.Value
    $aceOk = ($sid -eq $userSid) -or ($sid -eq $systemSid) -or ($sid -eq $adminsSid)
    if ($isAncestor) { $aceOk = $aceOk -or ($sid -eq $trustedInstallerSid) }
    if (-not $aceOk) {
      $maskHex = '0x{0:X8}' -f $mask
      if ($externalAncestor) {
        [void]$warnings.Add(@{ path = $p; reason = 'untrusted_ace'; sid = $sid; maskHex = $maskHex })
        continue
      }
      return @{ ok = $false; reason = 'untrusted_ace'; path = $p; isAncestor = $isAncestor; sid = $sid; maskHex = $maskHex; warnings = @($warnings) }
    }
  }
  return @{ ok = $true }
}

foreach ($a in $req.ancestors) {
  $r = Test-PathSecurity -p ([string]$a.path) -isAncestor $true -isRoot ([bool]$a.isRoot) -expectDir $true -externalAncestor ([bool]$a.externalAncestor)
  if (-not $r.ok) { Write-Output ($r | ConvertTo-Json -Compress); exit 0 }
}
foreach ($e in $req.privatePaths) {
  $r = Test-PathSecurity -p ([string]$e.path) -isAncestor $false -isRoot $false -expectDir ([bool]$e.isDir) -externalAncestor $false
  if (-not $r.ok) { Write-Output ($r | ConvertTo-Json -Compress); exit 0 }
}
Write-Output (@{ ok = $true; warnings = @($warnings) } | ConvertTo-Json -Compress)
`.trim();
}

export function buildWin32ProtectScript() {
  return `
$ErrorActionPreference = 'Stop'
$p = $env:NEXUS_PROXY_ACL_PATH
$userSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$sec = [System.Security.AccessControl.FileSecurity]::new()
$sec.SetSecurityDescriptorSddlForm("D:P(A;;FA;;;$userSid)(A;;FA;;;SY)(A;;FA;;;BA)", [System.Security.AccessControl.AccessControlSections]::Access)
[IO.File]::SetAccessControl($p, $sec)
Write-Output '{"ok":true}'
`.trim();
}

function runWin32PowerShell(script, extraEnv) {
  const encoded = Buffer.from(script, "utf16le").toString("base64");
  const out = execFileSync(
    "powershell.exe",
    ["-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
    {
      encoding: "utf8",
      timeout: 20_000,
      windowsHide: true,
      env: { ...process.env, ...extraEnv },
      stdio: ["ignore", "pipe", "pipe"],
    },
  );
  return JSON.parse(String(out).trim());
}

const win32VerifiedSnapshots = new Map();

/** Test helper: clear the in-process Windows ACL snapshot cache. */
export function clearWin32VerifiedCacheForTests() {
  win32VerifiedSnapshots.clear();
}

function statWin32SnapshotSafe(targetPath) {
  try {
    return win32StatSnapshot(lstatSync(targetPath, { bigint: true }));
  } catch {
    return null;
  }
}

function cacheKey(role, targetPath) {
  return `${role}:${windowsForm(targetPath)}`;
}

function ancestorRole(entry) {
  if (entry.externalAncestor) return entry.isRoot ? "ext_root" : "ext_ancestor";
  return entry.isRoot ? "root" : "ancestor";
}

function privateRole(entry) {
  return entry.isDir ? "private_dir" : "private_file";
}

function isWin32Cached(role, targetPath, isDir) {
  const entry = win32VerifiedSnapshots.get(cacheKey(role, targetPath));
  if (!entry || entry.isDir !== isDir) return false;
  const now = statWin32SnapshotSafe(targetPath);
  return win32SnapshotMatches(entry.snapshot, now);
}

function rememberWin32Verified(role, targetPath, isDir, beforeSnap) {
  if (!beforeSnap || beforeSnap.isDir !== isDir) return;
  const afterSnap = statWin32SnapshotSafe(targetPath);
  if (afterSnap && win32SnapshotMatches(beforeSnap, afterSnap)) {
    win32VerifiedSnapshots.set(cacheKey(role, targetPath), { isDir, snapshot: afterSnap });
  }
}

function forgetWin32Path(targetPath) {
  const norm = windowsForm(targetPath);
  for (const role of ["ext_root", "ext_ancestor", "root", "ancestor", "private_dir", "private_file"]) {
    win32VerifiedSnapshots.delete(`${role}:${norm}`);
  }
}

function listWin32StartupSiblings(parentDir) {
  const siblings = [];
  const names = [
    "manifest.json",
    "control.key",
    "control.sqlite3",
    "control.sqlite3-wal",
    "control.sqlite3-shm",
  ];
  let present;
  try { present = new Set(readdirSync(parentDir)); } catch { return siblings; }
  for (const name of names) {
    if (!present.has(name)) continue;
    const candidate = join(parentDir, name);
    try {
      const st = lstatSync(candidate, { bigint: true });
      if (!st.isSymbolicLink() && st.isFile() && st.nlink === 1n) {
        siblings.push({ path: candidate, isDir: false });
      }
    } catch { /* skip unreadable sibling; caller will fail closed if needed */ }
  }
  return siblings;
}

export function inspectWin32SecurityDefault(req, runPs = runWin32PowerShell) {
  const partitioned = partitionWin32AncestorsAndTargets(req.ancestors ?? [], req.privatePaths ?? []);
  const ancestors = partitioned.ancestors.filter(a => !isWin32Cached(ancestorRole(a), a.path, true));
  const privatePaths = partitioned.privatePaths.filter(p => !isWin32Cached(privateRole(p), p.path, p.isDir));
  if (ancestors.length === 0 && privatePaths.length === 0) {
    return { ok: true };
  }
  // Pre-verify known proxy startup siblings in the same parent dir in ONE PowerShell call
  // so loadProxyConfiguration + openControlStore share a single spawn on cold Windows boot.
  const seen = new Set(privatePaths.map(p => windowsForm(p.path)));
  const extraSiblings = [];
  if (privatePaths.length > 0 && req.includeStartupSiblings !== false) {
    const parent = privatePaths.find(p => p.isDir && windowsForm(p.path) !== windowsForm(findWin32StrictRoot(p.path) ?? ""))?.path
      ?? privatePaths.find(p => p.isDir)?.path;
    if (parent) {
      for (const sib of listWin32StartupSiblings(parent)) {
        const key = windowsForm(sib.path);
        if (!seen.has(key) && !isWin32Cached("private_file", sib.path, false)) {
          seen.add(key);
          extraSiblings.push(sib);
        }
      }
    }
  }
  // Capture pre-PS snapshots so post-PS caching refuses to store any path modified mid-check.
  const preAncestors = ancestors.map(a => ({ a, role: ancestorRole(a), before: statWin32SnapshotSafe(a.path) }));
  const prePrivate = [...privatePaths, ...extraSiblings].map(p => ({ p, role: privateRole(p), before: statWin32SnapshotSafe(p.path) }));
  const res = runPs(buildWin32SecurityScript(), {
    NEXUS_PROXY_ACL_REQ: JSON.stringify({
      ancestors,
      privatePaths: [...privatePaths, ...extraSiblings],
    }),
  });
  emitWin32Warnings(res?.warnings);
  if (res && res.ok === true) {
    for (const item of preAncestors) rememberWin32Verified(item.role, item.a.path, true, item.before);
    for (const item of prePrivate) rememberWin32Verified(item.role, item.p.path, item.p.isDir, item.before);
  }
  return res;
}

export function protectWin32FileDefault(path) {
  forgetWin32Path(path);
  const res = runWin32PowerShell(buildWin32ProtectScript(), {
    NEXUS_PROXY_ACL_PATH: path,
  });
  if (!res || res.ok !== true) refuse();
}

export function canonicalMatches(actual, expected, platform = process.platform) {
  return platform === "win32"
    ? windowsForm(actual) === windowsForm(expected)
    : actual === expected;
}

/** No-follow, bounded, owner-private file snapshot; errors never echo paths. */
export function readPrivateBytes(path, maximum, runtime = {}) {
  const platform = runtime.platform ?? process.platform;
  const isWin32 = platform === "win32";
  const inspectWin32Security = runtime.inspectWin32Security ?? inspectWin32SecurityDefault;
  let fd, bytes;
  try {
    if (typeof path !== "string" || !isAbsolute(path) || path.length > 4096) refuse();
    if (!canonicalMatches(realpathSync(path), path, platform)) refuse();
    const parent = dirname(path);
    let uid = null;
    if (isWin32) {
      const chain = collectWin32Ancestors(parent);
      const partitioned = partitionWin32AncestorsAndTargets(
        chain.slice(0, -1),
        [
          { path: parent, isDir: true },
          { path, isDir: false },
        ],
      );
      const verdict = inspectWin32Security(partitioned);
      if (!verdict || verdict.ok !== true) refuseWithWin32Diagnostic(verdict);
      fd = openSync(path, constants.O_RDONLY);
    } else {
      uid = requirePosixIdentity();
      assertPosixAncestors(parent, uid);
      privateFilePosix(lstatSync(parent, { bigint: true }), uid, true);
      fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    }
    const before = fstatSync(fd, { bigint: true });
    if (isWin32) {
      privateFileWin32(before, false);
    } else {
      privateFilePosix(before, uid, false);
    }
    if (before.size > BigInt(maximum) || !sameSnapshot(before, lstatSync(path, { bigint: true }))) refuse();
    bytes = Buffer.alloc(Number(before.size));
    let offset = 0;
    while (offset < bytes.length) {
      const count = readSync(fd, bytes, offset, bytes.length - offset, offset);
      if (!count) refuse();
      offset += count;
    }
    if (!sameSnapshot(before, fstatSync(fd, { bigint: true }))
        || !sameSnapshot(before, lstatSync(path, { bigint: true }))) refuse();
    return bytes;
  } catch (error) {
    bytes?.fill(0);
    if (error instanceof ProxyControlError && error.diagnostic) throw error;
    refuse();
  } finally {
    if (fd !== undefined) closeSync(fd);
  }
}
