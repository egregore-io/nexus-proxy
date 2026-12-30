#!/usr/bin/env node
// Assemble the release package directory by staging the compiled native Rust proxy
// binary alongside the retained JS rollback entry, verifying `--help`, and optionally
// rendering `nexus-plugin.json` with platform-correct binary paths and SHA-256 digests.

import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  chmodSync,
  copyFileSync,
  existsSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const args = process.argv.slice(2);

function flagValue(name) {
  const idx = args.indexOf(name);
  if (idx === -1) return null;
  const val = args[idx + 1];
  if (!val || val.startsWith("--")) {
    throw new Error(`missing value for ${name}`);
  }
  return val;
}

const isWin = flagValue("--platform")
  ? flagValue("--platform").startsWith("win")
  : process.platform === "win32";
const exeSuffix = isWin ? ".exe" : "";
const binName = `nexus-proxy${exeSuffix}`;
const wrongBinName = isWin ? "nexus-proxy" : "nexus-proxy.exe";
const srcBin = resolve(flagValue("--binary") ?? join(ROOT, "target", "release", binName));
const binDir = join(ROOT, "bin");
const dstBin = join(binDir, binName);
const wrongDstBin = join(binDir, wrongBinName);
const jsEntry = join(binDir, "nexus-proxy.mjs");
const outManifest = flagValue("--out-manifest");
const verifyHelp = !args.includes("--skip-help-check");

if (!existsSync(srcBin)) {
  throw new Error(`compiled native proxy binary not found: ${srcBin}`);
}
if (!existsSync(jsEntry)) {
  throw new Error(`retained JS rollback entry not found: ${jsEntry}`);
}

// Keep only the target platform's native binary next to the retained JS rollback entry.
if (existsSync(wrongDstBin)) {
  rmSync(wrongDstBin);
}
copyFileSync(srcBin, dstBin);
if (!isWin) {
  chmodSync(dstBin, 0o755);
}

if (verifyHelp) {
  const helpEnv = {};
  for (const key of [
    "PATH",
    "HOME",
    "SystemRoot",
    "SYSTEMDRIVE",
    "WINDIR",
    "COMSPEC",
    "TEMP",
    "TMP",
    "USERPROFILE",
  ]) {
    if (process.env[key]) helpEnv[key] = process.env[key];
  }
  const helpOut = execFileSync(dstBin, ["--help"], {
    encoding: "utf8",
    env: helpEnv,
    stdio: ["ignore", "pipe", "pipe"],
    timeout: 5000,
  });
  if (!helpOut.trim()) {
    throw new Error(`${binName} --help produced empty output`);
  }
}

const sha256 = (filePath) =>
  createHash("sha256").update(readFileSync(filePath)).digest("hex");

const templatePath = join(ROOT, "nexus-plugin.json.template");
const template = JSON.parse(readFileSync(templatePath, "utf8"));
const binaryRel = `bin/${binName}`;
const manifest = {
  ...template,
  binary: binaryRel,
  files: {},
};

for (const rawKey of Object.keys(template.files ?? {})) {
  const key = rawKey === "bin/nexus-proxy" ? binaryRel : rawKey;
  const fullPath = join(ROOT, key);
  if (!existsSync(fullPath)) {
    throw new Error(`manifest file missing from package: ${key}`);
  }
  manifest.files[key] = sha256(fullPath);
}

if (outManifest) {
  writeFileSync(resolve(outManifest), `${JSON.stringify(manifest, null, 2)}\n`, "utf8");
}

// Keep package.json bin["nexus-proxy"] aligned with the platform-staged binary
// so downstream validators (e.g. Nexus isValidProxyDir) resolve the exact path.
const packageJsonPath = join(ROOT, "package.json");
const pkg = JSON.parse(readFileSync(packageJsonPath, "utf8"));
if (!pkg.bin || typeof pkg.bin !== "object") {
  throw new Error("package.json is missing bin object");
}
if (pkg.bin["nexus-proxy"] !== binaryRel) {
  pkg.bin["nexus-proxy"] = binaryRel;
  writeFileSync(packageJsonPath, `${JSON.stringify(pkg, null, 2)}\n`, "utf8");
}

console.log(
  JSON.stringify({
    platform: isWin ? "win32" : process.platform,
    binary: binaryRel,
    packageBin: pkg.bin["nexus-proxy"],
    binarySha256: manifest.files[binaryRel],
    jsRollback: "bin/nexus-proxy.mjs",
    jsRollbackSha256: manifest.files["bin/nexus-proxy.mjs"],
    files: Object.keys(manifest.files),
  }),
);
