import assert from "node:assert/strict";
import { chmodSync, readFileSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { join } from "node:path";

// Executed only within the test: disposable keys are never committed or reused.
export function fixtureTls(directory, { names = [] } = {}) {
  const ca = join(directory, "fixture-ca.pem"), caKey = join(directory, "fixture-ca.key");
  const cert = join(directory, "fixture-leaf.pem"), key = join(directory, "fixture-leaf.key");
  const csr = join(directory, "fixture-leaf.csr"), extensions = join(directory, "fixture-leaf.ext");
  const run = args => {
    const child = spawnSync("/usr/bin/openssl", args, { cwd: directory,
      env: { PATH: "/usr/bin:/bin", HOME: directory, LANG: "C", LC_ALL: "C" },
      timeout: 3000, maxBuffer: 65536, stdio: ["ignore", "pipe", "pipe"] });
    // Never include generated private material or raw tool output in failures.
    assert.equal(child.error, undefined, "fixture certificate command completes");
    assert.equal(child.status, 0, "fixture certificate command succeeds");
  };
  run(["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
    "-keyout", caKey, "-out", ca, "-days", "1", "-sha256", "-subj", "/CN=Nexus disposable test CA",
    "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign"]);
  run(["req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
    "-keyout", key, "-out", csr, "-subj", "/CN=127.0.0.1", "-sha256"]);
  writeFileSync(extensions, `subjectAltName=${["IP:127.0.0.1", ...names.map(name => `DNS:${name}`)].join(",")}\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n`, { mode: 0o600 });
  run(["x509", "-req", "-in", csr, "-CA", ca, "-CAkey", caKey, "-CAcreateserial",
    "-out", cert, "-days", "1", "-sha256", "-extfile", extensions]);
  for (const path of [ca, caKey, cert, key, csr, extensions]) chmodSync(path, 0o600);
  return { ca, cert: readFileSync(cert), key: readFileSync(key) };
}
