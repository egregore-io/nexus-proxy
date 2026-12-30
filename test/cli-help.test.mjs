import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { proxyProgram } from "./proxy-program.mjs";

function run(args, env = {}) {
  return spawnSync(...proxyProgram(args), {
    encoding: "utf8", timeout: 5000, env: { HOME: "/nonexistent", ...env },
  });
}

test("operator help loads the server modules without starting the proxy", () => {
  for (const flag of ["--help", "-h"]) {
    const result = run([flag]);
    assert.equal(result.status, 0, result.stderr);
    assert.match(result.stdout, /^Usage: nexus proxy --config <path>/);
  }
  assert.equal(run(["--help", "extra"]).status, 1);
});

test("help ignores unrelated session environment variables", () => {
  const result = run(["--help"], { NEXUS_SESSION_ID: "test-session" });
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /^Usage: nexus proxy --config <path>/);
});
