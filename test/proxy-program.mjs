import { fileURLToPath } from "node:url";

const script = fileURLToPath(new URL("../bin/nexus-proxy.mjs", import.meta.url));

/**
 * The command that starts the proxy under test: the JavaScript version, or the
 * program named by NEXUS_PROXY_TEST_PROGRAM (an absolute path to an executable).
 */
export function proxyProgram(args) {
  const program = process.env.NEXUS_PROXY_TEST_PROGRAM;
  return program ? [program, args] : [process.execPath, [script, ...args]];
}
