/**
 * Runs a test file once more inside a network of its own, where the given
 * names lead to this computer and nothing else can be reached. Linux only.
 */
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

export const inside = Boolean(process.env.NEXUS_PROXY_OWN_NETWORK);

/**
 * The proxy trusts only folders of its user or of root. Inside, the real root
 * is a stranger, so the same folders are put under a new top folder.
 */
const ENTER = `set -e
root=$1; hosts=$2; shift 2
mount -t tmpfs tmpfs "$root"
for path in /*; do
  if [ -L "$path" ]; then cp -P "$path" "$root$path"
  elif [ -d "$path" ]; then mkdir "$root$path"; mount --rbind "$path" "$root$path"; fi
done
mkdir -m 700 "$root/own-tmp"
mount --bind "$hosts" "$root/etc/hosts"
ip link set lo up
exec /usr/sbin/chroot "$root" "$@"`;

export function runInside(file, names) {
  const folder = mkdtempSync(join(tmpdir(), "nx-net-")), hosts = `${folder}.hosts`;
  try {
    writeFileSync(hosts, `127.0.0.1 localhost ${names.join(" ")}\n`);
    const { NODE_TEST_CONTEXT: _outer, ...env } = process.env;
    return spawnSync("unshare", ["-rnm", "sh", "-c", ENTER, "sh", folder, hosts, process.execPath, "--no-warnings", "--test-reporter=tap", file],
      { env: { ...env, NEXUS_PROXY_OWN_NETWORK: "1", TMPDIR: "/own-tmp" }, encoding: "utf8", timeout: 60_000 });
  } finally { rmSync(folder, { recursive: true, force: true }); rmSync(hosts, { force: true }); }
}
