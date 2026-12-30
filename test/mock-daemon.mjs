import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";

export async function startMockDaemon(t, handler) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "nx-mock-"));
  const socketPath = path.join(dir, "daemon.sock");
  const token = "boot-test-token";
  const server = net.createServer((sock) => {
    const chunks = [];
    let totalLen = 0;
    let expectedLen = null;
    sock.on("data", (chunk) => {
      chunks.push(chunk);
      totalLen += chunk.length;
      if (expectedLen === null && totalLen >= 4) {
        expectedLen = Buffer.concat(chunks, totalLen).readUInt32BE(0);
      }
      if (expectedLen !== null && totalLen >= 4 + expectedLen) {
        const req = JSON.parse(Buffer.concat(chunks, totalLen).subarray(4, 4 + expectedLen).toString("utf8"));
        const resp = handler(req, token);
        const body = Buffer.from(JSON.stringify(resp), "utf8");
        const header = Buffer.alloc(4);
        header.writeUInt32BE(body.length, 0);
        sock.end(Buffer.concat([header, body]));
      }
    });
  });
  await new Promise((resolve) => server.listen(socketPath, resolve));
  fs.writeFileSync(
    path.join(dir, "daemon-ipc-endpoint.json"),
    JSON.stringify({ version: 1, path: socketPath, token }),
    { mode: 0o600 },
  );
  t.after(() => {
    server.close();
    fs.rmSync(dir, { recursive: true, force: true });
  });
  return { nexusHome: dir, token };
}
