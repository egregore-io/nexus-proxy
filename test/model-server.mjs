/**
 * `createModelServer` for the tests, for either version of the proxy.
 *
 * Without NEXUS_PROXY_TEST_PROGRAM it is the JavaScript function itself. With
 * it, the named program is started the way Nexus starts it, and this file plays
 * what surrounds it: Nexus on the signed control channel, the daemon on its
 * local socket, and TLS in front of the test's plain HTTP provider.
 *
 * Between the test's client and the program sits a relay in this process. It
 * reads which route a request names, so that the route can be opened in time,
 * and it holds the end of an answer back until the program has written its log
 * line about the request and the daemon has all events, which go their own
 * way, so that they are there when the test looks at them.
 * It changes no byte.
 */
import { createHash, randomBytes } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { connect, createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createServer as createTlsServer } from "node:tls";
import * as javascript from "../src/model-http.mjs";
import { proxyChild, controlClient } from "./process-control-fixture.mjs";
import { freePorts } from "./process-fixture.mjs";
import { fixtureTls } from "./tls-fixture.mjs";

/** For live text, which is neither logged nor written to disk. */
const SETTLE_MS = 60;
const LATEST_MS = 3_000;
const PRIME = "x-stand-in-prime", PRIME_TRACE = "tr_prime";
const PROTOCOLS = ["anthropic.messages", "openai.responses", "google.cloudcode", "openai.chat"];
const ROUTES = { claude: ["anthropic.messages", "claude"], codex: ["openai.responses", "codex/v1"] };
/** Settings that mean the same as leaving them out, or that only the test reads. */
const HARMLESS = new Set(["state", "upstreams", "allowLoopbackHttpForTests", "onEvent", "onLog", "proxyRequestEvaluator",
  "quotaObserver", "metricsCollector", "codexChatgptUpstream", "now"]);
/** The program has these values built in; a test may name them but not change them. */
const BUILT_IN = { degradedAlertThreshold: 3, degradedAlertWindowMs: 120_000, degradedAlertCooldownMs: 60_000 };
const hex = bytes => randomBytes(bytes).toString("hex");
const pause = ms => new Promise(resolve => setTimeout(resolve, ms));

let shared;
function tls() {
  if (!shared) {
    const directory = realpathSync(mkdtempSync(join(tmpdir(), "nexus-model-tls-")));
    process.once("exit", () => rmSync(directory, { recursive: true, force: true }));
    shared = { ...fixtureTls(directory), directory };
  }
  return shared;
}

/** Splits one direction of an HTTP/1.1 connection into messages. */
class Messages {
  constructor(onHead) { this.onHead = onHead; this.head = Buffer.alloc(0); this.left = null; }
  /** Returns true when `bytes` contains the end of a message. */
  push(bytes) {
    let ended = false;
    while (bytes.length) {
      if (this.left === null) {
        this.head = Buffer.concat([this.head, bytes]);
        const end = this.head.indexOf("\r\n\r\n");
        if (end < 0) return ended;
        const text = this.head.subarray(0, end).toString("latin1");
        bytes = this.head.subarray(end + 4); this.head = Buffer.alloc(0);
        const field = name => new RegExp(`\r\n${name}:[ \t]*([^\r]*)`, "i").exec(text)?.[1].trim();
        const interim = /^HTTP\/1\.1 1\d\d/.test(text);
        this.chunked = /chunked/i.test(field("transfer-encoding") ?? "");
        this.left = this.chunked ? Infinity : Number(field("content-length") ?? 0);
        this.tail = "";
        this.onHead(text, field);
        if (interim) { this.left = null; continue; }
        if (this.left === 0) { this.left = null; ended = true; }
      } else if (this.chunked) {
        // The last chunk ends the message; tests never send trailers.
        this.tail = (this.tail + bytes.toString("latin1")).slice(-7);
        if (this.tail.endsWith("\r\n0\r\n\r\n") || this.tail === "0\r\n\r\n") { this.left = null; ended = true; }
        return ended;
      } else {
        const part = Math.min(this.left, bytes.length);
        this.left -= part; bytes = bytes.subarray(part);
        if (this.left === 0) { this.left = null; ended = true; }
      }
    }
    return ended;
  }
}

function programServer(options) {
  const unknown = Object.keys(options).filter(name => !HARMLESS.has(name) && options[name] != null && options[name] !== BUILT_IN[name]);
  const limits = options.rateLimit;
  if (unknown.some(name => name !== "rateLimit") || limits && limits.enabled === true) {
    throw new Error(`the program has no setting for: ${unknown.join(", ")}`);
  }
  const { state, onEvent, onLog, proxyRequestEvaluator } = options;
  const root = realpathSync(mkdtempSync(join(tmpdir(), "nexus-model-program-")));
  chmodSync(root, 0o700);
  const home = process.env.NEXUS_HOME || join(root, "home");
  const key = Buffer.alloc(32, 0x5c), fakes = [], sockets = new Set();
  const routes = new Map(), bindings = new Map(), opening = new Map();
  let child, control, spoolRead = 0, answered = 0, closing, failure = null;

  const track = socket => { sockets.add(socket); socket.once("close", () => sockets.delete(socket)); socket.on("error", () => {}); };
  const free = async server => {
    server.listen(0, "127.0.0.1"); await new Promise(resolve => server.once("listening", resolve));
    return server.address().port;
  };

  /** TLS in front of a plain provider; one connection there for one here. */
  async function provider(origin) {
    const target = new URL(origin), { cert, key: tlsKey } = tls();
    const server = createTlsServer({ cert, key: tlsKey }, socket => {
      track(socket); socket.setNoDelay(true);
      let plain;
      socket.on("data", bytes => {
        // Any request on a connection that is used again may be a prime.
        if (bytes.includes(PRIME)) { socket.write("HTTP/1.1 204 No Content\r\n\r\n"); return; }
        if (!plain) {
          plain = connect(Number(target.port), target.hostname);
          track(plain); plain.setNoDelay(true); plain.pipe(socket);
          plain.on("drain", () => socket.resume()); plain.once("close", () => socket.destroy());
        }
        if (!plain.write(bytes)) socket.pause();
      });
      // The program closes both sides at once; the test must not see this side first.
      socket.once("close", () => setTimeout(() => plain?.destroy(), 20));
    });
    server.on("tlsClientError", () => {});
    fakes.push(server);
    return `https://127.0.0.1:${await free(server)}`;
  }

  /** A name the control channel accepts, and the way back to what the test used. */
  const names = new Map();
  const named = (value, kind) => {
    if (typeof value === "string" && /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(value)) return value;
    const stand = `${kind}_unset_${hex(4)}`; names.set(stand, value ?? null); return stand;
  };
  const original = value => names.has(value) ? names.get(value) : value;

  async function answerCall({ method, params }) {
    if (method === "proxy.event") {
      if (params.traceId === PRIME_TRACE) return { result: { accepted: true } };
      // The JavaScript server reports limits only when it is given an observer,
      // as the real program always is.
      if (params.kind === "quota_observed" && !options.quotaObserver && !options.metricsCollector
          && !routes.get(bindings.get(params.sessionId))?.path?.includes("/usage")) return { result: { accepted: true } };
      const event = { ...params, agentId: original(params.agentId), sessionId: original(params.sessionId) };
      onEvent?.(Object.freeze(event));
      return { result: { accepted: true } };
    }
    if (method === "account_binding.get") {
      const route = [...routes.values()].findLast(({ binding }) => binding.agentId === params.agentId && binding.harness === params.harness);
      const accountId = route && (route.onRecord === undefined ? route.binding.accountRef : route.onRecord);
      return { result: { bindings: accountId ? [{ ...params, accountId, status: "active" }] : [] } };
    }
    if (method !== "plugin.proxy.evaluate_request") return { error: { code: -32601, message: "unknown method" } };
    const { pluginToken: _token, accountComesWithLogin: _login, ...context } = params;
    context.agentId = original(context.agentId) ?? ""; context.sessionId = original(context.sessionId) ?? "";
    const route = routes.get(bindings.get(params.sessionId));
    if (!proxyRequestEvaluator || route?.priming) {
      // The JavaScript server without an evaluator sends the agent's own login
      // under the bound account. Here the daemon hands out that same login.
      const accountRef = route?.binding.accountRef;
      if (!accountRef) return { result: { allow: true, passthrough: true } };
      return { result: { allow: true, accountRef, headersSet: route.login ?? { "x-api-key": "sk-stand-in" } } };
    }
    try {
      const decision = await proxyRequestEvaluator(context) ?? null;
      // What the test's plugin knows of attaching and taking away, Nexus has on record.
      if (route && decision?.allow !== false && (decision?.accountRef || decision?.passthrough === true)) route.onRecord = decision.accountRef ?? null;
      const address = /^(http:\/\/127\.0\.0\.1:\d+)(.*)$/s.exec(decision?.upstreamOverride ?? "");
      if (!address) return { result: decision };
      return { result: { ...decision, upstreamOverride: await provider(address[1]) + address[2] } };
    }
    catch (error) { return { error: { code: -32000, message: String(error?.message ?? error) } }; }
  }

  function daemon() {
    const server = createServer(socket => {
      track(socket);
      let data = Buffer.alloc(0);
      socket.on("data", async bytes => {
        data = Buffer.concat([data, bytes]);
        if (data.length < 4 || data.length < 4 + data.readUInt32BE(0)) return;
        const request = JSON.parse(data.subarray(4, 4 + data.readUInt32BE(0))); data = Buffer.alloc(0);
        let reply;
        try { reply = await answerCall(request.call); } catch (error) { failure ??= error; reply = { result: null }; }
        const body = Buffer.from(JSON.stringify({ version: 1, requestId: request.requestId, ...reply }));
        const size = Buffer.alloc(4); size.writeUInt32BE(body.length);
        if (!socket.destroyed) socket.end(Buffer.concat([size, body]));
      });
    });
    fakes.push(server);
    const path = join(root, "daemon.sock");
    return new Promise(resolve => server.listen(path, () => {
      writeFileSync(join(root, "endpoint.json"), JSON.stringify({ version: 1, path, token: "fixture-daemon-token" }), { mode: 0o600 });
      resolve();
    }));
  }

  function readSpool() {
    const file = join(home, "logs", "spool-proxy.jsonl");
    if (!onLog || !existsSync(file)) return;
    const lines = readFileSync(file, "utf8").split("\n").filter(Boolean);
    for (const line of lines.slice(spoolRead).map(text => JSON.parse(text))) if (line.trace_id !== PRIME_TRACE) onLog(line);
    spoolRead = lines.length;
  }

  /** One more request is over: wait for what the program has to say about it. */
  async function reported() {
    const expected = ++answered, latest = Date.now() + LATEST_MS;
    const spool = join(home, "logs", "spool-proxy.jsonl"), queue = join(root, "state", "daemon-events.queue.jsonl");
    const text = file => existsSync(file) ? readFileSync(file, "utf8") : "";
    const lines = () => text(spool).split("\n").filter(line => line.includes('"proxy.model.request"') && !line.includes(`"${PRIME_TRACE}"`)).length;
    while ((lines() < expected || text(queue)) && Date.now() < latest) await pause(5);
    await pause(SETTLE_MS);
    readSpool();
  }

  async function start() {
    const upstreams = {};
    for (const protocol of PROTOCOLS) {
      const given = options.upstreams[protocol];
      if (given) upstreams[protocol] = { origin: await provider(given.origin), basePath: given.basePath };
    }
    await daemon();
    const [modelPort, controlPort] = await freePorts(2);
    const files = { manifestPath: join(root, "manifest.json"), controlKeyPath: join(root, "control.key"), stateDirectory: join(root, "state") };
    mkdirSync(files.stateDirectory, { mode: 0o700 });
    writeFileSync(files.controlKeyPath, key, { mode: 0o600 });
    const manifest = Buffer.from(JSON.stringify({ pluginInterface: 1, id: "nexus-proxy", package: "@egregore/nexus-proxy",
      version: "0.0.0-dev.1", controlEndpoint: { transport: "http", host: "127.0.0.1", port: controlPort },
      modelListener: { scheme: "http", host: "127.0.0.1", port: modelPort },
      capabilities: ["model.proxy", "health"], protocols: Object.keys(upstreams) }));
    writeFileSync(files.manifestPath, manifest, { mode: 0o600 });
    const configuration = { pluginInterface: 1, grantId: "2b".repeat(16),
      manifestDigest: createHash("sha256").update(manifest).digest("hex"), ...files, upstreams,
      daemonEndpointPath: join(root, "endpoint.json") };
    const path = join(root, "config.json");
    writeFileSync(path, JSON.stringify(configuration), { mode: 0o600 });
    const fixture = { path, directory: root, configuration, key, controlPort, modelPort };
    child = await proxyChild(fixture, { ca: tls().ca, env: { NEXUS_HOME: home } });
    control = controlClient(fixture, child);
    await call("health", {}, { instanceId: null });
    return modelPort;
  }

  async function call(operation, payload, options) {
    const reply = await control.send(operation, payload, options);
    if (reply.status !== 200) throw new Error(`control ${operation}: ${JSON.stringify(reply.payload)}`);
    return reply.payload;
  }

  /** Open the route of a token as soon as the test's state admits a request on it. */
  async function open(token, harness, permit, login, leaseMs = 60_000) {
    const given = permit.binding ?? permit.claim().binding;
    const [protocol, routeSuffix] = ROUTES[given.harness ?? harness];
    const binding = {
      bindingId: /^[0-9a-f]{32}$/.test(given.bindingId ?? "") ? given.bindingId : hex(16),
      agentId: named(given.agentId, "agent"), sessionId: named(given.sessionId, "session"),
      runtimeId: named(given.runtimeId, "runtime"), incarnation: given.incarnation ?? 1,
      launchGeneration: given.launchGeneration ?? 1, harness: given.harness ?? harness,
      ...(given.accountRef ? { accountRef: given.accountRef } : {}),
    };
    const route = { token, binding, login, confirmed: false, nativeInstanceDigest: hex(32) };
    await call("launch", { binding, routeToken: token, protocol, routeSuffix, nativeInstanceDigest: null,
      ownershipRevision: 1, leaseExpiresAtMs: Date.now() + leaseMs });
    await call("renew", { bindingId: binding.bindingId, ownershipRevision: 1,
      nativeInstanceDigest: route.nativeInstanceDigest, leaseExpiresAtMs: Date.now() + leaseMs });
    routes.set(token, route); bindings.set(binding.sessionId, token);
    return route;
  }

  async function confirm(route) {
    const { bindingId } = route.binding;
    const { witness } = await call("witness.next", { bindingId, afterWitnessId: null, waitMs: 1_500 });
    if (!witness) throw new Error("the program asked for no confirmation");
    await call("witness.ack", { bindingId, ownershipRevision: 1, witnessId: witness.witnessId });
    route.confirmed = true;
    return witness.payloadDigest;
  }

  /** Use up the first request of a route, for tests of a route in use. */
  async function prime(route, port) {
    // A side call: it takes no place in the conversation.
    const body = '{"metadata":{"subagent":true}}';
    route.priming = true;
    const [, suffix] = ROUTES[route.binding.harness], path = suffix === "claude" ? "claude/v1/messages" : "codex/v1/responses";
    const sent = new Promise((resolve, reject) => {
      const socket = connect(port, "127.0.0.1"); track(socket);
      socket.once("error", reject); socket.once("close", resolve); socket.resume();
      // A route counts the account of its first request, so this one asks too.
      socket.write(`POST /a/${route.token}/${path} HTTP/1.1\r\nhost: x\r\n${PRIME}: 1\r\nx-nexus-trace-id: ${PRIME_TRACE}\r\ncontent-length: ${body.length}\r\nconnection: close\r\n\r\n${body}`);
    });
    await confirm(route); await sent;
    route.priming = false;
  }

  async function forget(route) {
    if (routes.get(route.token) !== route) return;
    routes.delete(route.token); opening.delete(route.token);
    await call("retire", { bindingId: route.binding.bindingId, ownershipRevision: 1, reason: "stopped" }).catch(() => {});
  }

  const server = createServer({ pauseOnConnect: false }, socket => {
    track(socket); socket.setNoDelay(true);
    const requests = []; let current = null, queue = Promise.resolve(), out = Promise.resolve();
    const program = connect(port, "127.0.0.1"); track(program); program.setNoDelay(true);

    const admit = (head, field) => {
      const [, token, harness] = /^\S+ \/a\/([0-9a-f]{64})\/([a-z]+)\//.exec(head) ?? [];
      if (!token || !ROUTES[harness]) return null;
      const controller = new AbortController();
      const wanted = typeof state.requiresPayloadDigest === "function" ? state.requiresPayloadDigest(token) : true;
      const logins = ["authorization", "x-api-key"].map(name => [name, field(name)]).filter(([, value]) => value);
      return { token, harness, controller, wanted, path: head.split(" ")[1], digest: "0".repeat(64), route: routes.get(token),
        login: logins.length ? Object.fromEntries(logins) : undefined };
    };

    const incoming = new Messages((head, field) => { requests.push({ head, field }); });
    let held = [];
    const flushRequest = async (request, bytes) => {
      const entry = admit(request.head, request.field);
      current = entry;
      if (!entry) { program.write(bytes); return; }
      const split = bytes.indexOf("\r\n\r\n") + 4, payload = bytes.subarray(split);
      const chunked = /chunked/i.test(request.field("transfer-encoding") ?? "");
      if (entry.wanted && !chunked) entry.digest = createHash("sha256").update(payload).digest("hex");
      const pending = state.admitModelRequest(entry.token, entry.digest, { signal: entry.controller.signal, expectedHarness: entry.harness });
      let permit;
      try { permit = await pending; }
      catch (error) {
        // The program has to come to the same refusal by itself: for a route
        // that has run out, or for one that was never opened.
        if (error?.code === "proxy_route_expired" && !entry.route) {
          await open(entry.token, entry.harness, { binding: { harness: entry.harness } }, undefined, 150);
          await pause(160);
        }
        program.write(bytes); return;
      }
      entry.permit = permit;
      if (!entry.route) {
        // Several first requests may come at once; one of them opens the route.
        if (!opening.has(entry.token)) opening.set(entry.token, (async () => {
          const route = await open(entry.token, entry.harness, permit, entry.login);
          if (!entry.wanted || chunked) await prime(route, port);
          return route;
        })());
        entry.route = await opening.get(entry.token);
      }
      entry.route.login = entry.login; entry.route.path = entry.path;
      permit.signal?.addEventListener("abort", () => { if (!entry.done) void forget(entry.route); }, { once: true });
      program.write(bytes);
      // A request on the wrong program is refused before any confirmation.
      if (!entry.route.confirmed && entry.route.binding.harness === entry.harness) {
        const reported = await confirm(entry.route);
        if (!chunked && reported !== createHash("sha256").update(payload).digest("hex")) failure ??= new Error("the program reported another digest");
      }
    };

    socket.on("data", bytes => {
      // Whole requests are held until their route is open; a request on a
      // streaming route passes as it comes once its head is known.
      held.push(bytes);
      const ended = incoming.push(bytes);
      if (!ended) return;
      const request = requests.shift(), whole = Buffer.concat(held); held = [];
      queue = queue.then(() => flushRequest(request, whole)).catch(error => { failure ??= error; socket.destroy(); });
    });
    socket.once("close", () => { current?.controller.abort(); program.destroy(); });

    const outgoing = new Messages(() => {});
    program.on("data", bytes => {
      const ended = outgoing.push(bytes), entry = current;
      if (!ended) { out = out.then(() => { if (!socket.destroyed) socket.write(bytes); }); return; }
      out = out.then(async () => {
        await (entry ? reported() : pause(SETTLE_MS));
        if (entry) { entry.done = true; entry.permit?.release?.(); }
        if (!socket.destroyed) socket.write(bytes);
      });
    });
    program.once("close", () => {
      out = out.then(async () => {
        const entry = current;
        if (entry && !entry.done) { entry.done = true; entry.permit?.release?.(); await reported(); socket.destroy(); }
        else socket.end();
      });
    });
  });

  let port;
  const listen = server.listen.bind(server);
  server.listen = (...input) => { start().then(value => { port = value; listen(...input); }, error => server.emit("error", error)); return server; };
  server.closeAllConnections = () => { for (const socket of sockets) socket.destroy(); };
  server.closeModel = () => closing ??= (async () => {
    await child?.close();
    await pause(20);
    readSpool();
    server.closeAllConnections();
    for (const fake of fakes) fake.close();
    rmSync(root, { recursive: true, force: true });
    if (failure) throw failure;
  })();
  return server;
}

export const createModelServer = options =>
  process.env.NEXUS_PROXY_TEST_PROGRAM ? programServer(options) : javascript.createModelServer(options);
