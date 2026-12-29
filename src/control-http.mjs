import { createHash, randomBytes } from "node:crypto";
import { createServer } from "node:http";
import { installHttpSocketLimits } from "./http-limits.mjs";
import {
  CONTROL_HEADER, ControlReplayFence, MAX_BODY_BYTES, MAX_PROOF_BYTES,
  ProxyControlError, signControl, verifyCoreControl,
} from "./control-auth.mjs";
import { CONTROL_OPERATIONS, REFUSAL_CODES, validateResponse } from "./protocol.mjs";

const HEADER_LIMIT = 16_384;
const checkedHeaders = new Set([CONTROL_HEADER, "content-length", "content-type", "transfer-encoding"]);
const failure = code => ({ error: { code } });
const codeOf = error => REFUSAL_CODES.includes(error?.code) ? error.code : "proxy_unavailable";
const refuse = code => { throw new ProxyControlError(code); };
const statusOf = code => code === "proxy_capacity" ? 429
  : code === "proxy_unavailable" ? 503 : code === "proxy_protocol_invalid" ? 400 : 409;

function requestHeaders(req) {
  if (req.method !== "POST" || !CONTROL_OPERATIONS.some(op => req.url === `/nexus/v1/${op}`)) {
    refuse("proxy_protocol_invalid");
  }
  if (!["127.0.0.1", "::ffff:127.0.0.1"].includes(req.socket?.remoteAddress)) refuse("proxy_auth_failed");
  if (!Array.isArray(req.rawHeaders) || req.rawHeaders.length % 2) refuse("proxy_protocol_invalid");
  const headers = new Map();
  let size = Buffer.byteLength(`${req.method} ${req.url} HTTP/${req.httpVersion}\r\n`) + 2;
  for (let index = 0; index < req.rawHeaders.length; index += 2) {
    const name = req.rawHeaders[index], value = req.rawHeaders[index + 1];
    if (typeof name !== "string" || typeof value !== "string") refuse("proxy_protocol_invalid");
    size += Buffer.byteLength(name) + Buffer.byteLength(value) + 4;
    if (size > HEADER_LIMIT) refuse("proxy_protocol_invalid");
    const lower = name.toLowerCase();
    if (lower === "expect" || lower === "upgrade" || lower === "transfer-encoding"
        || checkedHeaders.has(lower) && headers.has(lower)) refuse("proxy_protocol_invalid");
    headers.set(lower, value);
  }
  const length = headers.get("content-length"), proof = headers.get(CONTROL_HEADER);
  if (!/^(?:0|[1-9]\d*)$/.test(length ?? "") || Number(length) > MAX_BODY_BYTES
      || !/^application\/json(?:\s*;\s*charset=utf-8)?$/i.test(headers.get("content-type") ?? "")
      || typeof proof !== "string" || proof.length > Math.ceil(MAX_PROOF_BYTES * 4 / 3)) {
    refuse("proxy_protocol_invalid");
  }
  return { length: Number(length), proof };
}

function readBody(req, length, signal) {
  return new Promise((resolve, reject) => {
    const body = Buffer.alloc(length);
    let offset = 0, settled = false;
    const cleanup = () => {
      req.off("data", data); req.off("end", end); req.off("error", error);
      req.off("aborted", aborted); signal.removeEventListener("abort", aborted);
    };
    const finish = errorValue => {
      if (settled) return;
      settled = true; cleanup();
      if (errorValue) { body.fill(0); reject(errorValue); } else resolve(body);
    };
    const error = () => finish(new ProxyControlError("proxy_protocol_invalid"));
    const aborted = () => finish(new ProxyControlError(signal.aborted ? "proxy_unavailable" : "proxy_protocol_invalid"));
    const data = chunk => {
      if (!(chunk instanceof Uint8Array) || offset + chunk.byteLength > length) { error(); return; }
      body.set(chunk, offset); offset += chunk.byteLength;
    };
    const end = () => offset !== length || !req.complete ? error() : finish();
    req.on("data", data); req.once("end", end); req.once("error", error); req.once("aborted", aborted);
    signal.addEventListener("abort", aborted, { once: true });
    if (signal.aborted) aborted();
  });
}

function waitFor(promise, signal) {
  return new Promise((resolve, reject) => {
    let settled = false;
    const finish = (callback, value) => {
      if (settled) return;
      settled = true; signal.removeEventListener("abort", abort); callback(value);
    };
    const abort = () => finish(reject, new ProxyControlError("proxy_unavailable"));
    signal.addEventListener("abort", abort, { once: true });
    if (signal.aborted) abort();
    promise.then(value => finish(resolve, value), error => finish(reject, error));
  });
}

function output(operation, value) {
  validateResponse(operation, value);
  const json = JSON.stringify(value);
  if (Buffer.byteLength(json) > MAX_BODY_BYTES) refuse("proxy_unavailable");
  // Keep only a validated value, detached from mutable state callback objects.
  return { json, code: Object.hasOwn(value, "error") ? value.error.code : null };
}

/** Library handler only: the embedding server owns binding and HTTP parser policy. */
export function createControlHandler({ grantId, manifestDigest, key, instanceId, state,
  clock = Date.now, maximumRequests = 64, requestTimeoutMs = 10_000, maximumOperations = 1024 } = {}) {
  if (!/^[0-9a-f]{32}$/.test(grantId ?? "") || !/^[0-9a-f]{64}$/.test(manifestDigest ?? "")
      || !/^[0-9a-f]{32}$/.test(instanceId ?? "") || !(key instanceof Uint8Array) || key.byteLength !== 32
      || typeof state?.execute !== "function" || typeof state?.readEpoch !== "function"
      || typeof state?.assertOpen !== "function" || typeof state?.validateAcknowledgement !== "function"
      || typeof clock !== "function"
      || !Number.isSafeInteger(maximumRequests) || maximumRequests < 1 || maximumRequests > 4096
      || !Number.isSafeInteger(maximumOperations) || maximumOperations < 1 || maximumOperations > 65_536
      || !Number.isSafeInteger(requestTimeoutMs) || requestTimeoutMs < 1 || requestTimeoutMs > 120_000) {
    refuse("proxy_protocol_invalid");
  }
  const secret = Buffer.from(key), replayFence = new ControlReplayFence({ maximum: 4096 });
  const operations = new Map(), requests = new Set(), executions = new Set(), sockets = new WeakSet();
  let closed = false, closing;
  const epoch = () => {
    const value = state.readEpoch();
    if (!Number.isSafeInteger(value) || value < 0) refuse("proxy_unavailable");
    return value;
  };
  state.assertOpen(); epoch();

  function generic(res, code = "proxy_protocol_invalid") {
    if (res.destroyed || res.writableEnded) return;
    const json = JSON.stringify(failure(code));
    res.writeHead(statusOf(code), { "content-type": "application/json", "content-length": Buffer.byteLength(json),
      "connection": "close", "cache-control": "no-store" });
    res.end(json);
  }

  async function operate(verified, bodyHash, signal) {
    const { proof, payload } = verified;
    const operationKey = `${proof.coreEpoch}:${proof.requestId}`;
    let entry = operations.get(operationKey);
    if (entry && (entry.operation !== proof.operation || entry.hash !== bodyHash)) refuse("proxy_binding_conflict");
    if (!entry) {
      // Evict completed operations whose signed envelope has expired (verifyEnvelope
      // rejects expired envelopes before operate(), so spent IDs cannot replay once
      // expiresAtMs <= nowMs). Active or still-valid entries remain bounded by maximumOperations.
      const nowMs = clock();
      for (const [key, candidate] of operations) {
        if (candidate.done && candidate.waiters === 0 && candidate.expiresAtMs <= nowMs) {
          operations.delete(key);
        }
      }
      if (operations.size >= maximumOperations) refuse("proxy_capacity");
      const controller = new AbortController();
      entry = {
        operation: proof.operation,
        hash: bodyHash,
        controller,
        waiters: 0,
        done: false,
        expiresAtMs: proof.expiresAtMs,
        promise: null,
      };
      operations.set(operationKey, entry);
      entry.promise = (async () => {
        try {
          state.assertOpen();
          if (epoch() > proof.coreEpoch) refuse("proxy_epoch_stale");
          const execution = Promise.resolve().then(() => {
            if (controller.signal.aborted) refuse("proxy_unavailable");
            return state.execute(proof.operation, payload, { coreEpoch: proof.coreEpoch,
              signal: controller.signal, requestId: proof.requestId });
          });
          executions.add(execution);
          execution.then(() => executions.delete(execution), () => executions.delete(execution));
          return output(proof.operation, await waitFor(execution, controller.signal));
        } catch (error) {
          return output(proof.operation, failure(codeOf(error)));
        } finally { entry.done = true; entry.controller = null; }
      })();
    }
    entry.waiters++;
    try { return await waitFor(entry.promise, signal); }
    finally {
      entry.waiters--;
      if (!entry.done && entry.waiters === 0) entry.controller.abort();
    }
  }

  async function run(req, res, request) {
    let verified, body;
    try {
      const headers = requestHeaders(req);
      state.assertOpen();
      body = await readBody(req, headers.length, request.controller.signal);
      verified = verifyCoreControl({ header: headers.proof, method: "POST", path: req.url, status: null,
        body, key: secret, expected: { grantId, manifestDigest, instanceId, minimumCoreEpoch: epoch(),
          allowHealthDiscovery: true }, nowMs: clock(), replayFence });
      const hash = createHash("sha256").update(body).digest("hex");
      body.fill(0); body = undefined;
      let result;
      try { result = await operate(verified, hash, request.controller.signal); }
      catch (error) { result = output(verified.proof.operation, failure(codeOf(error))); }
      respond(req, res, verified, result);
    } catch (error) {
      if (verified) respond(req, res, verified, output(verified.proof.operation, failure(codeOf(error))));
      else if (error?.code === "proxy_epoch_stale" && error?.authenticatedContext) {
        respondEpochStale(req, res, error.authenticatedContext);
      } else generic(res, "proxy_protocol_invalid");
    } finally { body?.fill(0); }
  }

  function respondEpochStale(req, res, { proof, messageDigest }) {
    if (res.destroyed || res.writableEnded) return;
    try {
      const result = output(proof.operation, failure("proxy_epoch_stale"));
      const status = statusOf("proxy_epoch_stale");
      const nowMs = clock();
      const signed = signControl({
        method: "POST",
        path: req.url,
        body: Buffer.from(result.json),
        key: secret,
        proof: {
          pluginInterface: 1,
          direction: "plugin-to-core",
          grantId,
          manifestDigest,
          requestId: proof.requestId,
          issuedAtMs: nowMs,
          expiresAtMs: nowMs + 30_000,
          nonce: randomBytes(16).toString("hex"),
          instanceId,
          coreEpoch: proof.coreEpoch,
          operation: proof.operation,
          status,
          requestDigest: messageDigest,
        },
      });
      res.writeHead(status, {
        "content-type": "application/json",
        "content-length": signed.body.byteLength,
        [CONTROL_HEADER]: signed.header,
        "connection": "close",
        "cache-control": "no-store",
      });
      res.end(signed.body);
    } catch { generic(res, "proxy_unavailable"); }
  }

  function respond(req, res, verified, result) {
    if (res.destroyed || res.writableEnded) return;
    try {
      try {
        state.assertOpen();
        if (epoch() !== verified.proof.coreEpoch) refuse("proxy_epoch_stale");
        if (!result.code) {
          const validation = state.validateAcknowledgement(verified.proof.operation, verified.payload,
            JSON.parse(result.json), { coreEpoch: verified.proof.coreEpoch });
          if (validation && typeof validation.then === "function") {
            Promise.resolve(validation).catch(() => {});
            refuse("proxy_unavailable");
          }
          state.assertOpen();
          if (epoch() !== verified.proof.coreEpoch) refuse("proxy_epoch_stale");
        }
      } catch (error) { result = output(verified.proof.operation, failure(codeOf(error))); }
      const status = result.code ? statusOf(result.code) : 200;
      const nowMs = clock();
      const signed = signControl({ method: "POST", path: req.url, body: Buffer.from(result.json), key: secret,
        proof: { pluginInterface: 1, direction: "plugin-to-core", grantId, manifestDigest,
          requestId: verified.proof.requestId, issuedAtMs: nowMs, expiresAtMs: nowMs + 30_000,
          nonce: randomBytes(16).toString("hex"), instanceId, coreEpoch: verified.proof.coreEpoch,
          operation: verified.proof.operation, status, requestDigest: verified.messageDigest } });
      res.writeHead(status, { "content-type": "application/json", "content-length": signed.body.byteLength,
        [CONTROL_HEADER]: signed.header, "connection": "close", "cache-control": "no-store" });
      res.end(signed.body);
    } catch { generic(res, "proxy_unavailable"); }
  }

  function handler(req, res) {
    if (closed || requests.size >= maximumRequests || sockets.has(req.socket)) {
      generic(res, closed ? "proxy_unavailable" : "proxy_capacity"); return;
    }
    sockets.add(req.socket);
    const controller = new AbortController();
    const request = { controller, promise: null };
    requests.add(request);
    const abort = () => controller.abort();
    const close = () => { if (!res.writableEnded) abort(); };
    const requestClose = () => { if (!req.complete || !req.readableEnded) abort(); };
    const timer = setTimeout(abort, requestTimeoutMs);
    timer.unref?.();
    req.once("aborted", abort); req.once("error", abort); req.once("close", requestClose);
    res.once("close", close); res.once("error", abort);
    request.promise = run(req, res, request).catch(() => generic(res, "proxy_unavailable")).finally(() => {
      clearTimeout(timer); requests.delete(request);
      req.off("aborted", abort); req.off("error", abort); req.off("close", requestClose);
      // A refused incomplete body can emit its final stream error after the reply.
      if (!req.destroyed && !req.complete) req.once("error", () => {});
      res.off("close", close); res.off("error", abort);
    });
  }

  function close() {
    if (!closing) {
      closed = true;
      for (const request of requests) request.controller.abort();
      for (const entry of operations.values()) if (!entry.done) entry.controller.abort();
      closing = Promise.allSettled([...requests].map(request => request.promise)).then(async () => {
        await Promise.allSettled([...executions]);
        secret.fill(0); operations.clear();
      });
    }
    return closing;
  }
  return { handler, close };
}

/** Return an unbound server. Binding and lifecycle activation belong to the host. */
export function createControlServer(options) {
  const service = createControlHandler(options);
  const server = createServer({ maxHeaderSize: HEADER_LIMIT,
    headersTimeout: options?.requestTimeoutMs ?? 10_000,
    requestTimeout: options?.requestTimeoutMs ?? 10_000,
    keepAliveTimeout: 1, connectionsCheckingInterval: 1000 }, service.handler);
  const socketLimits = installHttpSocketLimits(server, { maximumSockets: options?.maximumSockets,
    timeoutMs: options?.requestTimeoutMs ?? 10_000 });
  server.maxRequestsPerSocket = 1;
  server.on("checkContinue", (_req, res) => {
    res.writeHead(400, { "connection": "close", "content-type": "application/json" });
    res.end(JSON.stringify(failure("proxy_protocol_invalid")));
  });
  server.on("checkExpectation", (_req, res) => {
    res.writeHead(400, { "connection": "close", "content-type": "application/json" });
    res.end(JSON.stringify(failure("proxy_protocol_invalid")));
  });
  server.on("upgrade", (_req, socket) => socket.destroy());
  server.on("clientError", (_error, socket) => socket.destroy());
  const closeControl = () => {
    socketLimits.close();
    return service.close();
  };
  server.once("close", () => { void closeControl(); });
  return Object.assign(server, { closeControl });
}
