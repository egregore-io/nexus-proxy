import { createHash, randomBytes } from "node:crypto";
import { performance } from "node:perf_hooks";
import { ProxyControlError } from "./control-auth.mjs";
import { validateRequest, validateResponse } from "./protocol.mjs";

const error = code => new ProxyControlError(code);
const fail = code => { throw error(code); };
const clone = value => structuredClone(value);
const id = () => randomBytes(16).toString("hex");
const tokenDigest = token => {
  if (typeof token !== "string" || !/^[0-9a-f]{64}$/.test(token)) fail("proxy_protocol_invalid");
  return createHash("sha256").update(Buffer.from(token, "hex")).digest("hex");
};
const sameBinding = (left, right) => Object.keys(left).length === Object.keys(right).length
  && Object.keys(left).every(key => left[key] === right[key]);
const bounded = (value, minimum, maximum) => {
  if (!Number.isSafeInteger(value) || value < minimum || value > maximum) fail("proxy_protocol_invalid");
  return value;
};

/** Control lifecycle authority only. No provider request is executed here. */
export class ControlServiceState {
  #store; #instance; #protocols; #clock; #monotonic; #ready; #onTurnBoundary; #onStandingInstructions;
  #maximumRoutes; #maximumRequests; #maximumPollers; #witnessTimeout;
  #closed = false;
  #routes = new Map();
  #tokens = new Map();
  #requests = new Map();
  #pollers = new Set();

  constructor({ store, instanceId, protocols, clock = Date.now, monotonic = () => performance.now(),
    isDataPlaneReady = () => false, onTurnBoundary = null, onStandingInstructions = null, maximumRoutes = 128, maximumRequests = 128,
    maximumPollers = 128, witnessTimeoutMs = 15_000 }) {
    try { validateResponse("health", { pluginInterface: 1, instanceId, protocols }); }
    catch { fail("proxy_protocol_invalid"); }
    if (!store || [clock, monotonic, isDataPlaneReady].some(fn => typeof fn !== "function")) fail("proxy_protocol_invalid");
    this.#store = store; this.#instance = instanceId; this.#protocols = [...protocols];
    this.#clock = clock; this.#monotonic = monotonic; this.#ready = isDataPlaneReady;
    this.#onTurnBoundary = typeof onTurnBoundary === "function" ? onTurnBoundary : null;
    this.#onStandingInstructions = typeof onStandingInstructions === "function" ? onStandingInstructions : null;
    this.#maximumRoutes = bounded(maximumRoutes, 1, 4096);
    this.#maximumRequests = maximumRequests === null ? null : bounded(maximumRequests, 1, 65_536);
    this.#maximumPollers = bounded(maximumPollers, 1, 4096);
    this.#witnessTimeout = bounded(witnessTimeoutMs, 1, 15_000);
    this.assertOpen();
  }

  assertOpen() { if (this.#closed) fail("proxy_unavailable"); this.#store.assertCurrent(); }
  readEpoch() { this.assertOpen(); return this.#store.readEpoch(); }

  #time() {
    let wall, mono;
    try { wall = this.#clock(); mono = this.#monotonic(); } catch { fail("proxy_unavailable"); }
    if (!Number.isSafeInteger(wall) || wall < 0 || !Number.isFinite(mono) || mono < 0) fail("proxy_unavailable");
    return { wall, mono };
  }

  #lease(expiresAtMs) {
    const { wall, mono } = this.#time(), remaining = expiresAtMs - wall;
    if (remaining <= 0 || remaining > 65_000) fail("proxy_route_expired");
    // Core may be up to five seconds ahead, but that cannot grant >60 seconds.
    const lifetime = Math.min(remaining, 60_000);
    return { leaseExpiresAtMs: wall + lifetime, deadline: mono + lifetime };
  }

  #checkSignal(signal) { if (signal?.aborted) fail("proxy_unavailable"); }

  #transactionCurrent(tx, route, { requireActive = true, epoch = route.coreEpoch } = {}) {
    if (this.#closed) fail("proxy_unavailable");
    if (route.coreEpoch !== epoch) fail("proxy_epoch_stale");
    const record = tx.get(route.binding.bindingId);
    if (!record || record.retired) fail("proxy_route_retired");
    if (route.quarantined) fail("proxy_route_unenforceable");
    if (this.#routes.get(route.binding.bindingId) !== route || record.coreEpoch !== epoch
        || record.ownershipRevision !== route.ownershipRevision
        || record.nativeInstanceDigest !== route.nativeInstanceDigest) fail("proxy_binding_conflict");
    if (requireActive && route.nativeInstanceDigest === null) fail("proxy_unavailable");
    if (this.#time().mono >= route.deadline) fail("proxy_route_expired");
    return record;
  }

  #current(route, options = {}) {
    if (this.#closed) fail("proxy_unavailable");
    if (this.#ready() !== true) fail("proxy_unavailable");
    return this.#store.run(options.epoch ?? route.coreEpoch, tx => this.#transactionCurrent(tx, route, options));
  }

  #route(tx, bindingId, ownershipRevision, epoch, active = true) {
    const route = this.#routes.get(bindingId);
    if (!route) fail("proxy_route_unknown");
    if (ownershipRevision !== undefined && route.ownershipRevision !== ownershipRevision) fail("proxy_binding_conflict");
    this.#transactionCurrent(tx, route, { epoch, requireActive: active });
    return route;
  }

  #invalidate(route, code) {
    clearTimeout(route.witnessTimer);
    for (const request of [...this.#requests.values()]) if (request.route === route) this.#failRequest(request, code);
    for (const poller of [...this.#pollers]) if (poller.route === route) poller.finish(error(code));
  }

  #suspendOldClaims() {
    if (this.#closed) return;
    const epoch = this.#store.readEpoch();
    for (const route of this.#routes.values()) if (route.coreEpoch < epoch) this.#invalidate(route, "proxy_epoch_stale");
  }

  #install(record, lease, witnessId) {
    const old = this.#routes.get(record.bindingId);
    if (old) { this.#invalidate(old, "proxy_binding_conflict"); this.#tokens.delete(old.tokenDigest); }
    const route = { ...clone(record), ...lease, witness: null, witnessTimer: null, quarantined: false,
      acknowledged: witnessId !== null };
    this.#routes.set(record.bindingId, route); this.#tokens.set(record.tokenDigest, record.bindingId);
    return route;
  }

  /** A retained acknowledgement is a read; its binding must still be current. */
  validateAcknowledgement(operation, payload, response, { coreEpoch } = {}) {
    try { validateRequest(operation, payload); validateResponse(operation, response); }
    catch { fail("proxy_protocol_invalid"); }
    if (Object.hasOwn(response, "error")) return response;
    this.assertOpen();
    if (this.#store.readEpoch() !== coreEpoch) fail("proxy_epoch_stale");
    return this.#store.run(coreEpoch, tx => {
      if (operation === "health") {
        if (this.#ready() !== true) fail("proxy_unavailable");
        if (response.instanceId !== this.#instance || response.protocols.length !== this.#protocols.length
            || !response.protocols.every(protocol => this.#protocols.includes(protocol))) fail("proxy_binding_conflict");
        return response;
      }
      if (operation === "retire") {
        const record = tx.get(payload.bindingId);
        if (!record?.retired || response.bindingId !== payload.bindingId) fail("proxy_binding_conflict");
        return response;
      }
      if (this.#ready() !== true) fail("proxy_unavailable");
      const bindingId = payload.bindingId ?? payload.binding?.bindingId;
      const route = this.#route(tx, bindingId, payload.ownershipRevision, coreEpoch, operation !== "launch");
      if (response.bindingId !== undefined && response.bindingId !== bindingId) fail("proxy_binding_conflict");
      if (response.leaseExpiresAtMs !== undefined && (response.leaseExpiresAtMs <= this.#time().wall
          || response.leaseExpiresAtMs > route.leaseExpiresAtMs || response.leaseExpiresAtMs > payload.leaseExpiresAtMs)) fail("proxy_route_expired");
      if (operation === "launch" && (response.instanceId !== this.#instance
          || route.nativeInstanceDigest !== null || response.descriptor.protocol !== payload.protocol
          || response.descriptor.routeSuffix !== payload.routeSuffix)) fail("proxy_binding_conflict");
      if (operation === "renew" && route.nativeInstanceDigest !== payload.nativeInstanceDigest) fail("proxy_binding_conflict");
      if (operation === "rebind" && (!sameBinding(route.binding, payload.binding)
          || route.nativeInstanceDigest !== payload.nativeInstanceDigest
          || route.firstRequestWitnessId !== response.firstRequestWitnessId)) fail("proxy_binding_conflict");
      if (operation === "witness.ack" && (route.firstRequestWitnessId !== payload.witnessId
          || response.witnessId !== payload.witnessId)) fail("proxy_binding_conflict");
      if (operation === "witness.next" && response.witness !== null
          && (response.witness.bindingId !== bindingId || response.witness.nativeInstanceDigest !== route.nativeInstanceDigest
            || response.witness.witnessId !== route.witness?.witnessId
              && response.witness.witnessId !== route.firstRequestWitnessId)) fail("proxy_binding_conflict");
      if (operation === "turn.boundary" && response.boundaryId !== payload.boundaryId) fail("proxy_binding_conflict");
      return response;
    });
  }

  async execute(operation, payload, { coreEpoch, requestId, signal } = {}) {
    this.assertOpen();
    try { validateRequest(operation, payload); } catch { fail("proxy_protocol_invalid"); }
    bounded(coreEpoch, 1, Number.MAX_SAFE_INTEGER);
    if (typeof requestId !== "string" || !/^[0-9a-f]{32}$/.test(requestId)) fail("proxy_protocol_invalid");
    this.#checkSignal(signal);
    let mutation;
    try {
      mutation = this.#store.run(coreEpoch, tx => {
        this.#checkSignal(signal);
        switch (operation) {
          case "health": {
            if (this.#ready() !== true) fail("proxy_unavailable");
            return { response: { pluginInterface: 1, instanceId: this.#instance, protocols: [...this.#protocols] } };
          }
          case "launch": {
            if (this.#ready() !== true) fail("proxy_unavailable");
            if (!this.#protocols.includes(payload.protocol)) fail("proxy_route_unenforceable");
            if (this.#routes.size >= this.#maximumRoutes) fail("proxy_capacity");
            if (tx.get(payload.binding.bindingId)) fail("proxy_binding_conflict");
            const lease = this.#lease(payload.leaseExpiresAtMs);
            const record = { bindingId: payload.binding.bindingId, binding: clone(payload.binding),
              tokenDigest: tokenDigest(payload.routeToken), nativeInstanceDigest: null,
              ownershipRevision: payload.ownershipRevision, firstRequestWitnessId: null, coreEpoch, retired: false };
            const standingInstructions = payload.standingInstructions ? clone(payload.standingInstructions) : null;
            tx.put(record);
            return { response: { bindingId: record.bindingId, instanceId: this.#instance,
              descriptor: { protocol: payload.protocol, routeSuffix: payload.routeSuffix }, leaseExpiresAtMs: lease.leaseExpiresAtMs },
              apply: () => {
                this.#install(record, lease, null);
                if (this.#onStandingInstructions) {
                  try {
                    this.#onStandingInstructions({ bindingId: record.bindingId, standingInstructions });
                  } catch (err) {
                    process.stderr.write(
                      `[nexus-proxy] standing instructions launch hook failed for ${record.bindingId}: ${err instanceof Error ? err.message : String(err)}\n`,
                    );
                  }
                }
              } };
          }
          case "renew": {
            if (this.#ready() !== true) fail("proxy_unavailable");
            const route = this.#route(tx, payload.bindingId, payload.ownershipRevision, coreEpoch, false);
            const record = tx.get(payload.bindingId);
            if (record.nativeInstanceDigest !== null && record.nativeInstanceDigest !== payload.nativeInstanceDigest) fail("proxy_binding_conflict");
            const lease = this.#lease(payload.leaseExpiresAtMs);
            record.nativeInstanceDigest = payload.nativeInstanceDigest; tx.put(record);
            return { response: { bindingId: record.bindingId, leaseExpiresAtMs: lease.leaseExpiresAtMs },
              apply: () => Object.assign(route, lease, { nativeInstanceDigest: record.nativeInstanceDigest }) };
          }
          case "rebind": {
            if (this.#ready() !== true) fail("proxy_unavailable");
            const record = tx.get(payload.binding.bindingId);
            if (!record) fail("proxy_route_unknown");
            if (record.retired) fail("proxy_route_retired");
            if (record.nativeInstanceDigest === null || record.nativeInstanceDigest !== payload.nativeInstanceDigest
                || record.tokenDigest !== tokenDigest(payload.routeToken) || !sameBinding(record.binding, payload.binding)
                || record.coreEpoch !== payload.priorCoreEpoch || coreEpoch < record.coreEpoch
                || payload.ownershipRevision < record.ownershipRevision
                || coreEpoch > record.coreEpoch && payload.ownershipRevision <= record.ownershipRevision
                || record.firstRequestWitnessId !== payload.firstRequestWitnessId) fail("proxy_binding_conflict");
            if (!this.#routes.has(record.bindingId) && this.#routes.size >= this.#maximumRoutes) fail("proxy_capacity");
            const lease = this.#lease(payload.leaseExpiresAtMs);
            const standingInstructions = payload.standingInstructions ? clone(payload.standingInstructions) : undefined;
            record.coreEpoch = coreEpoch; record.ownershipRevision = payload.ownershipRevision; tx.put(record);
            return { response: { bindingId: record.bindingId, leaseExpiresAtMs: lease.leaseExpiresAtMs,
              firstRequestWitnessId: record.firstRequestWitnessId },
              apply: () => {
                this.#install(record, lease, record.firstRequestWitnessId);
                if (standingInstructions !== undefined && this.#onStandingInstructions) {
                  try {
                    this.#onStandingInstructions({ bindingId: record.bindingId, standingInstructions });
                  } catch (err) {
                    process.stderr.write(
                      `[nexus-proxy] standing instructions rebind hook failed for ${record.bindingId}: ${err instanceof Error ? err.message : String(err)}\n`,
                    );
                  }
                }
              } };
          }
          case "retire": {
            const record = tx.get(payload.bindingId);
            if (!record) fail("proxy_route_unknown");
            if (payload.ownershipRevision < record.ownershipRevision) fail("proxy_binding_conflict");
            record.retired = true; record.coreEpoch = coreEpoch; record.ownershipRevision = payload.ownershipRevision; tx.put(record);
            return { response: { bindingId: record.bindingId, retired: true }, apply: () => {
              const route = this.#routes.get(record.bindingId);
              if (route) { this.#invalidate(route, "proxy_route_retired"); this.#routes.delete(record.bindingId); this.#tokens.delete(route.tokenDigest); }
              if (this.#onStandingInstructions) {
                try {
                  this.#onStandingInstructions({ bindingId: record.bindingId, standingInstructions: null });
                } catch (err) {
                  process.stderr.write(
                    `[nexus-proxy] standing instructions retire hook failed for ${record.bindingId}: ${err instanceof Error ? err.message : String(err)}\n`,
                  );
                }
              }
            } };
          }
          case "witness.next": {
            const route = this.#route(tx, payload.bindingId, undefined, coreEpoch);
            return { poll: route };
          }
          case "witness.ack": {
            const route = this.#route(tx, payload.bindingId, payload.ownershipRevision, coreEpoch);
            const record = tx.get(payload.bindingId);
            if (record.firstRequestWitnessId !== null) {
              if (record.firstRequestWitnessId !== payload.witnessId) fail("proxy_binding_conflict");
            } else {
              if (!route.witness) fail("proxy_witness_pending");
              if (route.witness.witnessId !== payload.witnessId) fail("proxy_binding_conflict");
              record.firstRequestWitnessId = payload.witnessId; tx.put(record);
            }
            return { response: { bindingId: record.bindingId, witnessId: payload.witnessId, acknowledged: true }, apply: () => {
              route.acknowledged = true; route.firstRequestWitnessId = payload.witnessId; clearTimeout(route.witnessTimer);
              for (const request of this.#requests.values()) if (request.route === route) this.#deliver(request);
            } };
          }
          case "turn.boundary": {
            const route = this.#route(tx, payload.bindingId, payload.ownershipRevision, coreEpoch);
            return { response: { boundaryId: payload.boundaryId, accepted: true }, apply: () => {
              route.boundary = { boundaryId: payload.boundaryId, phase: payload.phase, nativeTurnId: payload.nativeTurnId };
              if (this.#onTurnBoundary) {
                try {
                  this.#onTurnBoundary({
                    bindingId: payload.bindingId,
                    phase: payload.phase,
                    nativeTurnId: payload.nativeTurnId,
                    boundaryId: payload.boundaryId,
                  });
                } catch (err) {
                  // Turn boundary listener errors are isolated from control durability,
                  // but logged structurally so hook failures are never silent.
                  process.stderr.write(
                    `[nexus-proxy] turn boundary hook failed for ${payload.bindingId}: ${err instanceof Error ? err.message : String(err)}\n`,
                  );
                }
              }
            } };
          }
          default: fail("proxy_protocol_invalid");
        }
      });
    } catch (failure) {
      if (!(failure instanceof ProxyControlError)) {
        try { this.close(); } catch { /* The unexpected failure still refuses without raw detail. */ }
        fail("proxy_unavailable");
      }
      throw failure;
    } finally { this.#suspendOldClaims(); }
    mutation.apply?.();
    if (mutation.poll) return this.#poll(mutation.poll, payload, signal);
    return validateResponse(operation, mutation.response);
  }

  #poll(route, payload, signal) {
    this.#checkSignal(signal); this.#current(route);
    const found = () => route.witness && route.witness.witnessId !== payload.afterWitnessId
      ? { bindingId: route.bindingId, witness: clone(route.witness) } : null;
    if (found()) return found();
    if (payload.waitMs === 0) return { bindingId: route.bindingId, witness: null };
    if (this.#pollers.size >= this.#maximumPollers) fail("proxy_capacity");
    return new Promise((resolve, reject) => {
      let timer;
      const poller = { route, finish: cause => {
        if (!this.#pollers.delete(poller)) return;
        clearTimeout(timer); signal?.removeEventListener("abort", onAbort);
        if (cause) { reject(cause); return; }
        try { this.#current(route); this.#checkSignal(signal); resolve(found() ?? { bindingId: route.bindingId, witness: null }); }
        catch (failure) { reject(failure); }
      } };
      const onAbort = () => poller.finish(error("proxy_unavailable"));
      this.#pollers.add(poller); signal?.addEventListener("abort", onAbort, { once: true });
      timer = setTimeout(() => poller.finish(), payload.waitMs);
    });
  }

  #drop(request) {
    if (request.released) return;
    request.released = true; request.externalSignal?.removeEventListener("abort", request.onAbort);
    this.#requests.delete(request.requestId);
    const route = request.route;
    if (!route.acknowledged && ![...this.#requests.values()].some(other => other.route === route)) {
      // Cancelling a turn before its first dispatch is not runtime retirement.
      // No pending request remains to prove/forward; the next turn gets a fresh witness.
      clearTimeout(route.witnessTimer); route.witnessTimer = null; route.witness = null;
    }
  }

  #failRequest(request, code) {
    if (request.released) return;
    request.controller.abort(error(code)); request.reject(error(code)); this.#drop(request);
  }

  #deliver(request) {
    if (request.released || request.delivered) return;
    try { this.#current(request.route); } catch (failure) { this.#failRequest(request, failure.code ?? "proxy_unavailable"); return; }
    request.delivered = true;
    const permit = Object.freeze({ requestId: request.requestId, signal: request.controller.signal,
      binding: Object.freeze(clone(request.route.binding)),
      claim: () => {
        if (request.released || request.controller.signal.aborted) fail("proxy_unavailable");
        if (request.claimed) fail("proxy_binding_conflict");
        this.#current(request.route);
        request.claimed = true;
        return Object.freeze({ binding: Object.freeze(clone(request.route.binding)), coreEpoch: request.route.coreEpoch,
          ownershipRevision: request.route.ownershipRevision, nativeInstanceDigest: request.route.nativeInstanceDigest });
      }, release: () => this.#drop(request) });
    request.resolve(permit);
  }

  requiresPayloadDigest(routeToken) {
    if (this.#closed) return false;
    let digest;
    try { digest = tokenDigest(routeToken); } catch { return false; }
    const bindingId = this.#tokens.get(digest);
    const route = this.#routes.get(bindingId);
    return Boolean(route && !route.acknowledged);
  }

  async admitModelRequest(routeToken, payloadDigest, { expectedHarness, signal } = {}) {
    this.assertOpen(); this.#checkSignal(signal);
    if (!["claude", "codex", "agy", "opencode", "hermes", "pi"].includes(expectedHarness)) fail("proxy_protocol_invalid");
    const bindingId = this.#tokens.get(tokenDigest(routeToken)), route = this.#routes.get(bindingId);
    if (!route) fail("proxy_route_unknown");
    const record = this.#current(route);
    // Endpoint selection is a condition, never binding authority. Compare it
    // with the current durable owner before publishing any witness or pending
    // request. A misrouted request cannot consume or quarantine a valid route.
    if (record.binding.harness !== expectedHarness) fail("proxy_binding_conflict");
    if (this.#maximumRequests !== null && this.#requests.size >= this.#maximumRequests) fail("proxy_capacity");
    const requestId = id(), witness = { witnessId: id(), bindingId, nativeInstanceDigest: route.nativeInstanceDigest,
      requestId, payloadDigest, observedAtMs: this.#time().wall };
    try { validateResponse("witness.next", { bindingId, witness }); } catch { fail("proxy_protocol_invalid"); }
    return new Promise((resolve, reject) => {
      const request = { requestId, route, resolve, reject, externalSignal: signal,
        controller: new AbortController(), delivered: false, claimed: false, released: false };
      request.onAbort = () => this.#failRequest(request, "proxy_unavailable");
      this.#requests.set(requestId, request); signal?.addEventListener("abort", request.onAbort, { once: true });
      if (route.acknowledged) { this.#deliver(request); return; }
      if (!route.witness) {
        route.witness = witness;
        route.witnessTimer = setTimeout(() => {
          // The request reached this route; missing Core acknowledgement can be
          // a recoverable control outage, not a terminal native-runtime event.
          // Fail this attempt without retaining it for replay. Only explicit
          // exact-native rebind can clear quarantine and prove a new request.
          route.quarantined = true;
          this.#invalidate(route, "proxy_route_unenforceable");
        }, this.#witnessTimeout);
        for (const poller of [...this.#pollers]) if (poller.route === route) poller.finish();
      }
    });
  }

  close() {
    if (this.#closed) return;
    this.#closed = true;
    for (const route of this.#routes.values()) this.#invalidate(route, "proxy_unavailable");
    this.#routes.clear(); this.#tokens.clear(); this.#store.close();
  }
}
