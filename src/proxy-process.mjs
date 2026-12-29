import { randomBytes } from "node:crypto";
import { join } from "node:path";
import { openControlStore } from "./control-store.mjs";
import { ControlServiceState } from "./control-state.mjs";
import { createControlServer } from "./control-http.mjs";
import { createModelServer } from "./model-http.mjs";
import { createDaemonProxyRequestEvaluator } from "./plugin-db-client.mjs";
import { createDaemonEventForwarder } from "./daemon-events.mjs";
import { consumeConfigurationKey } from "./process-config.mjs";
import { ProxyControlError } from "./control-auth.mjs";
import { sanitizeWin32Diagnostic } from "./private-files.mjs";
import { createModelHookEngine } from "./model-hooks.mjs";
import { createMetricsCollector, createQuotaObserver } from "./quota-signals.mjs";
import { DEFAULT_CHATGPT_CODEX_BASE_PATH, DEFAULT_CHATGPT_CODEX_ORIGIN } from "./codex-executor.mjs";
import { DEFAULT_OPENCODE_PROVIDER_UPSTREAMS } from "./opencode-executor.mjs";
import { DEFAULT_HERMES_PROVIDER_UPSTREAMS } from "./hermes-executor.mjs";
import { DEFAULT_PI_PROVIDER_UPSTREAMS } from "./pi-executor.mjs";
import { resolveRateLimitConfig } from "./rate-limit.mjs";

function listen(server, port) {
  return new Promise((resolve, reject) => {
    const error = () => { server.off("listening", listening); reject(new ProxyControlError("proxy_unavailable")); };
    const listening = () => { server.off("error", error); resolve(); };
    server.once("error", error); server.once("listening", listening);
    server.listen({ host: "127.0.0.1", port, exclusive: true });
  });
}
function closeListener(server) {
  return new Promise(resolve => server.close(() => resolve()));
}

/** Explicit opt-in startup only. Core never spawns or supervises this process. */
export async function startProxy(configuration, options = {}) {
  const key = consumeConfigurationKey(configuration);
  const instanceId = randomBytes(16).toString("hex");
  const hookEngine = options?.hookEngine ?? createModelHookEngine();
  const quotaObserver = options?.quotaObserver ?? createQuotaObserver();
  const metricsCollector = options?.metricsCollector ?? createMetricsCollector({ quotaObserver });
  const trafficObserver = options?.trafficObserver ?? null;
  let store, state, control, model, eventForwarder, closing, ready = false, initializing = true;
  const deferModelListener = options?.deferModelListener === true;
  let modelDeferred = deferModelListener;
  const current = () => {
    if (!state) throw new ProxyControlError("proxy_unavailable");
    return state;
  };
  // Factories are constructed synchronously while unbound. Until both fixed
  // ports are owned and SQLite is open, their ports refuse all actual work.
  const statePort = {
    assertOpen: () => initializing ? undefined : current().assertOpen(),
    readEpoch: () => initializing ? 0 : current().readEpoch(),
    validateAcknowledgement: (...args) => current().validateAcknowledgement(...args),
    execute: (...args) => current().execute(...args),
    requiresPayloadDigest: (...args) => current().requiresPayloadDigest(...args),
    admitModelRequest: (...args) => current().admitModelRequest(...args),
  };
  const close = () => {
    if (!closing) {
      ready = false;
      // Closing state first aborts every outstanding permit and pending witness.
      // Stop both socket gates before waiting for the HTTP listeners to retire.
      try { state?.close(); } catch { /* The externally visible result stays unavailable. */ }
      try { eventForwarder?.close?.(); } catch { /* Best-effort spool flush on shutdown. */ }
      const drains = [];
      if (control) drains.push(control.closeControl());
      if (model) drains.push(model.closeModel());
      closing = Promise.allSettled(drains).then(() => Promise.allSettled(
        [control, model].filter(Boolean).map(closeListener))).then(() => { key.fill(0); });
    }
    return closing;
  };
  try {
    const defaultCodexChatgpt = configuration.upstreams?.["openai.responses"]?.origin === "https://api.openai.com"
      ? { origin: DEFAULT_CHATGPT_CODEX_ORIGIN, basePath: DEFAULT_CHATGPT_CODEX_BASE_PATH }
      : null;
    const codexChatgptUpstream = options?.codexChatgptUpstream === false
      ? null
      : (options?.codexChatgptUpstream ?? defaultCodexChatgpt);
    const defaultOpencodeProviders = configuration.upstreams?.["openai.chat"]
      ? { ...DEFAULT_OPENCODE_PROVIDER_UPSTREAMS, openai: configuration.upstreams["openai.chat"] }
      : null;
    const opencodeProviderUpstreams = options?.opencodeProviderUpstreams === false
      ? null
      : (options?.opencodeProviderUpstreams ?? defaultOpencodeProviders);
    const defaultHermesProviders = configuration.upstreams?.["openai.chat"]
      ? {
          ...DEFAULT_HERMES_PROVIDER_UPSTREAMS,
          openai: configuration.upstreams["openai.chat"],
          ...(configuration.upstreams?.["anthropic.messages"]
            ? { anthropic: configuration.upstreams["anthropic.messages"] }
            : {}),
          ...(codexChatgptUpstream
            ? { "openai-codex": codexChatgptUpstream }
            : {}),
        }
      : null;
    const hermesProviderUpstreams = options?.hermesProviderUpstreams === false
      ? null
      : (options?.hermesProviderUpstreams ?? defaultHermesProviders);
    const defaultPiProviders = configuration.upstreams?.["openai.chat"]
      ? {
          ...DEFAULT_PI_PROVIDER_UPSTREAMS,
          openai: configuration.upstreams["openai.chat"],
          ...(configuration.upstreams?.["anthropic.messages"]
            ? { anthropic: configuration.upstreams["anthropic.messages"] }
            : {}),
          ...(codexChatgptUpstream
            ? { "openai-codex": codexChatgptUpstream }
            : {}),
        }
      : null;
    const piProviderUpstreams = options?.piProviderUpstreams === false
      ? null
      : (options?.piProviderUpstreams ?? defaultPiProviders);
    control = createControlServer({ grantId: configuration.grantId, manifestDigest: configuration.manifestDigest,
      instanceId, key, state: statePort, maximumSockets: 256 });
    eventForwarder = configuration.onEvent
      ?? (configuration.daemonEndpointPath
        ? createDaemonEventForwarder({
            endpointPath: configuration.daemonEndpointPath,
            queuePath: join(configuration.stateDirectory, "daemon-events.queue.jsonl"),
          })
        : undefined);
    const proxyRequestEvaluator = options?.proxyRequestEvaluator === false
      ? null
      : (options?.proxyRequestEvaluator
        ?? createDaemonProxyRequestEvaluator({
          endpointPath: configuration.daemonEndpointPath || "",
        }));
    const effectiveRateLimit = options?.rateLimit === false
      ? false
      : (options?.rateLimit && typeof options.rateLimit.acquire === "function"
        ? options.rateLimit
        : resolveRateLimitConfig({
            configRateLimit: configuration.rateLimit ?? null,
            env: process.env,
            overrides: options?.rateLimit && typeof options.rateLimit === "object" ? options.rateLimit : null,
          }));
    model = createModelServer({
      state: statePort,
      upstreams: configuration.upstreams,
      codexChatgptUpstream,
      opencodeProviderUpstreams,
      hermesProviderUpstreams,
      piProviderUpstreams,
      hookEngine,
      proxyRequestEvaluator,
      quotaObserver,
      metricsCollector,
      trafficObserver,
      onEvent: eventForwarder,
      ...(options?.onLog ? { onLog: options.onLog } : {}),
      rateLimit: effectiveRateLimit,
      maximumSockets: null,
      maximumRequests: null,
      maximumBodyBytes: null,
      maximumResponseBytes: null,
      requestTimeoutMs: null,
    });
    initializing = false;
    key.fill(0);
    // Reserve the fixed control listener first so an accidental duplicate startup fails before
    // opening SQLite. Delay opening the model listener until state is initialized (and, when
    // deferModelListener is enabled, until the supervisor finishes rebinding active routes) so
    // early harness retries receive ECONNREFUSED instead of a startup 503.
    await listen(control, configuration.manifest.controlEndpoint.port);
    store = openControlStore({ directory: configuration.stateDirectory,
      grantId: configuration.grantId, manifestDigest: configuration.manifestDigest, instanceId });
    state = new ControlServiceState({ store, instanceId, protocols: configuration.manifest.protocols,
      maximumRoutes: 512,
      maximumRequests: null,
      maximumPollers: 512,
      onTurnBoundary: event => hookEngine.setTurnBoundary({
        bindingId: event.bindingId,
        runtimeId: event.runtimeId ?? event.bindingId,
        incarnation: event.incarnation ?? 0,
        turnId: event.nativeTurnId ?? event.boundaryId,
        phase: event.phase,
      }),
      onStandingInstructions: event => {
        if (event.standingInstructions) {
          hookEngine.setStandingInstructions(event.bindingId, event.standingInstructions);
        } else {
          hookEngine.clearStandingInstructions(event.bindingId);
        }
      },
      isDataPlaneReady: () => ready && control?.listening === true && (modelDeferred || model?.listening === true) });
    control.on("error", () => { void close(); });
    model.on("error", () => { void close(); });
    ready = true;
    const openModelListener = async () => {
      if (!modelDeferred) return;
      if (closing || !ready) throw new ProxyControlError("proxy_unavailable");
      await listen(model, configuration.manifest.modelListener.port);
      modelDeferred = false;
    };
    if (!deferModelListener) {
      await listen(model, configuration.manifest.modelListener.port);
    }
    return Object.freeze({
      instanceId,
      close,
      openModelListener,
      modelDeferred: deferModelListener,
      hookEngine,
      quotaObserver,
      metricsCollector,
    });
  } catch (error) {
    await close();
    try { if (!state) store?.close(); } catch { /* Startup failure reveals no private detail. */ }
    const err = new ProxyControlError("proxy_unavailable");
    if (error instanceof ProxyControlError && error.diagnostic) {
      const diag = sanitizeWin32Diagnostic(error.diagnostic);
      if (diag) err.diagnostic = diag;
    }
    throw err;
  }
}
