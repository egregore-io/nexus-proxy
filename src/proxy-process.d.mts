import type { ProxyConfiguration } from "./process-config.mjs";
import type { ModelHookEngine } from "./model-hooks.mjs";
import type { MetricsCollector, QuotaObserver } from "./quota-signals.mjs";

export interface StartProxyOptions {
  hookEngine?: ModelHookEngine;
  quotaObserver?: QuotaObserver;
  metricsCollector?: MetricsCollector;
  codexChatgptUpstream?: { readonly origin: string; readonly basePath: string } | false | null;
}

export function startProxy(
  configuration: ProxyConfiguration,
  options?: StartProxyOptions,
): Promise<Readonly<{
  instanceId: string;
  close(): Promise<void>;
  hookEngine: ModelHookEngine;
  quotaObserver: QuotaObserver;
  metricsCollector: MetricsCollector;
}>>;
