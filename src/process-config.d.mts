import type { Manifest, Protocol } from "./protocol.mjs";
declare const ownerSnapshot: unique symbol;
export interface ProxyRateLimitConfiguration {
  readonly enabled?: boolean;
  readonly maxConcurrencyPerAccount?: number;
  readonly maxConcurrencyByProvider?: Readonly<Record<string, number>>;
}
export interface ProxyConfiguration {
  readonly [ownerSnapshot]: never;
  readonly pluginInterface: 1;
  readonly grantId: string;
  readonly manifestDigest: string;
  readonly stateDirectory: string;
  readonly manifest: Readonly<Manifest>;
  readonly upstreams: Readonly<Partial<Record<Protocol, Readonly<{ origin: string; basePath: string }>>>>;
  readonly rateLimit?: Readonly<ProxyRateLimitConfiguration>;
}
export function loadProxyConfiguration(path: string): ProxyConfiguration;
/** Internal; configuration snapshots are consumed once. */
export function consumeConfigurationKey(configuration: ProxyConfiguration): Buffer;
