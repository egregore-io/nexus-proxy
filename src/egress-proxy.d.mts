import type { Server } from "node:http";
import type { SecretResolverPort } from "./extension-ports.d.mts";

export interface EgressAllowlistRule {
  readonly scheme?: "http" | "https";
  readonly host: string;
  readonly port?: number;
  readonly methods?: readonly string[];
  readonly pathPrefix?: string;
}

export interface EgressPolicy {
  readonly allowlist: readonly EgressAllowlistRule[];
  readonly secretGuardMode?: "block" | "flag";
  readonly maxRequestBytes?: number;
  readonly maxResponseBytes?: number;
}

export interface EgressCredentialSlot {
  readonly ref: string;
  readonly expectedVersion: number;
  readonly header?: string;
  readonly prefix?: string;
  readonly scope: EgressAllowlistRule;
}

export interface EgressAgentBinding {
  readonly agentId: string;
  readonly sessionId: string;
  readonly runtimeId: string;
  readonly incarnation: number;
  readonly declarationRevision?: number;
  readonly policy: EgressPolicy;
}

export interface EgressAuditEvent {
  readonly requestId: string;
  readonly agentId: string;
  readonly bindingDigest?: string;
  readonly mode: "host_http" | "http_proxy" | "connect_tunnel";
  readonly method?: string;
  readonly host?: string;
  readonly port?: number;
  readonly status: number;
  readonly bytesOut: number;
  readonly bytesIn: number;
  readonly latencyMs: number;
  readonly decision: "allow" | "deny" | "flag";
  readonly reasonCode: string;
  readonly leakTags?: readonly string[];
}

export function normalizeUrlPath(rawPathname: string): string | null;
export function pathMatchesPrefix(normalizedPath: string, normalizedPrefix: string): boolean;

export function executeHostHttp(params: {
  readonly binding: EgressAgentBinding;
  readonly policy: EgressPolicy;
  readonly method: string;
  readonly url: string;
  readonly headers?: Record<string, string>;
  readonly body?: string | Buffer;
  readonly credentialSlots?: readonly EgressCredentialSlot[];
  readonly secretResolver?: SecretResolverPort | null;
  readonly onAudit?: (event: EgressAuditEvent) => void;
  readonly allowLoopbackForTests?: boolean;
  readonly timeoutMs?: number;
}): Promise<{ readonly statusCode: number; readonly headers: Record<string, string | string[] | undefined>; readonly body: Buffer }>;

export function createEgressProxyServer(params: {
  readonly resolveAgentBinding: (routeToken: string) => EgressAgentBinding | null;
  readonly secretResolver?: SecretResolverPort | null;
  readonly onAudit?: (event: EgressAuditEvent) => void;
  readonly allowLoopbackForTests?: boolean;
  readonly maxRequestsPerMinute?: number;
  readonly maxBytesPerMinute?: number;
}): Server;
