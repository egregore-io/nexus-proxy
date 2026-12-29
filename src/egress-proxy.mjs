import { createHash, randomUUID } from "node:crypto";
import { createServer, request as httpRequest } from "node:http";
import { request as httpsRequest } from "node:https";
import { isIP, connect as netConnect } from "node:net";
import { ProxyControlError } from "./control-auth.mjs";
import { validateSecretResolverPort } from "./extension-ports.mjs";
import { scanForSecretLeaks } from "./secret-guard.mjs";

/**
 * Per-agent Network Egress Proxy & Host-Owned Outbound HTTP Executor.
 *
 * SECURITY BOUNDARY (Phase 1, same-user):
 * - Explicitly NOT an OS security boundary (requires separate OS isolation).
 * - ZERO TLS MITM: HTTPS `CONNECT` tunnels raw ciphertext after host:port allowlist
 *   verification; full method/path/body/secret inspection applies to plain-HTTP
 *   egress and host-owned outbound execution (`executeHostHttp`).
 * - Holds NO secret store and NO auth flows: resolves approved credential refs
 *   ONLY at the host I/O boundary via the narrow `SecretResolverPort` (`nexus-secrets`).
 */

const WRITE_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);
const SAFE_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);
const MAX_REDIRECTS = 5;

function isPrivateOrLoopbackHost(hostname) {
  const lower = hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (lower === "localhost" || lower.endsWith(".localhost")) return true;
  const family = isIP(lower);
  if (family === 4) {
    const parts = lower.split(".").map(Number);
    return (
      parts[0] === 127 ||
      parts[0] === 10 ||
      parts[0] === 0 ||
      (parts[0] === 169 && parts[1] === 254) ||
      (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) ||
      (parts[0] === 192 && parts[1] === 168)
    );
  }
  if (family === 6) {
    return lower === "::1" || lower === "::" || lower.startsWith("fe80:") || lower.startsWith("fc") || lower.startsWith("fd");
  }
  return false;
}

/**
 * Normalize URL pathname segments and check strict segment-boundary prefix match.
 * `/user` matches `/user` and `/user/repos`, NEVER `/users` or `/user/../admin`.
 */
export function normalizeUrlPath(rawPathname) {
  if (typeof rawPathname !== "string" || !rawPathname.startsWith("/")) return null;
  if (rawPathname.includes("\\") || rawPathname.includes("\0")) return null;
  const rawSegments = rawPathname.split("/");
  const stack = [];
  for (const seg of rawSegments) {
    if (seg === "" || seg === ".") continue;
    let decoded;
    try {
      decoded = decodeURIComponent(seg);
    } catch {
      return null;
    }
    if (decoded === ".." || decoded.includes("/") || decoded.includes("\\") || decoded.includes("\0")) {
      return null;
    }
    stack.push(decoded);
  }
  return "/" + stack.join("/");
}

export function pathMatchesPrefix(normalizedPath, normalizedPrefix) {
  if (!normalizedPath || !normalizedPrefix) return false;
  if (normalizedPrefix === "/") return normalizedPath.startsWith("/");
  return normalizedPath === normalizedPrefix || normalizedPath.startsWith(`${normalizedPrefix}/`);
}

function defaultPortForProtocol(protocol) {
  return protocol === "https:" ? 443 : 80;
}

function matchDestinationRule(url, method, rules, { allowLoopbackForTests = false } = {}) {
  if (!allowLoopbackForTests && isPrivateOrLoopbackHost(url.hostname)) {
    return { allowed: false, reason: "private_destination_refused" };
  }
  const port = url.port ? Number(url.port) : defaultPortForProtocol(url.protocol);
  const host = url.hostname.toLowerCase();
  const normalizedPath = normalizeUrlPath(url.pathname);
  if (!normalizedPath) {
    return { allowed: false, reason: "invalid_path" };
  }
  const upperMethod = method.toUpperCase();

  for (const rule of rules ?? []) {
    if (!rule || typeof rule !== "object") continue;
    if (rule.scheme && `${rule.scheme.replace(/:$/, "").toLowerCase()}:` !== url.protocol) continue;
    if (typeof rule.host !== "string" || rule.host.toLowerCase() !== host) continue;
    const rulePort = rule.port ?? defaultPortForProtocol(url.protocol);
    if (rulePort !== port) continue;

    // Method check: omitted methods NEVER permit writes (fail closed).
    if (Array.isArray(rule.methods) && rule.methods.length > 0) {
      if (!rule.methods.map((m) => String(m).toUpperCase()).includes(upperMethod)) continue;
    } else if (!SAFE_METHODS.has(upperMethod)) {
      continue;
    }

    // Path prefix check: required for explicit HTTP/host-executor rules.
    if (rule.pathPrefix !== undefined) {
      const normPrefix = normalizeUrlPath(rule.pathPrefix);
      if (!normPrefix || !pathMatchesPrefix(normalizedPath, normPrefix)) continue;
    }
    return { allowed: true, rule, normalizedPath, port };
  }
  return { allowed: false, reason: "destination_not_allowlisted" };
}

function matchConnectRule(host, port, rules, { allowLoopbackForTests = false } = {}) {
  if (!allowLoopbackForTests && isPrivateOrLoopbackHost(host)) {
    return { allowed: false, reason: "private_destination_refused" };
  }
  const lowerHost = host.toLowerCase();
  for (const rule of rules ?? []) {
    if (!rule || typeof rule !== "object") continue;
    if (typeof rule.host !== "string" || rule.host.toLowerCase() !== lowerHost) continue;
    const rulePort = rule.port ?? 443;
    if (rulePort !== port) continue;
    return { allowed: true, rule };
  }
  return { allowed: false, reason: "destination_not_allowlisted" };
}

function createRateLimiter({ maxRequestsPerMinute = 120, maxBytesPerMinute = 32 * 1024 * 1024 } = {}) {
  const buckets = new Map();
  return {
    consume(agentId, bytes = 0, nowMs = Date.now()) {
      const minute = Math.floor(nowMs / 60_000);
      let entry = buckets.get(agentId);
      if (!entry || entry.minute !== minute) {
        entry = { minute, requests: 0, bytes: 0 };
        buckets.set(agentId, entry);
      }
      if (entry.requests + 1 > maxRequestsPerMinute || entry.bytes + bytes > maxBytesPerMinute) {
        return false;
      }
      entry.requests += 1;
      entry.bytes += bytes;
      return true;
    },
  };
}

/**
 * Host-owned outbound HTTP executor:
 * - Evaluates explicit destination/method/path allowlist on initial request AND every redirect hop.
 * - Resolves approved credential refs via `secretResolver` (`nexus-secrets`) ONLY at the host I/O
 *   boundary right before socket write, verifying `expectedVersion`.
 * - Never forwards injected credentials across an unapproved or cross-origin redirect.
 * - Runs phase-1 `scanForSecretLeaks` on outbound headers/path/body (excluding authorized slots).
 * - Emits metadata-only audit events (zero bodies, zero headers, zero secret values).
 */
export async function executeHostHttp({
  binding,
  policy,
  method,
  url: rawUrl,
  headers: callerHeaders = {},
  body = "",
  credentialSlots = [],
  secretResolver = null,
  onAudit,
  allowLoopbackForTests = false,
  timeoutMs = 15_000,
}) {
  const resolver = validateSecretResolverPort(secretResolver);
  const requestId = `egr_${randomUUID().replace(/-/g, "").slice(0, 16)}`;
  const startedAt = Date.now();
  const bindingDigest = createHash("sha256")
    .update(JSON.stringify({
      agentId: binding.agentId,
      sessionId: binding.sessionId,
      runtimeId: binding.runtimeId,
      incarnation: binding.incarnation,
      declarationRevision: binding.declarationRevision ?? 1,
    }))
    .digest("hex");

  const emitAudit = (fields) => {
    onAudit?.(
      Object.freeze({
        requestId,
        agentId: binding.agentId,
        bindingDigest,
        mode: "host_http",
        latencyMs: Date.now() - startedAt,
        ...fields,
      }),
    );
  };

  let currentUrl;
  try {
    currentUrl = new URL(rawUrl);
  } catch {
    emitAudit({ method, host: "", port: 0, status: 400, bytesOut: 0, bytesIn: 0, decision: "deny", reasonCode: "invalid_url" });
    throw new ProxyControlError("proxy_protocol_invalid");
  }
  if (currentUrl.protocol !== "http:" && currentUrl.protocol !== "https:") {
    throw new ProxyControlError("proxy_protocol_invalid");
  }

  let currentMethod = String(method || "GET").toUpperCase();
  const bodyBuf = Buffer.isBuffer(body) ? body : Buffer.from(String(body ?? ""), "utf8");
  const initialOrigin = currentUrl.origin;

  // Fetch active tagged secrets for phase-1 leak scan (never logged or persisted).
  const taggedSecrets =
    resolver?.getTaggedSecretValues
      ? await resolver.getTaggedSecretValues({ agentId: binding.agentId })
      : [];

  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    const check = matchDestinationRule(currentUrl, currentMethod, policy.allowlist, { allowLoopbackForTests });
    if (!check.allowed) {
      emitAudit({
        method: currentMethod,
        host: currentUrl.hostname,
        port: currentUrl.port ? Number(currentUrl.port) : defaultPortForProtocol(currentUrl.protocol),
        status: 403,
        bytesOut: 0,
        bytesIn: 0,
        decision: "deny",
        reasonCode: check.reason,
      });
      throw new ProxyControlError("proxy_route_unenforceable");
    }

    // Build flat headers array from caller headers (strip hop-by-hop).
    const flatHeaders = [];
    for (const [k, v] of Object.entries(callerHeaders)) {
      const lower = k.toLowerCase();
      if (lower === "host" || lower === "connection" || lower === "content-length") continue;
      flatHeaders.push(k, String(v));
    }

    // Only inject credentials on the authorized initial origin (never across cross-origin redirects).
    const authorizedSlots = [];
    if (credentialSlots.length > 0 && currentUrl.origin === initialOrigin) {
      if (!resolver) {
        emitAudit({
          method: currentMethod,
          host: currentUrl.hostname,
          port: check.port,
          status: 503,
          bytesOut: 0,
          bytesIn: 0,
          decision: "deny",
          reasonCode: "secret_resolver_unavailable",
        });
        throw new ProxyControlError("proxy_unavailable");
      }
      for (const slot of credentialSlots) {
        // Phase-1 requires explicit methods AND explicit pathPrefix before injecting credentials.
        if (
          !slot.scope ||
          !Array.isArray(slot.scope.methods) ||
          slot.scope.methods.length === 0 ||
          !slot.scope.pathPrefix
        ) {
          throw new ProxyControlError("proxy_protocol_invalid");
        }
        const scopeCheck = matchDestinationRule(currentUrl, currentMethod, [slot.scope], {
          allowLoopbackForTests,
        });
        if (!scopeCheck.allowed) {
          emitAudit({
            method: currentMethod,
            host: currentUrl.hostname,
            port: check.port,
            status: 403,
            bytesOut: 0,
            bytesIn: 0,
            decision: "deny",
            reasonCode: "credential_scope_mismatch",
          });
          throw new ProxyControlError("proxy_route_unenforceable");
        }
        const resolved = await resolver.resolveRef({
          ref: slot.ref,
          expectedVersion: slot.expectedVersion,
          agentId: binding.agentId,
          bindingDigest,
          destination: `${currentUrl.protocol}//${currentUrl.hostname}:${check.port}`,
          method: currentMethod,
          path: check.normalizedPath,
        });
        if (!resolved || typeof resolved.value !== "string" || resolved.version !== slot.expectedVersion) {
          emitAudit({
            method: currentMethod,
            host: currentUrl.hostname,
            port: check.port,
            status: 403,
            bytesOut: 0,
            bytesIn: 0,
            decision: "deny",
            reasonCode: "secret_ref_unavailable_or_stale",
          });
          throw new ProxyControlError("proxy_route_unenforceable");
        }
        const headerName = String(slot.header || "authorization");
        const headerValue = slot.prefix ? `${slot.prefix}${resolved.value}` : resolved.value;
        flatHeaders.push(headerName, headerValue);
        authorizedSlots.push(headerName.toLowerCase());
      }
    }

    // Phase-1 secret-egress leak guard (excludes authorized injected slots).
    const scan = scanForSecretLeaks({
      taggedSecrets,
      pathAndQuery: `${currentUrl.pathname}${currentUrl.search}`,
      headers: flatHeaders,
      bodyText: bodyBuf.toString("utf8"),
      authorizedHeaderSlots: authorizedSlots,
    });
    if (scan.matched) {
      const mode = policy.secretGuardMode ?? "block";
      emitAudit({
        method: currentMethod,
        host: currentUrl.hostname,
        port: check.port,
        status: mode === "block" ? 403 : 200,
        bytesOut: 0,
        bytesIn: 0,
        decision: mode === "block" ? "deny" : "flag",
        reasonCode: "secret_leak_detected",
        leakTags: scan.hits.map((h) => `${h.tag}:${h.location}:${h.encoding}`),
      });
      if (mode === "block") {
        throw new ProxyControlError("proxy_route_unenforceable");
      }
    }

    const sendBody = hop === 0 && !SAFE_METHODS.has(currentMethod) ? bodyBuf : Buffer.alloc(0);
    const reqHeaders = {};
    for (let i = 0; i + 1 < flatHeaders.length; i += 2) {
      reqHeaders[flatHeaders[i]] = flatHeaders[i + 1];
    }
    if (sendBody.length > 0) {
      reqHeaders["content-length"] = String(sendBody.length);
    }

    const requester = currentUrl.protocol === "https:" ? httpsRequest : httpRequest;
    const response = await new Promise((resolve, reject) => {
      const req = requester(
        currentUrl,
        {
          method: currentMethod,
          headers: reqHeaders,
          agent: false,
          timeout: timeoutMs,
          rejectUnauthorized: true,
        },
        (res) => {
          const chunks = [];
          let total = 0;
          const maxBytes = policy.maxResponseBytes ?? 8 * 1024 * 1024;
          res.on("data", (chunk) => {
            total += chunk.length;
            if (total > maxBytes) {
              res.destroy();
              reject(new ProxyControlError("proxy_capacity"));
              return;
            }
            chunks.push(chunk);
          });
          res.on("end", () => {
            resolve({
              statusCode: res.statusCode ?? 0,
              headers: res.headers,
              body: Buffer.concat(chunks, total),
            });
          });
          res.on("error", reject);
        },
      );
      req.on("timeout", () => {
        req.destroy(new ProxyControlError("proxy_unavailable"));
      });
      req.on("error", reject);
      if (sendBody.length > 0) req.write(sendBody);
      req.end();
    });

    if (response.statusCode >= 300 && response.statusCode < 400 && response.headers.location) {
      if (hop === MAX_REDIRECTS) {
        throw new ProxyControlError("proxy_route_unenforceable");
      }
      currentUrl = new URL(response.headers.location, currentUrl);
      if (response.statusCode === 301 || response.statusCode === 302 || response.statusCode === 303) {
        currentMethod = "GET";
      }
      continue;
    }

    emitAudit({
      method: currentMethod,
      host: currentUrl.hostname,
      port: check.port,
      status: response.statusCode,
      bytesOut: sendBody.length,
      bytesIn: response.body.length,
      decision: "allow",
      reasonCode: "ok",
    });
    return response;
  }

  throw new ProxyControlError("proxy_route_unenforceable");
}

/**
 * Per-agent HTTP/HTTPS forward egress proxy server:
 * - Authenticates per-agent route token via `Proxy-Authorization: Bearer <token>` (stripped before upstream).
 * - `CONNECT host:port`: raw TLS passthrough (ZERO TLS MITM) after explicit host:port allowlist check.
 * - Plain HTTP requests: full destination/method/path allowlist + phase-1 secret-egress leak guard + rate/byte limits.
 * - Emits metadata-only audit events.
 */
export function createEgressProxyServer({
  resolveAgentBinding,
  secretResolver = null,
  onAudit,
  allowLoopbackForTests = false,
  maxRequestsPerMinute = 120,
  maxBytesPerMinute = 32 * 1024 * 1024,
} = {}) {
  if (typeof resolveAgentBinding !== "function") {
    throw new ProxyControlError("proxy_protocol_invalid");
  }
  const resolver = validateSecretResolverPort(secretResolver);
  const limiter = createRateLimiter({ maxRequestsPerMinute, maxBytesPerMinute });

  function extractToken(headersObj) {
    const raw = headersObj["proxy-authorization"];
    if (typeof raw !== "string") return null;
    const match = /^Bearer\s+([0-9a-f]{64})$/i.exec(raw.trim());
    return match ? match[1].toLowerCase() : null;
  }

  const server = createServer(async (req, res) => {
    const startedAt = Date.now();
    const requestId = `egr_${randomUUID().replace(/-/g, "").slice(0, 16)}`;
    const token = extractToken(req.headers);
    const binding = token ? resolveAgentBinding(token) : null;
    if (!binding) {
      res.writeHead(407, { "content-type": "application/json", "connection": "close" });
      res.end(JSON.stringify({ error: { code: "proxy_auth_failed" } }));
      return;
    }

    const chunks = [];
    let bodyBytes = 0;
    const maxReqBytes = binding.policy?.maxRequestBytes ?? 4 * 1024 * 1024;
    try {
      for await (const chunk of req) {
        bodyBytes += chunk.length;
        if (bodyBytes > maxReqBytes) {
          res.writeHead(413, { "content-type": "application/json", "connection": "close" });
          res.end(JSON.stringify({ error: { code: "proxy_capacity" } }));
          return;
        }
        chunks.push(chunk);
      }
    } catch {
      res.destroy();
      return;
    }

    if (!limiter.consume(binding.agentId, bodyBytes)) {
      onAudit?.(Object.freeze({
        requestId,
        agentId: binding.agentId,
        mode: "http_proxy",
        method: req.method,
        status: 429,
        bytesOut: bodyBytes,
        bytesIn: 0,
        latencyMs: Date.now() - startedAt,
        decision: "deny",
        reasonCode: "rate_limit_exceeded",
      }));
      res.writeHead(429, { "content-type": "application/json", "connection": "close" });
      res.end(JSON.stringify({ error: { code: "proxy_capacity" } }));
      return;
    }

    const bodyBuf = Buffer.concat(chunks, bodyBytes);
    const forwardHeaders = {};
    for (const [k, v] of Object.entries(req.headers)) {
      const lower = k.toLowerCase();
      if (lower === "proxy-authorization" || lower === "proxy-connection" || lower === "connection") continue;
      forwardHeaders[k] = Array.isArray(v) ? v.join(", ") : v;
    }

    try {
      const upstreamRes = await executeHostHttp({
        binding,
        policy: binding.policy,
        method: req.method ?? "GET",
        url: req.url ?? "",
        headers: forwardHeaders,
        body: bodyBuf,
        secretResolver: resolver,
        onAudit,
        allowLoopbackForTests,
      });
      res.writeHead(upstreamRes.statusCode, { ...upstreamRes.headers, connection: "close" });
      res.end(upstreamRes.body);
    } catch (err) {
      const code = err?.code ?? "proxy_unavailable";
      const status = code === "proxy_capacity" ? 429 : code === "proxy_route_unenforceable" ? 403 : 502;
      res.writeHead(status, { "content-type": "application/json", "connection": "close" });
      res.end(JSON.stringify({ error: { code } }));
    }
  });

  // Raw TLS passthrough CONNECT (ZERO TLS MITM).
  server.on("connect", (req, clientSocket, head) => {
    const startedAt = Date.now();
    const requestId = `egr_${randomUUID().replace(/-/g, "").slice(0, 16)}`;
    const token = extractToken(req.headers);
    const binding = token ? resolveAgentBinding(token) : null;
    if (!binding) {
      clientSocket.write("HTTP/1.1 407 Proxy Authentication Required\r\nConnection: close\r\n\r\n");
      clientSocket.destroy();
      return;
    }

    const match = /^([A-Za-z0-9.-]+|\[[0-9a-fA-F:]+\]):(\d+)$/.exec(req.url ?? "");
    const host = match?.[1]?.replace(/^\[|\]$/g, "");
    const port = match ? Number(match[2]) : NaN;
    if (!host || !Number.isSafeInteger(port) || port < 1 || port > 65535) {
      clientSocket.write("HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n");
      clientSocket.destroy();
      return;
    }

    if (!limiter.consume(binding.agentId, 0)) {
      clientSocket.write("HTTP/1.1 429 Too Many Requests\r\nConnection: close\r\n\r\n");
      clientSocket.destroy();
      return;
    }

    const check = matchConnectRule(host, port, binding.policy?.allowlist, { allowLoopbackForTests });
    if (!check.allowed) {
      onAudit?.(Object.freeze({
        requestId,
        agentId: binding.agentId,
        mode: "connect_tunnel",
        method: "CONNECT",
        host,
        port,
        status: 403,
        bytesOut: 0,
        bytesIn: 0,
        latencyMs: Date.now() - startedAt,
        decision: "deny",
        reasonCode: check.reason,
      }));
      clientSocket.write("HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n");
      clientSocket.destroy();
      return;
    }

    const upstream = netConnect(port, host, () => {
      clientSocket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
      if (head && head.length > 0) upstream.write(head);
      let bytesOut = head?.length ?? 0;
      let bytesIn = 0;
      clientSocket.on("data", (d) => { bytesOut += d.length; });
      upstream.on("data", (d) => { bytesIn += d.length; });
      upstream.pipe(clientSocket);
      clientSocket.pipe(upstream);
      const done = () => {
        onAudit?.(Object.freeze({
          requestId,
          agentId: binding.agentId,
          mode: "connect_tunnel",
          method: "CONNECT",
          host,
          port,
          status: 200,
          bytesOut,
          bytesIn,
          latencyMs: Date.now() - startedAt,
          decision: "allow",
          reasonCode: "ok",
        }));
      };
      upstream.once("close", done);
    });
    upstream.on("error", () => {
      clientSocket.write("HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n");
      clientSocket.destroy();
    });
    clientSocket.on("error", () => upstream.destroy());
  });

  return server;
}
