import { ProxyControlError } from "./control-auth.mjs";

const fail = (code = "proxy_protocol_invalid") => {
  throw new ProxyControlError(code);
};

/**
 * Narrow interface to the separate `nexus-accounts` extension.
 * Supplies opaque account binding metadata only; never login files or OAuth tokens.
 */
export function validateAccountBindingPort(port) {
  if (port === undefined || port === null) return null;
  if (typeof port !== "object" || typeof port.getAccountBinding !== "function") {
    fail("proxy_protocol_invalid");
  }
  return port;
}

/**
 * Narrow interface to the separate `nexus-secrets` extension.
 * The proxy holds NO secret store and NO auth flows; it asks `nexus-secrets`
 * to resolve an approved credential reference ONLY at the host I/O boundary
 * (and optionally supply in-memory tagged secret values for the phase-1 outbound
 * leak scanner).
 */
export function validateSecretResolverPort(port) {
  if (port === undefined || port === null) return null;
  if (typeof port !== "object" || typeof port.resolveRef !== "function") {
    fail("proxy_protocol_invalid");
  }
  if (port.getTaggedSecretValues !== undefined && typeof port.getTaggedSecretValues !== "function") {
    fail("proxy_protocol_invalid");
  }
  return port;
}
