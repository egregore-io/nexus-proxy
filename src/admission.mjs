import { createHash } from "node:crypto";
import { ProxyControlError } from "./control-auth.mjs";

/**
 * Canonical sorted-key JSON SHA-256 hex digest matching Core's
 * `nexus_mcp_hub::types::canonical_arguments_digest`.
 */
export function canonicalArgumentsDigest(value) {
  const serialize = (v) => {
    if (v === null || typeof v !== "object") return JSON.stringify(v);
    if (Array.isArray(v)) return `[${v.map(serialize).join(",")}]`;
    const keys = Object.keys(v).sort();
    return `{${keys.map((k) => `${JSON.stringify(k)}:${serialize(v[k])}`).join(",")}}`;
  };
  return createHash("sha256").update(serialize(value)).digest("hex");
}

function matchesRule(request, match) {
  if (!match || typeof match !== "object") return false;
  if (match.providerId !== undefined && match.providerId !== "*" && match.providerId !== request.providerId) {
    return false;
  }
  if (match.toolId !== undefined && match.toolId !== "*" && match.toolId !== request.toolId) {
    return false;
  }
  if (match.agentId !== undefined && match.agentId !== "*" && match.agentId !== request.caller?.agentId) {
    return false;
  }
  return true;
}

/**
 * Declarative original-call tool admission evaluator.
 * Evaluates ordered rules (first match wins) against the immutable original call;
 * verifies `originalDigest` before returning any decision; never executes tools.
 */
export function evaluateToolAdmission(request, rules = []) {
  if (!request || typeof request !== "object" || request.schemaVersion !== 1) {
    throw new ProxyControlError("proxy_protocol_invalid");
  }
  const computedDigest = canonicalArgumentsDigest(request.originalArguments ?? null);
  if (request.originalDigest !== computedDigest) {
    throw new ProxyControlError("proxy_protocol_invalid");
  }
  for (const rule of rules) {
    if (!matchesRule(request, rule.match)) continue;
    switch (rule.decision) {
      case "pass":
        return Object.freeze({ decision: "pass" });
      case "deny":
        return Object.freeze({
          decision: "deny",
          reason_code: rule.reasonCode ?? "policy_denied",
          message: rule.message ?? "denied by manager rule",
        });
      case "ask":
        return Object.freeze({
          decision: "ask",
          offer_id: rule.offerId ?? `offer_${request.callId}`,
          reason_code: rule.reasonCode ?? "approval_required",
        });
      case "rewrite": {
        const effective =
          typeof rule.rewrite === "function"
            ? rule.rewrite(structuredClone(request.originalArguments))
            : rule.effectiveArguments;
        return Object.freeze({
          decision: "rewrite",
          effective_arguments: effective,
        });
      }
      case "reroute": {
        if (!rule.targetProviderId || !rule.targetToolId) {
          throw new ProxyControlError("proxy_protocol_invalid");
        }
        const effective =
          typeof rule.rewrite === "function"
            ? rule.rewrite(structuredClone(request.originalArguments))
            : (rule.effectiveArguments ?? request.originalArguments);
        return Object.freeze({
          decision: "reroute",
          target_provider_id: rule.targetProviderId,
          target_tool_id: rule.targetToolId,
          effective_arguments: effective,
        });
      }
      default:
        throw new ProxyControlError("proxy_protocol_invalid");
    }
  }
  return Object.freeze({ decision: "pass" });
}
