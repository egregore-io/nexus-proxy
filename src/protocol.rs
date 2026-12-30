//! Checks control messages against the generic Control v1 wire contract.
//! The proxy knows no specific agent program, provider, or protocol name.

use serde_json::{Map, Value};

use crate::config::Upstream;
use crate::refusal::{Outcome, PROTOCOL_INVALID};
use crate::strict_json::MAX_SAFE_INTEGER;

pub const OPERATIONS: [&str; 9] = [
    "health", "launch", "renew", "rebind", "retire", "witness.next", "witness.ack", "turn.boundary",
    "exchange.stop",
];

const REFUSAL_CODES: [&str; 16] = [
    "proxy_protocol_invalid",
    "proxy_auth_failed",
    "proxy_control_expired",
    "proxy_replay",
    "proxy_capacity",
    "proxy_grant_unknown",
    "proxy_manifest_changed",
    "proxy_instance_changed",
    "proxy_epoch_stale",
    "proxy_binding_conflict",
    "proxy_route_unknown",
    "proxy_route_retired",
    "proxy_route_expired",
    "proxy_route_unenforceable",
    "proxy_witness_pending",
    "proxy_unavailable",
];

fn lower_hex(text: &str, length: usize) -> bool {
    text.len() == length && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn is_opaque_id(text: &str) -> bool {
    lower_hex(text, 32)
}

pub fn is_digest(text: &str) -> bool {
    lower_hex(text, 64)
}

fn name_like(text: &str, first: fn(u8) -> bool, rest: fn(u8) -> bool, maximum: usize) -> bool {
    let bytes = text.as_bytes();
    !bytes.is_empty() && bytes.len() <= maximum && first(bytes[0]) && bytes[1..].iter().all(|b| rest(*b))
}

pub fn is_identifier(text: &str) -> bool {
    name_like(
        text,
        |b| b.is_ascii_alphanumeric(),
        |b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'),
        128,
    )
}

/// Clean relative route suffix (empty, or slash-separated segments with no
/// leading/trailing slash and no dot-segments).
pub fn is_route_suffix(text: &str) -> bool {
    if text.is_empty() {
        return true;
    }
    if text.len() > 128 || text.starts_with('/') || text.ends_with('/') {
        return false;
    }
    text.split('/').all(|segment| {
        !segment.is_empty()
            && segment != "."
            && segment != ".."
            && segment.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    })
}

fn package_part(byte: u8) -> bool {
    byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'_' | b'-')
}

fn package_start(byte: u8) -> bool {
    byte.is_ascii_lowercase() || byte.is_ascii_digit()
}

fn is_package_name(text: &str) -> bool {
    let name = match text.strip_prefix('@') {
        None => text,
        Some(scoped) => match scoped.split_once('/') {
            Some((scope, name)) if name_like(scope, package_start, package_part, 64) => name,
            _ => return false,
        },
    };
    name_like(name, package_start, package_part, 128)
}

fn is_semver(text: &str) -> bool {
    let number = |part: &str| {
        !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()) && (part == "0" || !part.starts_with('0'))
    };
    let word = |part: &str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
    let (rest, build) = text.split_once('+').map_or((text, None), |(a, b)| (a, Some(b)));
    let (core, pre) = rest.split_once('-').map_or((rest, None), |(a, b)| (a, Some(b)));
    let core: Vec<&str> = core.split('.').collect();
    core.len() == 3
        && core.iter().all(|part| number(part))
        && build.is_none_or(|b| b.split('.').all(word))
        && pre.is_none_or(|p| {
            p.split('.').all(|part| word(part) && (number(part) || !part.bytes().all(|b| b.is_ascii_digit())))
        })
}

fn is_safe_int(value: &Value, min: i64, max: i64) -> bool {
    value.as_i64().is_some_and(|n| n >= min && n <= max && n.abs() <= MAX_SAFE_INTEGER)
}

fn is_non_neg(value: &Value) -> bool {
    is_safe_int(value, 0, MAX_SAFE_INTEGER)
}

fn is_pos(value: &Value) -> bool {
    is_safe_int(value, 1, MAX_SAFE_INTEGER)
}

fn obj(value: &Value) -> Option<&Map<String, Value>> {
    value.as_object()
}

fn exact_keys(map: &Map<String, Value>, required: &[&str], optional: &[&str]) -> bool {
    required.iter().all(|k| map.contains_key(*k))
        && map.keys().all(|k| required.contains(&k.as_str()) || optional.contains(&k.as_str()))
}

fn is_str_matching(value: &Value, check: fn(&str) -> bool) -> bool {
    value.as_str().is_some_and(check)
}

fn is_opt_str_matching(value: &Value, check: fn(&str) -> bool) -> bool {
    value.is_null() || is_str_matching(value, check)
}

fn is_protocols(value: &Value) -> bool {
    let Some(items) = value.as_array() else { return false };
    if items.len() > 32 {
        return false;
    }
    items.iter().enumerate().all(|(i, item)| {
        is_str_matching(item, is_identifier) && !items[..i].contains(item)
    })
}

fn is_refusal(value: &Value) -> bool {
    let Some(top) = obj(value) else { return false };
    if !exact_keys(top, &["error"], &[]) {
        return false;
    }
    let Some(error) = obj(&top["error"]) else { return false };
    exact_keys(error, &["code"], &[])
        && error["code"].as_str().is_some_and(|code| REFUSAL_CODES.contains(&code))
}

fn is_binding(value: &Value) -> bool {
    const REQUIRED: [&str; 7] = [
        "bindingId", "agentId", "sessionId", "runtimeId", "incarnation", "launchGeneration", "harness",
    ];
    let Some(map) = obj(value) else { return false };
    if !REQUIRED.iter().all(|k| map.contains_key(*k)) || map.len() > 16 {
        return false;
    }
    if !is_str_matching(&map["bindingId"], is_opaque_id)
        || !is_str_matching(&map["agentId"], is_identifier)
        || !is_str_matching(&map["sessionId"], is_identifier)
        || !is_str_matching(&map["runtimeId"], is_identifier)
        || !is_pos(&map["incarnation"])
        || !is_pos(&map["launchGeneration"])
        || !is_str_matching(&map["harness"], is_identifier)
    {
        return false;
    }
    // Nexus may attach opaque caller metadata fields (null or short identifier/label
    // strings) without the proxy knowing their meaning. Never accept nested objects
    // or credential-like keys.
    map.iter().all(|(key, val)| {
        REQUIRED.contains(&key.as_str())
            || (is_identifier(key)
                && !key.to_ascii_lowercase().contains("credential")
                && !key.to_ascii_lowercase().contains("secret")
                && !key.to_ascii_lowercase().contains("token")
                && is_opt_str_matching(val, is_identifier))
    })
}

fn is_standing_instructions(value: &Value) -> bool {
    let Some(map) = obj(value) else { return false };
    if !exact_keys(map, &["text"], &["sha256", "roleId", "projectId", "versionTag"]) {
        return false;
    }
    let text_ok = map["text"].as_str().is_some_and(|s| !s.is_empty() && s.chars().count() <= 65_536);
    let sha_ok = map.get("sha256").is_none_or(|v| {
        v.as_str().is_some_and(|s| !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
    });
    let short = |k: &str, max: usize| {
        map.get(k).is_none_or(|v| v.as_str().is_some_and(|s| !s.is_empty() && s.chars().count() <= max))
    };
    text_ok && sha_ok && short("roleId", 128) && short("projectId", 128) && short("versionTag", 160)
}

fn is_descriptor(value: &Value) -> bool {
    let Some(map) = obj(value) else { return false };
    exact_keys(map, &["protocol", "routeSuffix"], &[])
        && map["protocol"].as_str().is_some_and(|p| p.is_empty() || is_identifier(p))
        && is_str_matching(&map["routeSuffix"], is_route_suffix)
}

fn is_witness(value: &Value) -> bool {
    let Some(map) = obj(value) else { return false };
    exact_keys(
        map,
        &["witnessId", "bindingId", "nativeInstanceDigest", "requestId", "payloadDigest", "observedAtMs"],
        &[],
    ) && is_str_matching(&map["witnessId"], is_opaque_id)
        && is_str_matching(&map["bindingId"], is_opaque_id)
        && is_str_matching(&map["nativeInstanceDigest"], is_digest)
        && is_str_matching(&map["requestId"], is_opaque_id)
        && is_str_matching(&map["payloadDigest"], is_digest)
        && is_non_neg(&map["observedAtMs"])
}

fn is_control_endpoint(value: &Value) -> bool {
    let Some(map) = obj(value) else { return false };
    match map.get("transport").and_then(Value::as_str) {
        Some("http") => {
            exact_keys(map, &["transport", "host", "port"], &[])
                && map["host"] == "127.0.0.1"
                && is_safe_int(&map["port"], 1, 65_535)
        }
        Some("unix") => {
            exact_keys(map, &["transport", "path"], &[])
                && map["path"].as_str().is_some_and(|p| {
                    !p.is_empty()
                        && p.len() <= 4096
                        && p.starts_with('/')
                        && !p.bytes().any(|b| b < 0x20 || b == 0x7f)
                })
        }
        _ => false,
    }
}

fn is_model_listener(value: &Value) -> bool {
    let Some(map) = obj(value) else { return false };
    exact_keys(map, &["scheme", "host", "port"], &[])
        && map["scheme"] == "http"
        && map["host"] == "127.0.0.1"
        && is_safe_int(&map["port"], 1, 65_535)
}

pub fn validate_manifest(value: &Value) -> Outcome<()> {
    let Some(map) = obj(value) else { return Err(PROTOCOL_INVALID) };
    let required = [
        "pluginInterface", "id", "package", "version", "controlEndpoint", "modelListener", "capabilities",
        "protocols",
    ];
    if !exact_keys(map, &required, &[]) || map["pluginInterface"] != 1 {
        return Err(PROTOCOL_INVALID);
    }
    let id_ok = map["id"].as_str().is_some_and(|s| name_like(s, |b| b.is_ascii_lowercase(), package_part, 64));
    let pkg_ok = map["package"].as_str().is_some_and(|s| s.len() <= 214 && is_package_name(s));
    let ver_ok = map["version"].as_str().is_some_and(|s| s.len() >= 5 && s.len() <= 128 && is_semver(s));
    let caps_ok = map["capabilities"].as_array().is_some_and(|items| {
        items.len() == 2
            && items[0] != items[1]
            && items.iter().all(|v| matches!(v.as_str(), Some("model.proxy" | "health")))
    });
    if id_ok
        && pkg_ok
        && ver_ok
        && caps_ok
        && is_control_endpoint(&map["controlEndpoint"])
        && is_model_listener(&map["modelListener"])
        && is_protocols(&map["protocols"])
    {
        Ok(())
    } else {
        Err(PROTOCOL_INVALID)
    }
}

pub fn validate_proof(value: &Value) -> Outcome<()> {
    let Some(map) = obj(value) else { return Err(PROTOCOL_INVALID) };
    let required = [
        "pluginInterface", "direction", "grantId", "manifestDigest", "requestId", "issuedAtMs", "expiresAtMs",
        "nonce", "instanceId", "coreEpoch", "operation", "status", "requestDigest", "mac",
    ];
    if !exact_keys(map, &required, &[])
        || map["pluginInterface"] != 1
        || !is_str_matching(&map["grantId"], is_opaque_id)
        || !is_str_matching(&map["manifestDigest"], is_digest)
        || !is_str_matching(&map["requestId"], is_opaque_id)
        || !is_non_neg(&map["issuedAtMs"])
        || !is_non_neg(&map["expiresAtMs"])
        || !is_str_matching(&map["nonce"], is_opaque_id)
        || !is_pos(&map["coreEpoch"])
        || !is_str_matching(&map["mac"], is_digest)
        || map["expiresAtMs"].as_i64() <= map["issuedAtMs"].as_i64()
    {
        return Err(PROTOCOL_INVALID);
    }
    let op = map["operation"].as_str().ok_or(PROTOCOL_INVALID)?;
    if !OPERATIONS.contains(&op) {
        return Err(PROTOCOL_INVALID);
    }
    let valid = match map["direction"].as_str() {
        Some("core-to-plugin") => {
            let instance_ok = if op == "health" {
                is_opt_str_matching(&map["instanceId"], is_opaque_id)
            } else {
                is_str_matching(&map["instanceId"], is_opaque_id)
            };
            instance_ok && map["status"].is_null() && map["requestDigest"].is_null()
        }
        Some("plugin-to-core") => {
            is_str_matching(&map["instanceId"], is_opaque_id)
                && is_safe_int(&map["status"], 200, 599)
                && is_str_matching(&map["requestDigest"], is_digest)
        }
        _ => false,
    };
    if valid { Ok(()) } else { Err(PROTOCOL_INVALID) }
}

pub fn validate_request(operation: &str, value: &Value) -> Outcome<()> {
    let Some(map) = obj(value) else { return Err(PROTOCOL_INVALID) };
    let ok = match operation {
        "health" => {
            exact_keys(map, &[], &["includeCapabilities"])
                && map.get("includeCapabilities").is_none_or(Value::is_boolean)
        }
        "launch" => {
            let required = [
                "binding", "routeToken", "ownershipRevision", "leaseExpiresAtMs", "nativeInstanceDigest",
            ];
            let optional = ["protocol", "routeSuffix", "upstream", "standingInstructions"];
            exact_keys(map, &required, &optional)
                && is_binding(&map["binding"])
                && is_str_matching(&map["routeToken"], is_digest)
                && is_pos(&map["ownershipRevision"])
                && is_non_neg(&map["leaseExpiresAtMs"])
                && map["nativeInstanceDigest"].is_null()
                && (map.contains_key("protocol") || map.contains_key("upstream"))
                && map.get("protocol").is_none_or(|v| is_str_matching(v, is_identifier))
                && map.get("routeSuffix").is_none_or(|v| is_str_matching(v, is_route_suffix))
                && map.get("upstream").is_none_or(|v| Upstream::from_value(v).is_some())
                && map.get("standingInstructions").is_none_or(is_standing_instructions)
        }
        "renew" => {
            exact_keys(
                map,
                &["bindingId", "ownershipRevision", "nativeInstanceDigest", "leaseExpiresAtMs"],
                &[],
            ) && is_str_matching(&map["bindingId"], is_opaque_id)
                && is_pos(&map["ownershipRevision"])
                && is_str_matching(&map["nativeInstanceDigest"], is_digest)
                && is_non_neg(&map["leaseExpiresAtMs"])
        }
        "rebind" => {
            let required = [
                "binding", "routeToken", "nativeInstanceDigest", "priorCoreEpoch", "ownershipRevision",
                "leaseExpiresAtMs", "firstRequestWitnessId",
            ];
            exact_keys(map, &required, &["standingInstructions", "upstream"])
                && is_binding(&map["binding"])
                && is_str_matching(&map["routeToken"], is_digest)
                && is_str_matching(&map["nativeInstanceDigest"], is_digest)
                && is_pos(&map["priorCoreEpoch"])
                && is_pos(&map["ownershipRevision"])
                && is_non_neg(&map["leaseExpiresAtMs"])
                && is_opt_str_matching(&map["firstRequestWitnessId"], is_opaque_id)
                && map.get("upstream").is_none_or(|v| Upstream::from_value(v).is_some())
                && map.get("standingInstructions").is_none_or(is_standing_instructions)
        }
        "retire" => {
            exact_keys(map, &["bindingId", "ownershipRevision", "reason"], &[])
                && is_str_matching(&map["bindingId"], is_opaque_id)
                && is_pos(&map["ownershipRevision"])
                && matches!(
                    map["reason"].as_str(),
                    Some("exit" | "crash" | "replaced" | "stopped" | "grant_removed")
                )
        }
        "witness.next" => {
            exact_keys(map, &["bindingId", "afterWitnessId", "waitMs"], &[])
                && is_str_matching(&map["bindingId"], is_opaque_id)
                && is_opt_str_matching(&map["afterWitnessId"], is_opaque_id)
                && is_safe_int(&map["waitMs"], 0, 5_000)
        }
        "witness.ack" => {
            exact_keys(map, &["bindingId", "witnessId", "ownershipRevision"], &[])
                && is_str_matching(&map["bindingId"], is_opaque_id)
                && is_str_matching(&map["witnessId"], is_opaque_id)
                && is_pos(&map["ownershipRevision"])
        }
        "turn.boundary" => {
            exact_keys(map, &["bindingId", "ownershipRevision", "boundaryId", "phase", "nativeTurnId"], &[])
                && is_str_matching(&map["bindingId"], is_opaque_id)
                && is_pos(&map["ownershipRevision"])
                && is_str_matching(&map["boundaryId"], is_opaque_id)
                && matches!(map["phase"].as_str(), Some("started" | "completed" | "interrupted"))
                && is_opt_str_matching(&map["nativeTurnId"], is_identifier)
        }
        "exchange.stop" => {
            exact_keys(map, &["exchangeId"], &["reason"])
                && is_str_matching(&map["exchangeId"], is_opaque_id)
                && map.get("reason").is_none_or(|v| {
                    v.is_null() || v.as_str().is_some_and(|s| s.len() <= 512)
                })
        }
        _ => false,
    };
    if ok { Ok(()) } else { Err(PROTOCOL_INVALID) }
}

pub fn validate_response(operation: &str, value: &Value) -> Outcome<()> {
    if is_refusal(value) {
        return Ok(());
    }
    let Some(map) = obj(value) else { return Err(PROTOCOL_INVALID) };
    let ok = match operation {
        "health" => {
            let capabilities_ok = map.get("capabilities").is_none_or(|caps| {
                obj(caps).is_some_and(|cm| {
                    exact_keys(cm, &["rawStream", "bodyHooks"], &[])
                        && cm["rawStream"].is_boolean()
                        && cm["bodyHooks"].is_boolean()
                })
            });
            exact_keys(map, &["pluginInterface", "instanceId", "protocols"], &["capabilities"])
                && map["pluginInterface"] == 1
                && is_str_matching(&map["instanceId"], is_opaque_id)
                && is_protocols(&map["protocols"])
                && capabilities_ok
        }
        "launch" => {
            exact_keys(map, &["bindingId", "instanceId", "descriptor", "leaseExpiresAtMs"], &[])
                && is_str_matching(&map["bindingId"], is_opaque_id)
                && is_str_matching(&map["instanceId"], is_opaque_id)
                && is_descriptor(&map["descriptor"])
                && is_non_neg(&map["leaseExpiresAtMs"])
        }
        "renew" => {
            exact_keys(map, &["bindingId", "leaseExpiresAtMs"], &[])
                && is_str_matching(&map["bindingId"], is_opaque_id)
                && is_non_neg(&map["leaseExpiresAtMs"])
        }
        "rebind" => {
            exact_keys(map, &["bindingId", "leaseExpiresAtMs", "firstRequestWitnessId"], &[])
                && is_str_matching(&map["bindingId"], is_opaque_id)
                && is_non_neg(&map["leaseExpiresAtMs"])
                && is_opt_str_matching(&map["firstRequestWitnessId"], is_opaque_id)
        }
        "retire" => {
            exact_keys(map, &["bindingId", "retired"], &[])
                && is_str_matching(&map["bindingId"], is_opaque_id)
                && map["retired"] == true
        }
        "witness.next" => {
            exact_keys(map, &["bindingId", "witness"], &[])
                && is_str_matching(&map["bindingId"], is_opaque_id)
                && (map["witness"].is_null() || is_witness(&map["witness"]))
        }
        "witness.ack" => {
            exact_keys(map, &["bindingId", "witnessId", "acknowledged"], &[])
                && is_str_matching(&map["bindingId"], is_opaque_id)
                && is_str_matching(&map["witnessId"], is_opaque_id)
                && map["acknowledged"] == true
        }
        "turn.boundary" => {
            exact_keys(map, &["boundaryId", "accepted"], &[])
                && is_str_matching(&map["boundaryId"], is_opaque_id)
                && map["accepted"] == true
        }
        "exchange.stop" => {
            exact_keys(map, &["stopped", "exchangeId"], &[])
                && map["stopped"].is_boolean()
                && is_str_matching(&map["exchangeId"], is_opaque_id)
        }
        _ => false,
    };
    if ok { Ok(()) } else { Err(PROTOCOL_INVALID) }
}

#[cfg(test)]
mod tests;
