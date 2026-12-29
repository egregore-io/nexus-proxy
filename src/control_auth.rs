//! Signatures on the control channel: both sides prove every message with an
//! HMAC over the envelope and the body, and no envelope is accepted twice.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, Mac};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::HashMap;

use crate::protocol::{is_opaque_id, validate_proof, validate_request, validate_response};
use crate::refusal::*;
use crate::strict_json;

pub const CONTROL_HEADER: &str = "x-nexus-control-proof";
pub const MAX_BODY_BYTES: usize = 65_536;
pub const MAX_HEADER_BYTES: usize = 10_923;
const MAX_PROOF_BYTES: usize = 8_192;
const MAX_LIFETIME_MS: i64 = 30_000;
const MAX_CLOCK_SKEW_MS: i64 = 5_000;
const MAX_REMEMBERED: usize = 4_096;

/// The shared key. It has no `Debug` and is wiped when dropped.
pub struct ControlKey(Box<[u8; 32]>);

impl ControlKey {
    pub fn new(mut bytes: Vec<u8>) -> Outcome<Self> {
        let key = <[u8; 32]>::try_from(bytes.as_slice()).map(|key| Self(Box::new(key)));
        wipe(&mut bytes);
        key.map_err(|_| UNAVAILABLE)
    }

    fn mac(&self, material: &[u8]) -> Hmac<Sha256> {
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.0[..]).expect("HMAC takes any key length");
        mac.update(material);
        mac
    }

    /// Verify a loopback `GET /nexus/v1/stream` proof (`<ts_ms>.<hex_hmac>`).
    pub fn verify_stream_proof(&self, path_and_query: &str, header: &str, now_ms: i64) -> bool {
        let Some((ts_str, hex_mac)) = header.split_once('.') else {
            return false;
        };
        let Ok(ts_ms) = ts_str.parse::<i64>() else {
            return false;
        };
        if (now_ms - ts_ms).abs() > MAX_LIFETIME_MS {
            return false;
        }
        let Ok(provided) = hex::decode(hex_mac) else {
            return false;
        };
        let material = format!("nexus-proxy-stream\n{path_and_query}\n{ts_ms}\n");
        self.mac(material.as_bytes()).verify_slice(&provided).is_ok()
    }

    #[cfg(test)]
    pub fn sign_stream_proof(&self, path_and_query: &str, ts_ms: i64) -> String {
        let material = format!("nexus-proxy-stream\n{path_and_query}\n{ts_ms}\n");
        let mac = hex::encode(self.mac(material.as_bytes()).finalize().into_bytes());
        format!("{ts_ms}.{mac}")
    }
}

impl Drop for ControlKey {
    fn drop(&mut self) {
        wipe(&mut self.0[..]);
    }
}

pub fn wipe(bytes: &mut [u8]) {
    bytes.fill(0);
    std::hint::black_box(bytes);
}

pub fn digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

pub fn random_id() -> String {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).expect("the system has randomness");
    hex::encode(bytes)
}

/// Length-prefixed envelope fields, so that no two envelopes sign the same bytes.
fn material(proof: &Value, path: &str, body: &[u8]) -> Outcome<Vec<u8>> {
    let text = |name: &str| match &proof[name] {
        Value::Null => String::new(),
        Value::String(text) => text.clone(),
        other => other.to_string(),
    };
    if path.strip_prefix("/nexus/v1/") != proof["operation"].as_str() || body.len() > MAX_BODY_BYTES {
        return Err(PROTOCOL_INVALID);
    }
    let fields = [
        format!("nexus-proxy/control/v1/{}", text("direction")),
        text("pluginInterface"),
        text("grantId"),
        text("manifestDigest"),
        text("requestId"),
        text("issuedAtMs"),
        text("expiresAtMs"),
        text("nonce"),
        text("instanceId"),
        text("coreEpoch"),
        text("operation"),
        "POST".into(),
        path.into(),
        text("status"),
        text("requestDigest"),
        digest(body),
    ];
    let mut out = Vec::new();
    for field in fields {
        out.extend_from_slice(&(field.len() as u32).to_be_bytes());
        out.extend_from_slice(field.as_bytes());
    }
    Ok(out)
}

pub struct SignedReply {
    pub header: String,
}

/// Sign a reply. `proof` is the complete envelope except for its `mac`.
pub fn sign_reply(mut proof: Value, path: &str, body: &[u8], key: &ControlKey) -> Outcome<SignedReply> {
    proof["mac"] = "0".repeat(64).into();
    validate_proof(&proof)?;
    let payload = strict_json::parse(body, MAX_BODY_BYTES)?;
    let operation = proof["operation"].as_str().ok_or(PROTOCOL_INVALID)?;
    validate_response(operation, &payload)?;
    let status = proof["status"].as_i64().ok_or(PROTOCOL_INVALID)?;
    if (status >= 400) != payload.get("error").is_some() || (300..400).contains(&status) {
        return Err(PROTOCOL_INVALID);
    }
    let material = material(&proof, path, body)?;
    proof["mac"] = hex::encode(key.mac(&material).finalize().into_bytes()).into();
    let encoded = proof.to_string();
    if encoded.len() > MAX_PROOF_BYTES {
        return Err(PROTOCOL_INVALID);
    }
    Ok(SignedReply { header: URL_SAFE_NO_PAD.encode(encoded) })
}

/// Remembers the nonces of envelopes that are still valid.
pub struct ReplayFence {
    entries: HashMap<String, i64>,
    watermark: i64,
    maximum: usize,
}

impl Default for ReplayFence {
    fn default() -> Self {
        Self { entries: HashMap::new(), watermark: 0, maximum: MAX_REMEMBERED }
    }
}

impl ReplayFence {
    fn consume(&mut self, nonce: &str, expires_at: i64, now: i64) -> Outcome<()> {
        if now < self.watermark {
            return Err(CONTROL_EXPIRED);
        }
        self.watermark = now;
        self.entries.retain(|_, expiry| *expiry > now);
        if self.entries.contains_key(nonce) {
            return Err(REPLAY);
        }
        if self.entries.len() >= self.maximum {
            return Err(CAPACITY);
        }
        self.entries.insert(nonce.into(), expires_at);
        Ok(())
    }
}

/// What this process knows by itself, never taken from the received envelope.
pub struct Identity {
    pub grant_id: String,
    pub manifest_digest: String,
    pub instance_id: String,
}

pub struct Verified {
    pub proof: Value,
    pub payload: Value,
    pub message_digest: String,
}

pub enum Rejected {
    /// Nothing about the sender is proven; the answer stays unsigned and does
    /// not say what was wrong.
    Unproven(#[cfg_attr(not(test), allow(dead_code))] Refusal),
    /// Proven to come from Nexus, but from an older start of it.
    StaleEpoch { proof: Box<Value>, message_digest: String },
}

impl From<Refusal> for Rejected {
    fn from(refusal: Refusal) -> Self {
        Self::Unproven(refusal)
    }
}

fn decode_header(header: &str) -> Outcome<Value> {
    if header.len() > MAX_HEADER_BYTES {
        return Err(PROTOCOL_INVALID);
    }
    let raw = URL_SAFE_NO_PAD.decode(header).map_err(|_| PROTOCOL_INVALID)?;
    let proof = strict_json::parse(&raw, MAX_PROOF_BYTES)?;
    validate_proof(&proof)?;
    Ok(proof)
}

/// Check a request from Nexus. A higher epoch is only proven here, the store
/// has to record it before anything is done with it.
#[allow(clippy::too_many_arguments)]
pub fn verify_request(
    header: &str,
    path: &str,
    body: &[u8],
    key: &ControlKey,
    identity: &Identity,
    minimum_epoch: i64,
    now: i64,
    fence: &mut ReplayFence,
) -> Result<Verified, Rejected> {
    let proof = decode_header(header)?;
    let material = material(&proof, path, body)?;
    let mac = hex::decode(proof["mac"].as_str().unwrap_or_default()).map_err(|_| PROTOCOL_INVALID)?;
    key.mac(&material).verify_slice(&mac).map_err(|_| AUTH_FAILED)?;
    if proof["direction"] != "core-to-plugin"
        || proof["grantId"] != identity.grant_id.as_str()
        || proof["manifestDigest"] != identity.manifest_digest.as_str()
    {
        return Err(AUTH_FAILED.into());
    }
    let discovery = proof["operation"] == "health" && proof["instanceId"].is_null();
    if !discovery && proof["instanceId"] != identity.instance_id.as_str() {
        return Err(AUTH_FAILED.into());
    }
    let number = |name: &str| proof[name].as_i64().ok_or(PROTOCOL_INVALID);
    let (issued, expires) = (number("issuedAtMs")?, number("expiresAtMs")?);
    if issued > now + MAX_CLOCK_SKEW_MS || expires <= now || expires - issued > MAX_LIFETIME_MS {
        return Err(CONTROL_EXPIRED.into());
    }
    let message_digest = digest(&material);
    if number("coreEpoch")? < minimum_epoch {
        return Err(Rejected::StaleEpoch { proof: Box::new(proof), message_digest });
    }
    let payload = strict_json::parse(body, MAX_BODY_BYTES)?;
    validate_request(proof["operation"].as_str().unwrap_or_default(), &payload)?;
    let nonce = proof["nonce"].as_str().filter(|nonce| is_opaque_id(nonce)).ok_or(PROTOCOL_INVALID)?;
    fence.consume(nonce, expires, now)?;
    Ok(Verified { proof, payload, message_digest })
}

#[cfg(test)]
pub mod tests;
