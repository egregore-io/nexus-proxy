//! The cases of `test/control-auth.test.mjs`, with the same vectors. What they
//! check about replies *received* is the side of Nexus; the proxy only sends them.

use super::*;
use serde_json::json;
use std::sync::LazyLock;

static FIXTURES: LazyLock<Value> =
    LazyLock::new(|| serde_json::from_str(include_str!("../../fixtures/control-vectors.json")).unwrap());

/// Sign as Nexus does.
pub fn sign_request(mut proof: Value, path: &str, body: &[u8], key: &ControlKey) -> (String, String) {
    let material = material(&proof, path, body).unwrap();
    proof["mac"] = hex::encode(key.mac(&material).finalize().into_bytes()).into();
    (raw_header(&proof), digest(&material))
}

/// Check a reply as Nexus does, and return its envelope.
pub fn read_reply(header: &str, path: &str, body: &[u8], key: &ControlKey) -> Value {
    let proof = decode_header(header).unwrap();
    let mac = hex::decode(proof["mac"].as_str().unwrap()).unwrap();
    key.mac(&material(&proof, path, body).unwrap()).verify_slice(&mac).expect("a valid signature");
    proof
}

fn key() -> ControlKey {
    ControlKey::new(hex::decode(FIXTURES["publicTestKeyHex"].as_str().unwrap()).unwrap()).unwrap()
}

fn bytes(value: &Value) -> Vec<u8> {
    hex::decode(value.as_str().unwrap()).unwrap()
}

#[derive(Clone)]
struct Input {
    header: String,
    path: String,
    body: Vec<u8>,
    grant_id: String,
    manifest_digest: String,
    instance_id: String,
    epoch: i64,
    now: i64,
}

fn raw_header(proof: &Value) -> String {
    URL_SAFE_NO_PAD.encode(proof.to_string())
}

fn input() -> Input {
    let request = &FIXTURES["request"];
    let field = |name: &str| request["proof"][name].as_str().unwrap().to_owned();
    Input {
        header: raw_header(&request["proof"]),
        path: request["path"].as_str().unwrap().into(),
        body: bytes(&request["bodyHex"]),
        grant_id: field("grantId"),
        manifest_digest: field("manifestDigest"),
        instance_id: field("instanceId"),
        epoch: 7,
        now: FIXTURES["nowMs"].as_i64().unwrap(),
    }
}

fn signed(changes: Value, path: &str, body: &[u8]) -> Input {
    let mut proof = FIXTURES["request"]["proof"].clone();
    proof.as_object_mut().unwrap().extend(changes.as_object().unwrap().clone());
    let material = material(&proof, path, body).unwrap();
    proof["mac"] = hex::encode(key().mac(&material).finalize().into_bytes()).into();
    Input { header: raw_header(&proof), path: path.into(), body: body.into(), ..input() }
}

fn verify_with(input: &Input, key: &ControlKey, fence: &mut ReplayFence) -> Outcome<Verified> {
    let identity = Identity {
        grant_id: input.grant_id.clone(),
        manifest_digest: input.manifest_digest.clone(),
        instance_id: input.instance_id.clone(),
    };
    verify_request(&input.header, &input.path, &input.body, key, &identity, input.epoch, input.now, fence).map_err(
        |rejected| match rejected {
            Rejected::Unproven(refusal) => refusal,
            Rejected::StaleEpoch { .. } => EPOCH_STALE,
        },
    )
}

fn verify(input: &Input) -> Outcome<Value> {
    verify_with(input, &key(), &mut ReplayFence::default()).map(|verified| verified.proof)
}

/// independent Python golden request / reply: exact field lengths, bytes, digest and MAC
#[test]
fn golden_messages_have_the_same_bytes_digest_and_mac() {
    for name in ["request", "reply"] {
        let vector = &FIXTURES[name];
        let (path, body) = (vector["path"].as_str().unwrap(), bytes(&vector["bodyHex"]));
        let signed = material(&vector["proof"], path, &body).unwrap();
        let fields: Vec<u8> = vector["fieldHex"]
            .as_array()
            .unwrap()
            .iter()
            .map(bytes)
            .flat_map(|field| [&(field.len() as u32).to_be_bytes()[..], &field].concat())
            .collect();
        assert_eq!(hex::encode(&signed), vector["signingBytesHex"], "{name}");
        assert_eq!(signed, fields, "{name}");
        assert_eq!(digest(&signed), vector["messageDigest"], "{name}");
        assert_eq!(hex::encode(key().mac(&signed).finalize().into_bytes()), vector["macHex"], "{name}");
    }
    let request = verify_with(&input(), &key(), &mut ReplayFence::default()).unwrap();
    assert_eq!(request.message_digest, FIXTURES["request"]["messageDigest"]);
    assert_eq!(request.payload, serde_json::from_slice::<Value>(&input().body).unwrap());
    let reply = &FIXTURES["reply"];
    let sent = sign_reply(reply["proof"].clone(), reply["path"].as_str().unwrap(), &bytes(&reply["bodyHex"]), &key()).unwrap();
    assert_eq!(decode_header(&sent.header).unwrap(), reply["proof"]);
}

/// cross-language refusal vector: every one that concerns a request
#[test]
fn refusal_vectors_give_the_same_code() {
    let mut checked = 0;
    for case in FIXTURES["negativeCases"].as_array().unwrap().iter().filter(|case| case["source"] == "request") {
        let mut input = input();
        if let Some(changes) = case["overrideProof"].as_object() {
            let mut proof = FIXTURES["request"]["proof"].clone();
            proof.as_object_mut().unwrap().extend(changes.clone());
            input.header = raw_header(&proof);
        }
        if let Some(header) = case["header"].as_str() {
            input.header = header.into();
        }
        if !case["bodyHex"].is_null() {
            input.body = bytes(&case["bodyHex"]);
        }
        input.now = case["nowMs"].as_i64().unwrap_or(input.now);
        let mut fence = ReplayFence::default();
        if case["verifyTwice"] == true {
            assert!(verify_with(&input, &key(), &mut fence).is_ok());
        }
        let refusal = verify_with(&input, &key(), &mut fence).err().expect("refused");
        assert_eq!(case["expectedCode"], refusal.0, "{}", case["name"]);
        checked += 1;
    }
    assert_eq!(checked, 18);
}

/// a valid MAC cannot cross grant, manifest, epoch, instance
#[test]
fn a_valid_signature_is_good_for_one_proxy_only() {
    let id = "ab".repeat(16);
    for wrong in [
        Input { grant_id: id.clone(), ..input() },
        Input { manifest_digest: "ab".repeat(32), ..input() },
        Input { instance_id: id, ..input() },
    ] {
        assert_eq!(verify(&wrong), Err(AUTH_FAILED));
    }
}

/// actual HTTP path is authenticated. The method is checked in `control_http`.
#[test]
fn the_path_is_signed() {
    for path in ["/nexus/v1/launch?x=1", "/nexus/v1/retire"] {
        assert_eq!(verify(&Input { path: path.into(), ..input() }), Err(PROTOCOL_INVALID));
    }
}

/// invalid MAC and invalid authenticated payload never spend the nonce
#[test]
fn a_refused_message_does_not_use_up_its_nonce() {
    let mut fence = ReplayFence { maximum: 1, ..ReplayFence::default() };
    let other = ControlKey::new(vec![0; 32]).unwrap();
    assert_eq!(verify_with(&input(), &other, &mut fence).err(), Some(AUTH_FAILED));
    let unknown = signed(json!({}), "/nexus/v1/launch", br#"{"unknown":true}"#);
    assert_eq!(verify_with(&unknown, &key(), &mut fence).err(), Some(PROTOCOL_INVALID));
    assert!(verify_with(&input(), &key(), &mut fence).is_ok());
}

/// capacity refuses without evicting a live nonce; expiry and clock rollback
/// are conservative
#[test]
fn nonces_are_remembered_as_long_as_they_count() {
    let mut fence = ReplayFence { maximum: 1, ..ReplayFence::default() };
    let launch = |changes: Value| signed(changes, "/nexus/v1/launch", &input().body);
    let mut check = |input: &Input| verify_with(input, &key(), &mut fence).err();
    assert_eq!(check(&input()), None);
    let second = launch(json!({"nonce": "ab".repeat(16)}));
    assert_eq!(check(&second), Some(CAPACITY));
    assert_eq!(check(&input()), Some(REPLAY));
    let later = launch(json!({"nonce": "bc".repeat(16), "issuedAtMs": 1_700_000_010_000_i64, "expiresAtMs": 1_700_000_030_000_i64}));
    assert_eq!(check(&Input { now: 1_700_000_020_001, ..later }), None);
    assert_eq!(check(&second), Some(CONTROL_EXPIRED));
}

/// long lifetimes and future-issued envelopes refuse despite a correct MAC
#[test]
fn a_message_is_valid_for_a_short_time_only() {
    for times in [
        json!({"expiresAtMs": 1_700_000_030_001_i64}),
        json!({"issuedAtMs": 1_700_000_006_001_i64, "expiresAtMs": 1_700_000_020_000_i64}),
    ] {
        assert_eq!(verify(&signed(times, "/nexus/v1/launch", &input().body)), Err(CONTROL_EXPIRED));
    }
}

/// proof header requires canonical unpadded base64url and unique decoded keys
#[test]
fn the_envelope_has_one_spelling() {
    assert!(decode_header(&input().header).is_ok());
    assert_eq!(decode_header(&(input().header + "=")), Err(PROTOCOL_INVALID));
    assert_eq!(decode_header(&"x".repeat(11_000)), Err(PROTOCOL_INVALID));
    let text = FIXTURES["request"]["proof"].to_string();
    let twice = text.replace("\"coreEpoch\":7", "\"coreEpoch\":7,\"coreEpoch\":7");
    assert_ne!(text, twice);
    assert_eq!(decode_header(&URL_SAFE_NO_PAD.encode(twice)), Err(PROTOCOL_INVALID));
}

/// health is the only authenticated instance-discovery exchange; plugin health
/// accepts unbound or its own instance without trusting the received ID
#[test]
fn only_a_health_question_may_leave_the_instance_open() {
    let health = |instance: Value| signed(json!({"operation": "health", "instanceId": instance}), "/nexus/v1/health", b"{}");
    assert!(verify(&health(Value::Null)).is_ok());
    assert!(verify(&health(input().instance_id.into())).is_ok());
    assert_eq!(verify(&health("ab".repeat(16).into())), Err(AUTH_FAILED));
    let launch = signed(json!({"instanceId": null}), "/nexus/v1/launch", &input().body);
    assert_eq!(verify(&launch), Err(PROTOCOL_INVALID), "the contract does not allow it at all");
}

/// new Core epochs are authenticated candidates against a trusted durable floor
#[test]
fn an_older_nexus_is_recognized_and_a_newer_one_only_proven() {
    assert_eq!(verify(&Input { epoch: 0, ..input() }).unwrap()["coreEpoch"], 7);
    assert_eq!(verify(&Input { epoch: 8, ..input() }), Err(EPOCH_STALE));
    let other = ControlKey::new(vec![0; 32]).unwrap();
    assert_eq!(verify_with(&input(), &other, &mut ReplayFence::default()).err(), Some(AUTH_FAILED));
    let reply = &FIXTURES["reply"];
    let reply = Input { header: raw_header(&reply["proof"]), body: bytes(&reply["bodyHex"]), epoch: 0, ..input() };
    assert_eq!(verify(&reply), Err(AUTH_FAILED));
}
