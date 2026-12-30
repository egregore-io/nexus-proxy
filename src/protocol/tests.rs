//! Generic Control v1 wire contract tests.

use super::*;
use serde_json::json;

const ID: &str = "abababababababababababababababab";

fn digest() -> String {
    "cd".repeat(32)
}

fn with(value: &Value, changes: Value) -> Value {
    let mut value = value.clone();
    value.as_object_mut().unwrap().extend(changes.as_object().unwrap().clone());
    value
}

fn without(value: &Value, name: &str) -> Value {
    let mut value = value.clone();
    value.as_object_mut().unwrap().remove(name);
    value
}

fn binding() -> Value {
    json!({"bindingId": ID, "agentId": "a_registered", "sessionId": "s_registered", "runtimeId": "r_registered",
           "incarnation": 1, "launchGeneration": 1, "harness": "alpha"})
}

fn manifest() -> Value {
    json!({"pluginInterface": 1, "id": "nexus-proxy", "package": "@nexus/proxy", "version": "1.0.0",
           "controlEndpoint": {"transport": "http", "host": "127.0.0.1", "port": 43121},
           "modelListener": {"scheme": "http", "host": "127.0.0.1", "port": 43122},
           "capabilities": ["model.proxy", "health"], "protocols": ["alpha.wire", "beta.wire"]})
}

fn witness() -> Value {
    json!({"witnessId": ID, "bindingId": ID, "nativeInstanceDigest": digest(), "requestId": ID,
           "payloadDigest": digest(), "observedAtMs": 0})
}

fn request(operation: &str) -> Value {
    match operation {
        "health" => json!({}),
        "launch" => json!({"binding": binding(), "routeToken": digest(), "ownershipRevision": 1, "leaseExpiresAtMs": 60_000,
                           "nativeInstanceDigest": null, "protocol": "alpha.wire", "routeSuffix": "alpha"}),
        "renew" => json!({"bindingId": ID, "ownershipRevision": 1, "nativeInstanceDigest": digest(), "leaseExpiresAtMs": 0}),
        "rebind" => json!({"binding": binding(), "routeToken": digest(), "nativeInstanceDigest": digest(), "priorCoreEpoch": 1,
                           "ownershipRevision": 1, "leaseExpiresAtMs": 0, "firstRequestWitnessId": null}),
        "retire" => json!({"bindingId": ID, "ownershipRevision": 1, "reason": "exit"}),
        "witness.next" => json!({"bindingId": ID, "afterWitnessId": null, "waitMs": 0}),
        "witness.ack" => json!({"bindingId": ID, "witnessId": ID, "ownershipRevision": 1}),
        "exchange.stop" => json!({"exchangeId": ID, "reason": "stopped_by_hook"}),
        _ => json!({"bindingId": ID, "ownershipRevision": 1, "boundaryId": ID, "phase": "started", "nativeTurnId": null}),
    }
}

fn response(operation: &str) -> Value {
    match operation {
        "health" => json!({"pluginInterface": 1, "instanceId": ID, "protocols": ["alpha.wire"]}),
        "launch" => json!({"bindingId": ID, "instanceId": ID, "leaseExpiresAtMs": 0,
                           "descriptor": {"protocol": "alpha.wire", "routeSuffix": "alpha"}}),
        "renew" => json!({"bindingId": ID, "leaseExpiresAtMs": 0}),
        "rebind" => json!({"bindingId": ID, "leaseExpiresAtMs": 0, "firstRequestWitnessId": null}),
        "retire" => json!({"bindingId": ID, "retired": true}),
        "witness.next" => json!({"bindingId": ID, "witness": null}),
        "witness.ack" => json!({"bindingId": ID, "witnessId": ID, "acknowledged": true}),
        "exchange.stop" => json!({"stopped": true, "exchangeId": ID}),
        _ => json!({"boundaryId": ID, "accepted": true}),
    }
}

const GOOD: Outcome<()> = Ok(());
const BAD: Outcome<()> = Err(PROTOCOL_INVALID);

#[test]
fn versions_follow_semver() {
    for good in ["0.0.0-dev.1", "1.2.3", "1.2.3-a-b.0+x-y.01", "1.0.0+build-1"] {
        assert!(is_semver(good), "{good}");
    }
    for bad in ["1.2", "01.2.3", "1.2.3-01", "1.2.3-", "1.2.3+", "1.2.3\n", "v1.2.3"] {
        assert!(!is_semver(bad), "{bad}");
    }
}

#[test]
fn a_manifest_names_a_local_control_address() {
    for endpoint in [
        json!({"transport": "http", "host": "127.0.0.1", "port": 65535}),
        json!({"transport": "unix", "path": "/run/user/1000/nexus-control.sock"}),
    ] {
        assert_eq!(validate_manifest(&with(&manifest(), json!({"controlEndpoint": endpoint}))), GOOD);
    }
    assert_eq!(validate_manifest(&with(&manifest(), json!({"protocols": []}))), GOOD);
}

#[test]
fn a_manifest_cannot_ask_for_more() {
    let control = |changes: Value| json!({"controlEndpoint": with(&manifest()["controlEndpoint"], changes)});
    let model = |changes: Value| json!({"modelListener": with(&manifest()["modelListener"], changes)});
    for changes in [
        control(json!({"host": "0.0.0.0"})),
        control(json!({"host": "localhost"})),
        model(json!({"host": "192.0.2.1"})),
        model(json!({"scheme": "https"})),
        model(json!({"token": "private-token"})),
        json!({"controlEndpoint": {"transport": "unix", "path": "relative.sock"}}),
        json!({"controlEndpoint": {"transport": "unix", "path": "/tmp/bad\n.sock"}}),
        json!({"controlKey": "private-key"}),
        json!({"capabilities": ["model.proxy", "provider.credentials"]}),
        json!({"capabilities": ["model.proxy", "health", "provider.credentials"]}),
        json!({"capabilities": ["model.proxy", "model.proxy"]}),
        json!({"protocols": ["alpha.wire", "alpha.wire"]}),
        json!({"pluginInterface": 2}),
        json!({"pluginInterface": "1"}),
    ] {
        assert_eq!(validate_manifest(&with(&manifest(), changes.clone())), BAD, "{changes}");
    }
}

#[test]
fn every_operation_has_one_closed_shape() {
    for operation in OPERATIONS {
        assert_eq!(validate_request(operation, &request(operation)), GOOD, "{operation}");
        assert_eq!(validate_response(operation, &response(operation)), GOOD, "{operation}");
        assert_eq!(validate_request(operation, &with(&request(operation), json!({"unknown": true}))), BAD);
        assert_eq!(validate_response(operation, &with(&response(operation), json!({"unknown": true}))), BAD);
    }
}

fn fixture(name: &str) -> Value {
    serde_json::from_str::<Value>(include_str!("../../fixtures/control-vectors.json")).unwrap()[name].take()
}

#[test]
fn the_shared_examples_are_valid() {
    let body = |name: &str| -> Value {
        serde_json::from_slice(&hex::decode(fixture(name)["bodyHex"].as_str().unwrap()).unwrap()).unwrap()
    };
    assert_eq!(validate_request("launch", &body("request")), GOOD);
    assert_eq!(validate_response("launch", &body("reply")), GOOD);
    for name in ["request", "reply"] {
        assert_eq!(validate_proof(&fixture(name)["proof"]), GOOD);
    }
}

#[test]
fn any_program_and_per_route_upstream_are_accepted() {
    let custom_binding = with(&binding(), json!({"harness": "nebula", "customTag": "team-a"}));
    let launch_with_upstream = json!({
        "binding": custom_binding,
        "routeToken": digest(),
        "ownershipRevision": 1,
        "leaseExpiresAtMs": 60_000,
        "nativeInstanceDigest": null,
        "routeSuffix": "nebula/custom",
        "upstream": {"origin": "https://127.0.0.1:8443", "basePath": "/wire"},
    });
    assert_eq!(validate_request("launch", &launch_with_upstream), GOOD);
    assert_eq!(
        validate_request("launch", &with(&launch_with_upstream, json!({"upstream": "https://127.0.0.1:8443/wire"}))),
        GOOD
    );
    assert_eq!(
        validate_request("launch", &with(&launch_with_upstream, json!({"upstream": "http://127.0.0.1:8443"}))),
        BAD
    );
    assert_eq!(
        validate_request("launch", &with(&launch_with_upstream, json!({"routeSuffix": "/leading"}))),
        BAD
    );
    assert_eq!(
        validate_request("launch", &with(&launch_with_upstream, json!({"routeSuffix": "../escape"}))),
        BAD
    );
    assert_eq!(
        validate_request("launch", &without(&without(&request("launch"), "protocol"), "upstream")),
        BAD
    );
    assert_eq!(validate_request("launch", &with(&request("launch"), json!({"nativeInstanceDigest": digest()}))), BAD);
    for operation in ["renew", "rebind"] {
        assert_eq!(validate_request(operation, &with(&request(operation), json!({"nativeInstanceDigest": null}))), BAD);
    }
}

#[test]
fn nested_fields_are_closed_as_well() {
    for operation in ["launch", "rebind"] {
        for name in ["agentId", "sessionId", "runtimeId"] {
            let request = with(&request(operation), json!({"binding": without(&binding(), name)}));
            assert_eq!(validate_request(operation, &request), BAD, "{name}");
        }
        let extra = json!({"binding": with(&binding(), json!({"providerCredentials": "private-token"}))});
        assert_eq!(validate_request(operation, &with(&request(operation), extra)), BAD);
    }
    let descriptor = with(&response("launch")["descriptor"], json!({"url": "http://127.0.0.1/"}));
    assert_eq!(validate_response("launch", &with(&response("launch"), json!({"descriptor": descriptor}))), BAD);
    let told = json!({"bindingId": ID, "witness": with(&witness(), json!({"prompt": "private-prompt"}))});
    assert_eq!(validate_response("witness.next", &told), BAD);
}

#[test]
fn optional_values_may_be_there() {
    let good = |operation: &str, changes: Value| assert_eq!(validate_request(operation, &with(&request(operation), changes)), GOOD);
    let bad = |operation: &str, changes: Value| assert_eq!(validate_request(operation, &with(&request(operation), changes)), BAD);
    good("rebind", json!({"firstRequestWitnessId": ID}));
    good("witness.next", json!({"afterWitnessId": ID, "waitMs": 5000}));
    good("turn.boundary", json!({"phase": "completed", "nativeTurnId": "turn_1"}));
    good("turn.boundary", json!({"phase": "interrupted"}));
    assert_eq!(validate_response("rebind", &with(&response("rebind"), json!({"firstRequestWitnessId": ID}))), GOOD);
    assert_eq!(validate_response("witness.next", &json!({"bindingId": ID, "witness": witness()})), GOOD);
    bad("witness.next", json!({"waitMs": 5001}));
    bad("turn.boundary", json!({"phase": "delivered"}));
    assert_eq!(validate_response("witness.ack", &with(&response("witness.ack"), json!({"acknowledged": false}))), BAD);
}

#[test]
fn an_envelope_ends_after_it_begins() {
    let proof = |changes: Value| validate_proof(&with(&fixture("request")["proof"], changes));
    for (issued, expires, expected) in [(0, 1, GOOD), (0, MAX_SAFE_INTEGER, GOOD), (1, 0, BAD), (1, 1, BAD)] {
        assert_eq!(proof(json!({"issuedAtMs": issued, "expiresAtMs": expires})), expected);
    }
    for name in ["issuedAtMs", "expiresAtMs", "coreEpoch"] {
        for value in [json!(-1), json!(0.5), json!(MAX_SAFE_INTEGER + 1), json!("1")] {
            assert_eq!(proof(json!({name: value})), BAD, "{name}");
        }
    }
    assert_eq!(proof(json!({"coreEpoch": 0})), BAD);
}

#[test]
fn each_direction_has_its_own_envelope() {
    let request = |changes: Value| validate_proof(&with(&fixture("request")["proof"], changes));
    let reply = |changes: Value| validate_proof(&with(&fixture("reply")["proof"], changes));
    assert_eq!(request(json!({"operation": "health", "instanceId": null})), GOOD);
    assert_eq!(request(json!({"operation": "health", "instanceId": ID})), GOOD);
    for changes in [
        json!({"instanceId": null}), json!({"direction": "plugin-to-core"}), json!({"direction": "other"}), json!({"status": 200}),
        json!({"requestDigest": digest()}), json!({"mac": digest().to_uppercase()}), json!({"nonce": "short"}),
        json!({"extra": true}), json!({"pluginInterface": 2}),
    ] {
        assert_eq!(request(changes.clone()), BAD, "{changes}");
    }
    for changes in [
        json!({"instanceId": null}), json!({"status": null}), json!({"requestDigest": null}), json!({"status": 199}),
        json!({"status": 600}), json!({"status": "200"}),
    ] {
        assert_eq!(reply(changes.clone()), BAD, "{changes}");
    }
}

#[test]
fn a_refusal_is_a_known_code_and_nothing_else() {
    for operation in OPERATIONS {
        for code in REFUSAL_CODES {
            assert_eq!(validate_response(operation, &json!({"error": {"code": code}})), GOOD);
        }
        for value in [
            json!({"error": {"code": "unexpected_failure"}}),
            json!({"error": {"code": "proxy_auth_failed", "message": "private-token"}}),
            json!({"error": {"code": "proxy_auth_failed"}, "bindingId": ID}),
        ] {
            assert_eq!(validate_response(operation, &value), BAD);
        }
        assert_eq!(validate_request(operation, &json!({"error": {"code": "proxy_auth_failed"}})), BAD);
    }
}

#[test]
fn unknown_operations_and_wrong_types_are_refused_with_the_same_word() {
    for operation in ["unknown", "__proto__", "constructor", "toString", ""] {
        assert_eq!(validate_request(operation, &json!({})), BAD);
        assert_eq!(validate_response(operation, &response("health")), BAD);
    }
    assert_eq!(validate_request("renew", &with(&request("renew"), json!({"ownershipRevision": "1"}))), BAD);
    let secret = "SECRET_SENTINEL_unsafe_value";
    let refusal = validate_request("launch", &with(&request("launch"), json!({"routeToken": secret}))).unwrap_err();
    assert_eq!((refusal.to_string().as_str(), format!("{refusal:?}").contains(secret)), ("proxy_protocol_invalid", false));
}

#[test]
fn health_response_validates_optional_capabilities() {
    assert_eq!(validate_request("health", &json!({})), GOOD);
    assert_eq!(validate_request("health", &json!({"includeCapabilities": true})), GOOD);
    assert_eq!(validate_request("health", &json!({"includeCapabilities": false})), GOOD);
    assert_eq!(validate_request("health", &json!({"includeCapabilities": "yes"})), BAD);
    assert_eq!(validate_request("health", &json!({"extra": true})), BAD);
    assert_eq!(validate_response("health", &response("health")), GOOD);
    assert_eq!(
        validate_response(
            "health",
            &with(&response("health"), json!({"capabilities": {"rawStream": true, "bodyHooks": false}})),
        ),
        GOOD
    );
    assert_eq!(
        validate_response(
            "health",
            &with(&response("health"), json!({"capabilities": {"rawStream": true, "bodyHooks": true}})),
        ),
        GOOD
    );
    for bad_caps in [
        json!({"rawStream": true}),
        json!({"rawStream": true, "bodyHooks": "yes"}),
        json!({"rawStream": true, "bodyHooks": true, "extra": true}),
    ] {
        assert_eq!(
            validate_response("health", &with(&response("health"), json!({"capabilities": bad_caps}))),
            BAD
        );
    }
}
