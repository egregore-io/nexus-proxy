//! The cases of `test/control-state.test.mjs`, `control-recovery` and
//! `model-endpoint`, with clocks and limits set by the test.

use super::*;
use crate::control_store::tests::Folder;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};

const INSTANCE: &str = "33333333333333333333333333333333";
const NEXT_INSTANCE: &str = "44444444444444444444444444444444";

fn token() -> String {
    "a1".repeat(32)
}

fn other_token() -> String {
    "b2".repeat(32)
}

fn native() -> String {
    "c3".repeat(32)
}

fn payload_digest() -> String {
    "d4".repeat(32)
}

fn binding_id() -> String {
    "55".repeat(16)
}

fn binding() -> Value {
    json!({"bindingId": binding_id(), "agentId": "a_owner", "sessionId": "s_owner", "runtimeId": "r_owner",
           "incarnation": 1, "launchGeneration": 1, "harness": "alpha"})
}

/// The first value with some fields changed.
fn with(mut value: Value, changes: Value) -> Value {
    value.as_object_mut().unwrap().extend(changes.as_object().unwrap().clone());
    value
}

struct Fixture {
    folder: Folder,
    wall: Arc<AtomicI64>,
    elapsed: Arc<AtomicU64>,
    state: ControlState,
}

impl Fixture {
    fn with(limits: Limits) -> Self {
        let folder = Folder::new();
        let (wall, elapsed) = (Arc::new(AtomicI64::new(1_700_000_000_000)), Arc::new(AtomicU64::new(1_000)));
        let state = Self::state(&folder, &wall, &elapsed, INSTANCE, limits);
        Self { folder, wall, elapsed, state }
    }

    fn new() -> Self {
        Self::with(Limits::default())
    }

    fn state(folder: &Folder, wall: &Arc<AtomicI64>, elapsed: &Arc<AtomicU64>, id: &str, limits: Limits) -> ControlState {
        let store = ControlStore::open(&folder.0, &"11".repeat(16), &"22".repeat(32), id).unwrap();
        let (wall, elapsed) = (Arc::clone(wall), Arc::clone(elapsed));
        let clock = Clock {
            wall_ms: Box::new(move || wall.load(Ordering::SeqCst)),
            elapsed: Box::new(move || Duration::from_millis(elapsed.load(Ordering::SeqCst))),
        };
        let upstreams = BTreeMap::from([
            ("alpha.wire".into(), Upstream::new("https://alpha.example.test", "").unwrap()),
            ("beta.wire".into(), Upstream::new("https://beta.example.test", "/v1").unwrap()),
        ]);
        ControlState::with(store, id, &["alpha.wire".into(), "beta.wire".into()], upstreams, None, clock, limits)
    }

    /// The proxy ends and starts again on the same database.
    fn reopen(&mut self) {
        self.state.close();
        self.state = Self::state(&self.folder, &self.wall, &self.elapsed, NEXT_INSTANCE, Limits::default());
    }

    fn lease(&self) -> i64 {
        self.wall.load(Ordering::SeqCst) + 60_000
    }

    fn launch(&self) -> Value {
        json!({"binding": binding(), "routeToken": token(), "protocol": "alpha.wire", "routeSuffix": "alpha",
               "ownershipRevision": 1, "leaseExpiresAtMs": self.lease(), "nativeInstanceDigest": null})
    }

    fn renew(&self) -> Value {
        json!({"bindingId": binding_id(), "ownershipRevision": 1, "nativeInstanceDigest": native(), "leaseExpiresAtMs": self.lease()})
    }

    fn rebind(&self, witness: Option<&str>) -> Value {
        json!({"binding": binding(), "routeToken": token(), "nativeInstanceDigest": native(), "priorCoreEpoch": 1,
               "ownershipRevision": 1, "leaseExpiresAtMs": self.lease(), "firstRequestWitnessId": witness})
    }

    async fn run(&self, operation: &str, payload: Value) -> Outcome<Value> {
        self.state.execute(operation, &payload, 1).await
    }

    async fn activate(&self) {
        self.run("launch", self.launch()).await.unwrap();
        self.run("renew", self.renew()).await.unwrap();
    }

    fn admit(&self) -> tokio::task::JoinHandle<Outcome<Permit>> {
        let state = self.state.clone();
        tokio::spawn(async move { state.admit(&token(), "/alpha/v1/stream", &payload_digest()).await })
    }

    async fn poll(&self, after: Option<&str>, wait_ms: i64) -> Outcome<Value> {
        self.run("witness.next", json!({"bindingId": binding_id(), "afterWitnessId": after, "waitMs": wait_ms})).await
    }

    async fn first_request(&self) -> (tokio::task::JoinHandle<Outcome<Permit>>, String) {
        let pending = self.admit();
        let reply = self.poll(None, 1_000).await.unwrap();
        (pending, reply["witness"]["witnessId"].as_str().expect("a first request asks for confirmation").into())
    }

    async fn confirm(&self, witness: &str) -> Outcome<Value> {
        self.run("witness.ack", json!({"bindingId": binding_id(), "witnessId": witness, "ownershipRevision": 1})).await
    }

    async fn permitted(&self) -> (Permit, String) {
        self.activate().await;
        let (pending, witness) = self.first_request().await;
        self.confirm(&witness).await.unwrap();
        (pending.await.unwrap().unwrap(), witness)
    }

    async fn again(&self) -> Outcome<Permit> {
        self.state.admit(&token(), "/alpha/v1/stream", &payload_digest()).await
    }

    fn stored(&self) -> Record {
        self.state.lock().store.read_binding(&binding_id()).unwrap().unwrap()
    }
}

fn is_stopped(permit: &Permit) -> bool {
    *permit.stopped.borrow()
}

/// health reports only a ready instance. That it refuses before that is given
/// by the start: nobody is listened to earlier.
#[tokio::test]
async fn health_names_this_instance_and_its_protocols() {
    let mut f = Fixture::new();
    assert_eq!(f.state.read_epoch(), Ok(0));
    f.reopen();
    let expected = json!({"pluginInterface": 1, "instanceId": NEXT_INSTANCE, "protocols": ["alpha.wire", "beta.wire"]});
    assert_eq!(f.run("health", json!({})).await, Ok(expected));
    assert_eq!(f.state.read_epoch(), Ok(1));
}

#[tokio::test]
async fn health_reports_configured_capabilities_when_present() {
    let folder = Folder::new();
    let store = ControlStore::open(&folder.0, &"11".repeat(16), &"22".repeat(32), NEXT_INSTANCE).unwrap();
    let state = ControlState::with_capabilities(
        store,
        NEXT_INSTANCE,
        &["alpha.wire".to_owned()],
        BTreeMap::new(),
        true,
        false,
    );
    let reply = state.execute("health", &json!({}), 1).await.unwrap();
    assert_eq!(
        reply,
        json!({
            "pluginInterface": 1,
            "instanceId": NEXT_INSTANCE,
            "protocols": ["alpha.wire"],
        })
    );

    let reply_false = state.execute("health", &json!({"includeCapabilities": false}), 1).await.unwrap();
    assert_eq!(reply_false, reply);

    let reply_caps = state.execute("health", &json!({"includeCapabilities": true}), 1).await.unwrap();
    assert_eq!(
        reply_caps,
        json!({
            "pluginInterface": 1,
            "instanceId": NEXT_INSTANCE,
            "protocols": ["alpha.wire"],
            "capabilities": { "rawStream": true, "bodyHooks": false },
        })
    );
}

/// launch reserves a route without granting native admission or storing
/// token/body material
#[tokio::test]
async fn a_launched_route_sends_nothing_yet() {
    let f = Fixture::new();
    let reply = f.run("launch", f.launch()).await.unwrap();
    assert_eq!((&reply["bindingId"], &reply["instanceId"]), (&json!(binding_id()), &json!(INSTANCE)));
    assert_eq!(reply["descriptor"], json!({"protocol": "alpha.wire", "routeSuffix": "alpha"}));
    let record = f.stored();
    assert_eq!(record.token_digest, token_digest(&token()).unwrap());
    assert!(record.native_instance.is_none() && record.first_witness.is_none() && !record.retired);
    assert!(!format!("{record:?}").contains(&token()));
    assert_eq!(f.again().await.err(), Some(UNAVAILABLE));
}

/// launch enforces route capacity, fixed owners, harness pairing and immutable
/// route credentials
#[tokio::test]
async fn a_binding_and_a_token_are_used_once() {
    let f = Fixture::with(Limits { routes: 2, ..Limits::default() });
    let owner = |changes: Value| with(f.launch(), json!({"binding": with(binding(), changes)}));
    f.run("launch", f.launch()).await.unwrap();
    for name in ["agentId", "sessionId", "runtimeId"] {
        assert_eq!(f.run("launch", owner(json!({name: "different_owner"}))).await, Err(BINDING_CONFLICT));
    }
    assert_eq!(f.run("launch", with(f.launch(), json!({"routeToken": other_token()}))).await, Err(BINDING_CONFLICT));
    let second = owner(json!({"bindingId": "66".repeat(16)}));
    assert_eq!(f.run("launch", second.clone()).await, Err(BINDING_CONFLICT));
    f.run("launch", with(second, json!({"routeToken": other_token()}))).await.unwrap();
    let third = with(owner(json!({"bindingId": "77".repeat(16)})), json!({"routeToken": other_token()}));
    assert_eq!(f.run("launch", third).await, Err(CAPACITY));
}

#[tokio::test]
async fn a_route_can_name_its_own_upstream_and_survive_reopen() {
    let mut f = Fixture::new();
    let custom = json!({
        "binding": with(binding(), json!({"harness": "nebula"})),
        "routeToken": token(),
        "routeSuffix": "nebula",
        "upstream": {"origin": "https://127.0.0.1:9443", "basePath": "/wire"},
        "ownershipRevision": 1,
        "leaseExpiresAtMs": f.lease(),
        "nativeInstanceDigest": null,
    });
    let reply = f.run("launch", custom).await.unwrap();
    assert_eq!(reply["descriptor"], json!({"protocol": "", "routeSuffix": "nebula"}));
    f.run("renew", f.renew()).await.unwrap();
    let state = f.state.clone();
    let pending = tokio::spawn(async move { state.admit(&token(), "/nebula/custom/endpoint", &payload_digest()).await });
    let witness = f.poll(None, 1_000).await.unwrap()["witness"]["witnessId"].as_str().unwrap().to_owned();
    f.confirm(&witness).await.unwrap();
    let permit = pending.await.unwrap().unwrap();
    assert_eq!(permit.upstream(), &Upstream::new("https://127.0.0.1:9443", "/wire").unwrap());
    assert_eq!(permit.downstream_path(), "/custom/endpoint");
    drop(permit);

    f.reopen();
    let rebind = json!({
        "binding": with(binding(), json!({"harness": "nebula"})),
        "routeToken": token(),
        "nativeInstanceDigest": native(),
        "priorCoreEpoch": 1,
        "ownershipRevision": 1,
        "leaseExpiresAtMs": f.lease(),
        "firstRequestWitnessId": witness,
    });
    f.run("rebind", rebind).await.unwrap();
    let permit = f.state.admit(&token(), "/nebula/next", &payload_digest()).await.unwrap();
    assert_eq!(permit.upstream(), &Upstream::new("https://127.0.0.1:9443", "/wire").unwrap());
    assert_eq!(permit.downstream_path(), "/next");
}

/// activation retains the ownership revision and the first request cannot
/// dispatch before witness acknowledgement
#[tokio::test]
async fn the_first_request_waits_for_its_confirmation() {
    let f = Fixture::new();
    f.run("launch", f.launch()).await.unwrap();
    assert_eq!(f.run("renew", with(f.renew(), json!({"ownershipRevision": 2}))).await, Err(BINDING_CONFLICT));
    f.run("renew", f.renew()).await.unwrap();
    let other = with(f.renew(), json!({"nativeInstanceDigest": "e5".repeat(32)}));
    assert_eq!(f.run("renew", other).await, Err(BINDING_CONFLICT));
    let pending = f.admit();
    let witness = f.poll(None, 1_000).await.unwrap()["witness"].clone();
    for (name, value) in [("bindingId", binding_id()), ("nativeInstanceDigest", native()), ("payloadDigest", payload_digest())] {
        assert_eq!(witness[name], value);
    }
    assert_eq!(witness["observedAtMs"], 1_700_000_000_000_i64);
    assert!(!pending.is_finished());
    let id = witness["witnessId"].as_str().unwrap();
    f.confirm(id).await.unwrap();
    let permit = pending.await.unwrap().unwrap();
    assert_eq!(permit.claim(), Ok(()));
    assert_eq!(permit.binding(), &binding());
    drop(permit);
    assert_eq!(f.stored().first_witness.as_deref(), Some(id));
}

/// the acknowledgement is bound to the exact first witness and owner revision
#[tokio::test]
async fn only_the_right_confirmation_counts() {
    let f = Fixture::new();
    f.activate().await;
    let (pending, witness) = f.first_request().await;
    assert_eq!(f.confirm(&"77".repeat(16)).await, Err(BINDING_CONFLICT));
    let wrong = json!({"bindingId": binding_id(), "witnessId": witness, "ownershipRevision": 2});
    assert_eq!(f.run("witness.ack", wrong).await, Err(BINDING_CONFLICT));
    f.confirm(&witness).await.unwrap();
    drop(pending.await.unwrap().unwrap());
    assert_eq!(f.poll(Some(&witness), 0).await, Ok(json!({"bindingId": binding_id(), "witness": null})));
}

/// reopening a plugin requires an exact same-token rebind and preserves the
/// acknowledged witness
#[tokio::test]
async fn after_a_restart_nexus_has_to_take_the_route_over_exactly() {
    let mut f = Fixture::new();
    let (permit, witness) = f.permitted().await;
    drop(permit);
    f.reopen();
    assert_eq!(f.run("renew", f.renew()).await, Err(ROUTE_UNKNOWN));
    assert_eq!(f.run("launch", f.launch()).await, Err(BINDING_CONFLICT));
    let exact = f.rebind(Some(&witness));
    for changes in [
        json!({"routeToken": other_token()}),
        json!({"nativeInstanceDigest": "e5".repeat(32)}),
        json!({"priorCoreEpoch": 2}),
        json!({"firstRequestWitnessId": null}),
        json!({"binding": with(binding(), json!({"sessionId": "s_latest_rollout"}))}),
        json!({"binding": with(binding(), json!({"launchGeneration": 2}))}),
    ] {
        assert_eq!(f.run("rebind", with(exact.clone(), changes)).await, Err(BINDING_CONFLICT));
    }
    assert_eq!(f.run("rebind", exact).await.unwrap()["firstRequestWitnessId"], witness);
    let permit = f.again().await.unwrap();
    assert_eq!((permit.claim(), permit.binding()), (Ok(()), &binding()));
}

/// a higher epoch is durable even when business logic refuses and requires a
/// newer rebind revision
#[tokio::test]
async fn a_newer_nexus_locks_the_older_one_out() {
    let f = Fixture::new();
    let (permit, witness) = f.permitted().await;
    drop(permit);
    let unknown = with(f.renew(), json!({"bindingId": "88".repeat(16)}));
    assert_eq!(f.state.execute("renew", &unknown, 2).await, Err(ROUTE_UNKNOWN));
    assert_eq!(f.state.read_epoch(), Ok(2));
    assert_eq!(f.run("renew", f.renew()).await, Err(EPOCH_STALE));
    let rebind = f.rebind(Some(&witness));
    assert_eq!(f.state.execute("rebind", &rebind, 2).await, Err(BINDING_CONFLICT));
    f.state.execute("rebind", &with(rebind, json!({"ownershipRevision": 2})), 2).await.unwrap();
    f.again().await.unwrap().claim().unwrap();
    assert_eq!(f.stored().core_epoch, 2);
}

/// retirement aborts waiting work and permanently refuses token or binding
/// reuse after reopen
#[tokio::test]
async fn an_ended_route_never_comes_back() {
    let mut f = Fixture::new();
    f.activate().await;
    let (pending, _) = f.first_request().await;
    f.run("retire", json!({"bindingId": binding_id(), "ownershipRevision": 1, "reason": "stopped"})).await.unwrap();
    assert_eq!(pending.await.unwrap().err(), Some(ROUTE_RETIRED));
    assert!(f.stored().retired);
    assert_eq!(f.again().await.err(), Some(ROUTE_UNKNOWN));
    f.reopen();
    assert_eq!(f.run("launch", f.launch()).await, Err(BINDING_CONFLICT));
    assert_eq!(f.run("launch", with(f.launch(), json!({"routeToken": other_token()}))).await, Err(BINDING_CONFLICT));
    assert_eq!(f.run("rebind", f.rebind(None)).await, Err(ROUTE_RETIRED));
}

/// lease admission follows monotonic time despite wall-clock rollback and
/// respects the 60-second ceiling
#[tokio::test]
async fn setting_the_date_back_does_not_extend_a_lease() {
    let f = Fixture::new();
    let long = with(f.launch(), json!({"leaseExpiresAtMs": f.lease() + 5_001}));
    assert_eq!(f.run("launch", long).await, Err(ROUTE_EXPIRED));
    let (permit, witness) = f.permitted().await;
    f.wall.fetch_sub(100_000, Ordering::SeqCst);
    f.elapsed.fetch_add(60_000, Ordering::SeqCst);
    assert_eq!(permit.claim(), Err(ROUTE_EXPIRED));
    assert_eq!(f.again().await.err(), Some(ROUTE_EXPIRED));
    assert_eq!(f.run("renew", f.renew()).await, Err(ROUTE_EXPIRED));
    drop(permit);
    f.run("rebind", f.rebind(Some(&witness))).await.unwrap();
    f.again().await.unwrap().claim().unwrap();
}

/// a held permit rechecks terminal retirement before the caller can dispatch;
/// it is fenced by a newer authenticated Core epoch; a same-epoch ownership
/// revision change invalidates an earlier dispatch permit
#[tokio::test]
async fn a_permit_ends_with_what_it_was_given_for() {
    for change in ["retire", "health", "rebind"] {
        let f = Fixture::new();
        let (permit, witness) = f.permitted().await;
        match change {
            "retire" => f.run("retire", json!({"bindingId": binding_id(), "ownershipRevision": 1, "reason": "exit"})).await,
            "health" => f.state.execute("health", &json!({}), 2).await,
            _ => f.run("rebind", with(f.rebind(Some(&witness)), json!({"ownershipRevision": 2}))).await,
        }
        .unwrap();
        assert!(is_stopped(&permit), "{change}");
        assert_eq!(permit.claim(), Err(UNAVAILABLE), "{change}");
        tokio::time::timeout(Duration::from_secs(1), permit.stopped()).await.expect("a running request hears of it");
        if change == "rebind" {
            f.again().await.unwrap().claim().unwrap();
        }
    }
}

/// a lease with permitted Core clock skew still grants at most 60 monotonic seconds
#[tokio::test]
async fn a_fast_clock_of_nexus_gains_nothing() {
    let f = Fixture::new();
    let skewed = json!({"leaseExpiresAtMs": f.lease() + 5_000});
    assert_eq!(f.run("launch", with(f.launch(), skewed.clone())).await.unwrap()["leaseExpiresAtMs"], f.lease());
    assert_eq!(f.run("renew", with(f.renew(), skewed)).await.unwrap()["leaseExpiresAtMs"], f.lease());
    f.elapsed.fetch_add(60_000, Ordering::SeqCst);
    assert_eq!(f.again().await.err(), Some(ROUTE_EXPIRED));
}

/// caller cancellation gives everything back. The cap on requests in the
/// original is one that Nexus never sets, and there is none here.
#[tokio::test]
async fn a_request_that_goes_away_leaves_nothing_behind() {
    let f = Fixture::new();
    let (permit, _) = f.permitted().await;
    assert_eq!(f.state.lock().requests.len(), 1);
    drop(permit);
    assert_eq!(f.state.lock().requests.len(), 0);
    f.again().await.unwrap().claim().unwrap();
}

/// an unacknowledged first witness quarantines new work without terminal
/// retirement
#[tokio::test]
async fn without_a_confirmation_the_route_is_shut_but_not_ended() {
    let f = Fixture::with(Limits { confirmation: Duration::from_millis(20), ..Limits::default() });
    f.activate().await;
    assert_eq!(f.again().await.err(), Some(ROUTE_UNENFORCEABLE));
    assert!(!f.stored().retired);
    assert_eq!(f.again().await.err(), Some(ROUTE_UNENFORCEABLE));
}

/// first-witness timeout recovers the same native route in the same plugin and
/// after plugin/store reopen
#[tokio::test]
async fn a_shut_route_can_be_taken_over_again() {
    for reopen in [false, true] {
        let mut f = Fixture::with(Limits { confirmation: Duration::from_millis(20), ..Limits::default() });
        f.activate().await;
        assert_eq!(f.again().await.err(), Some(ROUTE_UNENFORCEABLE));
        if reopen {
            f.reopen();
        }
        f.run("rebind", with(f.rebind(None), json!({"ownershipRevision": 2}))).await.unwrap();
        let pending = f.admit();
        let witness = f.poll(None, 1_000).await.unwrap()["witness"]["witnessId"].as_str().unwrap().to_owned();
        let confirm = json!({"bindingId": binding_id(), "witnessId": witness, "ownershipRevision": 2});
        f.run("witness.ack", confirm).await.unwrap();
        pending.await.unwrap().unwrap().claim().unwrap();
    }
}

/// cancelled first turn does not retire the runtime or block its next queued turn
#[tokio::test]
async fn a_cancelled_first_request_does_not_block_the_next() {
    let f = Fixture::with(Limits { confirmation: Duration::from_millis(100), ..Limits::default() });
    f.activate().await;
    let (first, witness) = f.first_request().await;
    first.abort();
    assert!(first.await.is_err());
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(!f.stored().retired);
    let (second, next) = f.first_request().await;
    assert_ne!(witness, next);
    f.confirm(&next).await.unwrap();
    second.await.unwrap().unwrap().claim().unwrap();
}

/// cancelled and closed witness polls clean up capacity and settle promptly
#[tokio::test]
async fn waiting_for_a_request_can_be_given_up() {
    let f = Fixture::with(Limits { pollers: 1, ..Limits::default() });
    f.activate().await;
    let poll = || {
        let state = f.state.clone();
        tokio::spawn(async move {
            state.execute("witness.next", &json!({"bindingId": binding_id(), "afterWitnessId": null, "waitMs": 5_000}), 1).await
        })
    };
    let first = poll();
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(f.poll(None, 5_000).await, Err(CAPACITY));
    first.abort();
    assert!(first.await.is_err());
    let after = poll();
    tokio::time::sleep(Duration::from_millis(20)).await;
    f.state.close();
    let ended = tokio::time::timeout(Duration::from_secs(1), after).await.expect("promptly").unwrap();
    assert_eq!(ended, Err(UNAVAILABLE));
    assert_eq!(f.state.read_epoch(), Err(UNAVAILABLE));
}

/// plain storage failures are redacted and leave the service closed to further
/// admission (unlinking an open SQLite file is disallowed on Windows with code 32)
#[cfg(unix)]
#[tokio::test]
async fn a_lost_database_ends_all_service() {
    let f = Fixture::new();
    f.activate().await;
    std::fs::remove_file(f.folder.0.join("control.sqlite3")).unwrap();
    assert_eq!(f.run("renew", f.renew()).await, Err(UNAVAILABLE));
    assert_eq!(f.state.read_epoch(), Err(UNAVAILABLE));
    assert_eq!(f.again().await.err(), Some(UNAVAILABLE));
}

/// a wrong route suffix cannot consume, quarantine or replace the real first
/// witness; an unknown token does nothing either
#[tokio::test]
async fn a_wrong_address_does_not_use_up_the_first_request() {
    let f = Fixture::new();
    f.activate().await;
    assert_eq!(f.state.admit(&token(), "/beta/v1/stream", &payload_digest()).await.err(), Some(BINDING_CONFLICT));
    assert_eq!(f.state.admit(&other_token(), "/alpha/v1/stream", &payload_digest()).await.err(), Some(ROUTE_UNKNOWN));
    assert_eq!(f.state.admit("short", "/alpha/v1/stream", &payload_digest()).await.err(), Some(PROTOCOL_INVALID));
    assert_eq!(f.poll(None, 0).await.unwrap()["witness"], Value::Null);
    let (pending, witness) = f.first_request().await;
    assert_eq!(f.state.admit(&token(), "/beta/v1/stream", &payload_digest()).await.err(), Some(BINDING_CONFLICT));
    f.confirm(&witness).await.unwrap();
    pending.await.unwrap().unwrap().claim().unwrap();
}
