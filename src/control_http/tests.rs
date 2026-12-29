//! The cases of `test/control-http.test.mjs`, over real connections, with a
//! stand-in for the routes and a clock set by the test.

use super::*;
use crate::control_auth::tests::{read_reply, sign_request};
use crate::server::serve_control;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering::SeqCst};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, mpsc};

const NOW: i64 = 1_700_000_000_000;

fn grant() -> String {
    "ab".repeat(16)
}

fn manifest() -> String {
    "cd".repeat(32)
}

fn instance() -> String {
    "ef".repeat(16)
}

fn binding_id() -> String {
    "12".repeat(16)
}

fn key(byte: u8) -> ControlKey {
    ControlKey::new(vec![byte; 32]).unwrap()
}

fn healthy() -> Value {
    json!({"pluginInterface": 1, "instanceId": instance(), "protocols": ["beta.wire"]})
}

fn launch() -> Value {
    json!({
        "binding": {"bindingId": binding_id(), "agentId": "fixture-agent", "sessionId": "fixture-session",
                    "runtimeId": "fixture-runtime", "incarnation": 1, "launchGeneration": 1, "harness": "beta"},
        "protocol": "beta.wire", "routeSuffix": "beta/v1", "routeToken": "34".repeat(32),
        "ownershipRevision": 1, "leaseExpiresAtMs": NOW + 60_000, "nativeInstanceDigest": null,
    })
}

fn retire(reason: &str) -> Value {
    json!({"bindingId": binding_id(), "ownershipRevision": 1, "reason": reason})
}

/// Records what reaches the routes, and refuses or waits when told to.
#[derive(Default)]
struct Fake {
    epoch: AtomicI64,
    /// The epoch another Nexus sets while an operation runs, or zero.
    epoch_during: AtomicI64,
    closed: AtomicBool,
    close_during: AtomicBool,
    calls: AtomicUsize,
    held: AtomicBool,
    released: Notify,
    abandoned: AtomicUsize,
    refusal: Mutex<Option<Refusal>>,
    refused_later: Mutex<Option<Refusal>>,
    validations: AtomicUsize,
}

struct Leaving<'a>(&'a Fake, bool);

impl Drop for Leaving<'_> {
    fn drop(&mut self) {
        if !self.1 {
            self.0.abandoned.fetch_add(1, SeqCst);
        }
    }
}

#[derive(Clone)]
struct Shared(Arc<Fake>);

impl Routes for Shared {
    fn read_epoch(&self) -> Outcome<i64> {
        if self.0.closed.load(SeqCst) { Err(UNAVAILABLE) } else { Ok(self.0.epoch.load(SeqCst)) }
    }

    async fn execute(&self, operation: &str, payload: &Value, epoch: i64) -> Outcome<Value> {
        let fake = &self.0;
        if epoch < self.read_epoch()? {
            return Err(EPOCH_STALE);
        }
        fake.epoch.store(epoch, SeqCst);
        fake.calls.fetch_add(1, SeqCst);
        if fake.held.load(SeqCst) {
            let mut leaving = Leaving(fake, false);
            fake.released.notified().await;
            leaving.1 = true;
        }
        if fake.epoch_during.load(SeqCst) > 0 {
            fake.epoch.store(fake.epoch_during.load(SeqCst), SeqCst);
        }
        fake.closed.fetch_or(fake.close_during.load(SeqCst), SeqCst);
        if let Some(refusal) = *fake.refusal.lock().unwrap() {
            return Err(refusal);
        }
        Ok(match operation {
            "health" => healthy(),
            "launch" => json!({
                "bindingId": binding_id(), "instanceId": instance(), "leaseExpiresAtMs": payload["leaseExpiresAtMs"],
                "descriptor": {"protocol": "beta.wire", "routeSuffix": "beta/v1"},
            }),
            "retire" => json!({"bindingId": binding_id(), "retired": true}),
            "witness.next" => json!({"bindingId": binding_id(), "witness": null}),
            _ => return Err(UNAVAILABLE),
        })
    }

    fn validate_acknowledgement(&self, _: &str, _: &Value, _: &Value, _: i64) -> Outcome<()> {
        self.0.validations.fetch_add(1, SeqCst);
        self.0.refused_later.lock().unwrap().map_or(Ok(()), Err)
    }
}

struct Fixture {
    routes: Arc<Fake>,
    clock: Arc<AtomicI64>,
    port: u16,
    stop: watch::Sender<bool>,
}

/// One signed request.
struct Input {
    path: String,
    body: String,
    header: String,
    digest: String,
    request_id: String,
}

struct Answer {
    status: u16,
    header: Option<String>,
    body: Value,
    raw: String,
}

fn signed_with(operation: &str, payload: Value, changes: Value, key: &ControlKey) -> Input {
    let (path, body) = (format!("/nexus/v1/{operation}"), payload.to_string());
    let mut proof = json!({
        "pluginInterface": 1, "direction": "core-to-plugin", "grantId": grant(), "manifestDigest": manifest(),
        "instanceId": instance(), "requestId": random_id(), "nonce": random_id(), "issuedAtMs": NOW,
        "expiresAtMs": NOW + 30_000, "coreEpoch": 7, "operation": operation, "requestDigest": null, "status": null,
    });
    proof.as_object_mut().unwrap().extend(changes.as_object().unwrap().clone());
    let request_id = proof["requestId"].as_str().unwrap().to_owned();
    let (header, digest) = sign_request(proof, &path, body.as_bytes(), key);
    Input { path, body, header, digest, request_id }
}

fn signed(operation: &str, payload: Value, changes: Value) -> Input {
    signed_with(operation, payload, changes, &key(0x11))
}

fn health(changes: Value) -> Input {
    signed("health", json!({}), changes)
}

fn raw_request(input: &Input, extra: &[&str]) -> String {
    let mut lines = vec![
        format!("POST {} HTTP/1.1", input.path),
        "Host: localhost".into(),
        "Content-Type: application/json".into(),
        format!("Content-Length: {}", input.body.len()),
        format!("X-Nexus-Control-Proof: {}", input.header),
    ];
    lines.extend(extra.iter().map(|line| (*line).to_owned()));
    format!("{}\r\n\r\n{}", lines.join("\r\n"), input.body)
}

impl Fixture {
    async fn with(limits: Limits, instance_id: &str) -> Self {
        let (routes, clock) = (Arc::new(Fake::default()), Arc::new(AtomicI64::new(NOW)));
        let time = Arc::clone(&clock);
        let head_timeout = limits.time;
        let limits = Limits { clock: Box::new(move || time.load(SeqCst)), ..limits };
        let identity = Identity { grant_id: grant(), manifest_digest: manifest(), instance_id: instance_id.into() };
        let service = ControlService::new(key(0x11), identity, Shared(Arc::clone(&routes)), limits);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (stop, stopping) = watch::channel(false);
        let (running, _) = mpsc::channel(1);
        tokio::spawn(serve_control(listener, service, head_timeout, stopping, running));
        Self { routes, clock, port, stop }
    }

    async fn new() -> Self {
        Self::with(Limits::default(), &instance()).await
    }

    fn calls(&self) -> usize {
        self.routes.calls.load(SeqCst)
    }

    async fn raw(&self, text: &str) -> String {
        let mut stream = TcpStream::connect(("127.0.0.1", self.port)).await.unwrap();
        // The other side may refuse before it has read everything.
        let _ = stream.write_all(text.as_bytes()).await;
        let mut out = Vec::new();
        let read = tokio::time::timeout(Duration::from_secs(3), stream.read_to_end(&mut out)).await;
        assert!(read.is_ok(), "the connection stays open");
        String::from_utf8_lossy(&out).into_owned()
    }

    async fn send(&self, input: &Input) -> Answer {
        let raw = self.raw(&raw_request(input, &[])).await;
        let (head, body) = raw.split_once("\r\n\r\n").expect("an answer");
        let header = head.lines().find_map(|line| line.strip_prefix("x-nexus-control-proof: ")).map(str::to_owned);
        Answer {
            status: head.split(' ').nth(1).unwrap().parse().unwrap(),
            header,
            body: serde_json::from_str(body).unwrap(),
            raw: raw.clone(),
        }
    }

    /// Send, and check the answer as Nexus does. Returns what it says.
    async fn ask(&self, input: &Input) -> Value {
        let answer = self.send(input).await;
        let proof = read_reply(answer.header.as_deref().expect("signed"), &input.path, answer.body.to_string().as_bytes(), &key(0x11));
        for (name, value) in [
            ("direction", "plugin-to-core"), ("grantId", &grant()), ("manifestDigest", &manifest()),
            ("instanceId", &instance()), ("requestId", &input.request_id), ("requestDigest", &input.digest),
        ] {
            assert_eq!(proof[name], value, "{name}");
        }
        assert_eq!((&proof["coreEpoch"], &proof["status"]), (&json!(7), &json!(answer.status)));
        answer.body
    }

    async fn until(&self, check: impl Fn(&Fake) -> bool) {
        for _ in 0..200 {
            if check(&self.routes) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("waited in vain");
    }
}

fn code(refusal: Refusal) -> Value {
    failure(refusal)
}

/// health discovery and launch use actual request/reply authentication
#[tokio::test]
async fn both_sides_prove_every_message() {
    let f = Fixture::new().await;
    assert_eq!(f.ask(&health(json!({"instanceId": null}))).await["instanceId"], instance());
    assert_eq!(f.routes.epoch.load(SeqCst), 7);
    let reply = f.ask(&signed("launch", launch(), json!({}))).await;
    assert_eq!(reply["descriptor"], json!({"protocol": "beta.wire", "routeSuffix": "beta/v1"}));
    assert_eq!(f.calls(), 2);
}

/// forged keys, wrong instance, unsupported paths and request headers cannot
/// select authority
#[tokio::test]
async fn an_unproven_sender_learns_nothing() {
    let f = Fixture::new().await;
    let forged = signed_with("health", json!({}), json!({}), &key(0x99));
    for input in [forged, health(json!({"instanceId": "99".repeat(16)}))] {
        let answer = f.send(&input).await;
        assert!(answer.header.is_none());
        assert_eq!(answer.body, code(PROTOCOL_INVALID));
    }
    for path in ["/nexus/v1/health?grantId=x", "/nexus/v1/health/", "/nexus/v1/nope"] {
        assert!(f.send(&Input { path: path.into(), ..health(json!({})) }).await.header.is_none());
    }
    assert!(!f.raw(&raw_request(&health(json!({})), &[]).replacen("POST", "GET", 1)).await.contains("x-nexus-control-proof"));
    assert_eq!(f.calls(), 0);
}

/// raw duplicate and ambiguous framing headers fail closed without invoking state
#[tokio::test]
async fn a_request_that_can_be_read_two_ways_is_refused() {
    let f = Fixture::new().await;
    let second = format!("x-NEXUS-control-PROOF: {}", health(json!({})).header);
    for extra in [
        vec![second.as_str()], vec!["content-length: 2"], vec!["CONTENT-TYPE: application/json"],
        vec!["Transfer-Encoding: chunked"], vec!["Transfer-Encoding: identity", "transfer-encoding: chunked"],
        vec!["Expect: 100-continue"], vec!["Upgrade: websocket", "Connection: Upgrade"],
    ] {
        let answer = f.raw(&raw_request(&health(json!({})), &extra)).await;
        assert!(!answer.to_lowercase().contains("x-nexus-control-proof:"), "{extra:?}");
    }
    assert_eq!(f.calls(), 0);
}

/// oversized headers/body, short body, invalid media type and slow body never execute
#[tokio::test]
async fn an_incomplete_or_too_large_request_is_not_carried_out() {
    let f = Fixture::with(Limits { time: Duration::from_millis(40), ..Limits::default() }, &instance()).await;
    let input = || health(json!({}));
    let filled = format!("X-Fill: {}", "a".repeat(16_384));
    let short = Input { body: "{".into(), ..input() };
    let texts = [
        raw_request(&input(), &[&filled]),
        raw_request(&input(), &[]).replace("Content-Length: 2", "Content-Length: 65537"),
        raw_request(&input(), &[]).replace("Content-Length: 2", "Content-Length: 3"),
        raw_request(&input(), &[]).replace("Content-Type: application/json", "Content-Type: text/plain"),
        raw_request(&short, &[]).replace("Content-Length: 1", "Content-Length: 2"),
    ];
    for text in texts {
        assert!(!f.raw(&text).await.to_lowercase().contains("x-nexus-control-proof:"));
    }
    assert_eq!(f.calls(), 0);
}

/// a request cannot execute a pipelined second operation on the same socket
#[tokio::test]
async fn a_connection_carries_one_request() {
    let f = Fixture::new().await;
    f.raw(&(raw_request(&health(json!({})), &[]) + &raw_request(&health(json!({})), &[]))).await;
    assert!(f.calls() <= 1);
}

/// fresh-nonce identical retries share one execution and return the same
/// validated acknowledgement
#[tokio::test]
async fn repeats_share_one_execution() {
    let f = Fixture::new().await;
    f.routes.held.store(true, SeqCst);
    let first = health(json!({}));
    let again = || health(json!({"requestId": first.request_id}));
    let second = again();
    let (left, right, ()) = tokio::join!(f.send(&first), f.send(&second), async {
        f.until(|routes| routes.calls.load(SeqCst) == 1).await;
        tokio::time::sleep(Duration::from_millis(30)).await;
        f.routes.released.notify_waiters();
    });
    assert_eq!((&left.body, &right.body), (&healthy(), &healthy()));
    assert_ne!(left.header, right.header);
    assert_eq!(f.ask(&again()).await, healthy());
    assert_eq!(f.calls(), 1);
}

/// same request ID with changed authenticated bytes conflicts; wire nonce reuse
/// is rejected; a request ID cannot be reused for another operation
#[tokio::test]
async fn a_request_id_means_one_request() {
    let f = Fixture::new().await;
    let first = signed("retire", retire("stopped"), json!({}));
    assert_eq!(f.ask(&first).await["retired"], true);
    let same_id = json!({"requestId": first.request_id});
    assert_eq!(f.ask(&signed("retire", retire("exit"), same_id.clone())).await, code(BINDING_CONFLICT));
    assert_eq!(f.ask(&health(same_id)).await, code(BINDING_CONFLICT));
    assert!(f.send(&first).await.header.is_none());
    assert_eq!(f.calls(), 1);
}

/// unexpired completed slots enforce capacity and evict once expired
#[tokio::test]
async fn finished_requests_are_remembered_until_they_run_out() {
    let f = Fixture::with(Limits { operations: 1, ..Limits::default() }, &instance()).await;
    f.ask(&health(json!({}))).await;
    let at = |time: i64| health(json!({"issuedAtMs": time, "expiresAtMs": time + 30_000}));
    f.clock.store(NOW + 1_000, SeqCst);
    assert_eq!(f.ask(&at(NOW + 1_000)).await, code(CAPACITY));
    assert_eq!(f.calls(), 1);
    f.clock.store(NOW + 32_000, SeqCst);
    assert_eq!(f.ask(&at(NOW + 32_000)).await, healthy());
    assert_eq!(f.calls(), 2);
}

/// long-run control plane handles >1024 ops over 60+ simulated minutes without
/// proxy_capacity
#[tokio::test]
async fn hours_of_renewals_do_not_fill_the_memory() {
    let f = Fixture::new().await;
    for index in 1..=1_200 {
        let time = NOW + index * 15_000;
        f.clock.store(time, SeqCst);
        assert_eq!(f.ask(&health(json!({"issuedAtMs": time, "expiresAtMs": time + 30_000}))).await, healthy(), "{index}");
    }
    assert_eq!(f.calls(), 1_200);
}

/// request concurrency is bounded and last disconnected long poll aborts state work
#[tokio::test]
async fn work_nobody_waits_for_ends() {
    let f = Fixture::with(Limits { requests: 1, ..Limits::default() }, &instance()).await;
    f.routes.held.store(true, SeqCst);
    let poll = signed("witness.next", json!({"bindingId": binding_id(), "afterWitnessId": null, "waitMs": 1_000}), json!({}));
    let mut stream = TcpStream::connect(("127.0.0.1", f.port)).await.unwrap();
    stream.write_all(raw_request(&poll, &[]).as_bytes()).await.unwrap();
    f.until(|routes| routes.calls.load(SeqCst) == 1).await;
    let refused = f.send(&health(json!({}))).await;
    assert_eq!((refused.status, refused.header), (429, None));
    drop(stream);
    f.until(|routes| routes.abandoned.load(SeqCst) == 1).await;
}

/// disconnecting one joined retry keeps work live for its remaining waiter
#[tokio::test]
async fn work_somebody_still_waits_for_goes_on() {
    let f = Fixture::new().await;
    f.routes.held.store(true, SeqCst);
    let first = health(json!({}));
    let retry = health(json!({"requestId": first.request_id}));
    let mut stream = TcpStream::connect(("127.0.0.1", f.port)).await.unwrap();
    stream.write_all(raw_request(&first, &[]).as_bytes()).await.unwrap();
    f.until(|routes| routes.calls.load(SeqCst) == 1).await;
    let (reply, ()) = tokio::join!(f.ask(&retry), async {
        tokio::time::sleep(Duration::from_millis(30)).await;
        drop(stream);
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(f.routes.abandoned.load(SeqCst), 0);
        f.routes.released.notify_waiters();
    });
    assert_eq!((reply, f.calls()), (healthy(), 1));
}

/// authenticated business refusals are signed and stable. Unknown errors do not
/// exist here: every refusal is one of the closed list.
#[tokio::test]
async fn a_refusal_is_signed_and_stays_the_same() {
    let f = Fixture::new().await;
    *f.routes.refusal.lock().unwrap() = Some(ROUTE_RETIRED);
    let input = signed("retire", retire("stopped"), json!({}));
    assert_eq!(f.ask(&input).await, code(ROUTE_RETIRED));
    let retry = signed("retire", retire("stopped"), json!({"requestId": input.request_id}));
    assert_eq!(f.ask(&retry).await, code(ROUTE_RETIRED));
    assert_eq!(f.calls(), 1);
}

/// an epoch advanced before execution cannot perform an old effect; epoch
/// advancement or readiness loss before reply prevents a stale positive
/// acknowledgement
#[tokio::test]
async fn nothing_is_confirmed_that_is_no_longer_true() {
    let f = Fixture::new().await;
    f.routes.epoch_during.store(8, SeqCst);
    assert_eq!(f.ask(&health(json!({}))).await, code(EPOCH_STALE));
    let f = Fixture::new().await;
    f.routes.close_during.store(true, SeqCst);
    assert_eq!(f.ask(&health(json!({}))).await, code(UNAVAILABLE));
}

/// cached acknowledgements are rechecked against durable epoch and process instance
#[tokio::test]
async fn a_remembered_answer_is_checked_again() {
    let f = Fixture::new().await;
    let input = health(json!({}));
    f.ask(&input).await;
    f.routes.epoch.store(8, SeqCst);
    let old = health(json!({"requestId": input.request_id}));
    assert_eq!(f.ask(&old).await, code(EPOCH_STALE));
    assert_eq!(f.calls(), 1);
    let restarted = Fixture::with(Limits::default(), &"98".repeat(16)).await;
    assert!(restarted.send(&signed("retire", retire("stopped"), json!({}))).await.header.is_none());
}

/// same-epoch retirement and readiness changes fence cached positive acknowledgements
#[tokio::test]
async fn an_ended_route_is_not_confirmed_from_memory() {
    for refusal in [ROUTE_RETIRED, UNAVAILABLE] {
        let f = Fixture::new().await;
        let first = signed("launch", launch(), json!({}));
        assert_eq!(f.ask(&first).await["bindingId"], binding_id());
        *f.routes.refused_later.lock().unwrap() = Some(refusal);
        assert_eq!(f.ask(&signed("launch", launch(), json!({"requestId": first.request_id}))).await, code(refusal));
        assert_eq!((f.calls(), f.routes.validations.load(SeqCst)), (1, 2));
    }
}

/// timeout and explicit close abort active callbacks. There is no cleanup to
/// wait for: work that is given up is gone at once.
#[tokio::test]
async fn work_that_takes_too_long_ends_with_an_answer() {
    let f = Fixture::with(Limits { time: Duration::from_millis(40), ..Limits::default() }, &instance()).await;
    f.routes.held.store(true, SeqCst);
    let answer = f.send(&health(json!({}))).await;
    assert_eq!((answer.status, &answer.body), (503, &code(UNAVAILABLE)));
    assert!(answer.header.is_some() && !answer.raw.contains("held"));
    f.until(|routes| routes.abandoned.load(SeqCst) == 1).await;

    let f = Fixture::new().await;
    f.stop.send_replace(true);
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(TcpStream::connect(("127.0.0.1", f.port)).await.is_err(), "nobody listens any more");
}

/// Is this connection closed soon?
async fn closes(stream: &mut TcpStream) -> bool {
    let mut byte = [0];
    let read = tokio::time::timeout(Duration::from_millis(1_800), stream.read(&mut byte)).await;
    matches!(read, Ok(Ok(0) | Err(_)))
}

async fn stays_open(stream: &mut TcpStream) -> bool {
    let mut byte = [0];
    tokio::time::timeout(Duration::from_millis(30), stream.read(&mut byte)).await.is_err()
}

async fn peer(f: &Fixture) -> TcpStream {
    TcpStream::connect(("127.0.0.1", f.port)).await.unwrap()
}

/// idle sockets consume capacity before sending even one header byte;
/// pre-header deadlines close idle sockets and release their capacity
#[tokio::test]
async fn silent_connections_count_and_are_closed_in_time() {
    let f = Fixture::with(Limits { connections: 1, ..Limits::default() }, &instance()).await;
    let mut idle = peer(&f).await;
    assert!(stays_open(&mut idle).await);
    assert!(closes(&mut peer(&f).await).await);
    drop(idle);
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(stays_open(&mut peer(&f).await).await);

    let f = Fixture::with(Limits { connections: 1, time: Duration::from_millis(40), ..Limits::default() }, &instance()).await;
    assert!(closes(&mut peer(&f).await).await);
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(stays_open(&mut peer(&f).await).await);
    assert_eq!(f.calls(), 0);
}

/// complete request headers release only the deadline, while active streams
/// still consume capacity
#[tokio::test]
async fn a_running_request_keeps_its_place_and_outlives_the_deadline() {
    let limits = Limits { connections: 1, time: Duration::from_millis(400), ..Limits::default() };
    let f = Fixture::with(limits, &instance()).await;
    f.routes.held.store(true, SeqCst);
    let mut running = peer(&f).await;
    running.write_all(raw_request(&health(json!({})), &[]).as_bytes()).await.unwrap();
    f.until(|routes| routes.calls.load(SeqCst) == 1).await;
    assert!(closes(&mut peer(&f).await).await, "there is one place");
    assert_eq!((f.calls(), f.routes.abandoned.load(SeqCst)), (1, 0));
    f.routes.released.notify_waiters();
    let mut out = String::new();
    running.read_to_string(&mut out).await.unwrap();
    assert!(out.starts_with("HTTP/1.1 200 "), "{out}");
}

/// partial-header activity cannot extend the first-header deadline
#[tokio::test]
async fn a_slow_head_gets_no_more_time() {
    let f = Fixture::with(Limits { time: Duration::from_millis(80), ..Limits::default() }, &instance()).await;
    let (mut read, mut write) = peer(&f).await.into_split();
    write.write_all(b"POST /nexus/v1/health HTTP/1.1\r\nX-Slow: ").await.unwrap();
    let drip = tokio::spawn(async move {
        while write.write_all(b"a").await.is_ok() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    });
    let mut out = Vec::new();
    let ended = tokio::time::timeout(Duration::from_secs(1), read.read_to_end(&mut out)).await;
    drip.abort();
    assert!(ended.is_ok());
    assert_eq!(f.calls(), 0);
}

/// closing destroys all owned sockets and permanently refuses new ones; control
/// close destroys pre-header peers before draining without state effects
#[tokio::test]
async fn stopping_closes_connections_that_have_sent_nothing_yet() {
    let f = Fixture::new().await;
    let (mut idle, mut partial) = (peer(&f).await, peer(&f).await);
    partial.write_all(b"POST / HTTP/1.1\r\n").await.unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    f.stop.send_replace(true);
    assert!(closes(&mut idle).await && closes(&mut partial).await);
    assert!(TcpStream::connect(("127.0.0.1", f.port)).await.is_err());
    assert_eq!(f.calls(), 0);
}
