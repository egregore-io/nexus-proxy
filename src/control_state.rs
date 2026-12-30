//! Which route may send what, and for how long. Nexus starts a route, renews
//! it every few seconds and confirms its first request; only then does a
//! model request leave this computer.

use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use tokio::sync::{Notify, oneshot, watch};

use crate::clock::wall_ms;
use crate::config::Upstream;
use crate::control_auth::{digest, random_id};
use crate::control_store::{ControlStore, Record, Records, RouteTarget};
use crate::hooks::ActiveExchanges;
use crate::protocol::{is_digest, validate_request, validate_response};
use crate::refusal::*;

const LEASE_CEILING_MS: i64 = 60_000;
/// Nexus may run up to five seconds ahead of this clock.
const LEASE_REQUEST_CEILING_MS: i64 = 65_000;

/// Both kinds of time. The date can be set back; what a lease lasts must not
/// depend on it.
pub struct Clock {
    pub wall_ms: Box<dyn Fn() -> i64 + Send + Sync>,
    pub elapsed: Box<dyn Fn() -> Duration + Send + Sync>,
}

impl Default for Clock {
    fn default() -> Self {
        let start = Instant::now();
        Self { wall_ms: Box::new(wall_ms), elapsed: Box::new(move || start.elapsed()) }
    }
}

pub struct Limits {
    pub routes: usize,
    pub pollers: usize,
    /// How long Nexus has to confirm the first request of a route.
    pub confirmation: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self { routes: 512, pollers: 512, confirmation: Duration::from_secs(15) }
    }
}

pub fn token_digest(token: &str) -> Outcome<String> {
    if !is_digest(token) {
        return Err(PROTOCOL_INVALID);
    }
    Ok(digest(&hex::decode(token).map_err(|_| PROTOCOL_INVALID)?))
}

/// Strip the route's configured suffix (e.g. `"alpha"` or `"alpha/v1"`, or `""`)
/// from the incoming path after `/a/<token>`. Returns the downstream path
/// starting with `/` (or empty when the request landed directly on the suffix).
fn strip_route_suffix(after_token: &str, suffix: &str) -> Option<String> {
    if suffix.is_empty() {
        return Some(after_token.to_owned());
    }
    let expected = format!("/{suffix}");
    if after_token == expected {
        return Some(String::new());
    }
    after_token
        .strip_prefix(&expected)
        .filter(|rest| rest.starts_with('/'))
        .map(str::to_owned)
}

struct Route {
    /// Tells this route from an earlier one with the same binding.
    serial: u64,
    record: Record,
    lease_expires_at: i64,
    deadline: Duration,
    witness: Option<Value>,
    acknowledged: bool,
    quarantined: bool,
    /// Wakes polls that wait for a witness.
    changed: Arc<Notify>,
}

struct Pending {
    route: u64,
    binding_id: String,
    stop: watch::Sender<bool>,
    /// Present until the request may be sent, or is refused.
    decided: Option<oneshot::Sender<Outcome<()>>>,
}

struct Inner {
    store: ControlStore,
    closed: bool,
    next_serial: u64,
    routes: HashMap<String, Route>,
    /// Token digest to binding.
    tokens: HashMap<String, String>,
    requests: HashMap<u64, Pending>,
    pollers: usize,
    clock: Arc<Clock>,
}

struct Shared {
    instance_id: String,
    protocols: Vec<String>,
    upstreams: BTreeMap<String, Upstream>,
    capabilities: Option<(bool, bool)>,
    clock: Arc<Clock>,
    limits: Limits,
    exchanges: ActiveExchanges,
    inner: Mutex<Inner>,
}

#[derive(Clone)]
pub struct ControlState(Arc<Shared>);

struct Lease {
    expires_at: i64,
    deadline: Duration,
}

fn lease(clock: &Clock, requested: i64) -> Outcome<Lease> {
    let now = (clock.wall_ms)();
    let remaining = requested - now;
    if remaining <= 0 || remaining > LEASE_REQUEST_CEILING_MS {
        return Err(ROUTE_EXPIRED);
    }
    let lifetime = remaining.min(LEASE_CEILING_MS);
    Ok(Lease { expires_at: now + lifetime, deadline: (clock.elapsed)() + Duration::from_millis(lifetime as u64) })
}

/// Is this still the route that the store and Nexus agree on?
fn check_route(
    records: &mut Records,
    route: &Route,
    epoch: i64,
    active: bool,
    now: Duration,
) -> Outcome<Record> {
    if route.record.core_epoch != epoch {
        return Err(EPOCH_STALE);
    }
    let record = records.get(&route.record.binding_id)?.filter(|record| !record.retired).ok_or(ROUTE_RETIRED)?;
    if route.quarantined {
        return Err(ROUTE_UNENFORCEABLE);
    }
    if record.core_epoch != epoch
        || record.ownership_revision != route.record.ownership_revision
        || record.native_instance != route.record.native_instance
    {
        return Err(BINDING_CONFLICT);
    }
    if active && record.native_instance.is_none() {
        return Err(UNAVAILABLE);
    }
    if now >= route.deadline { Err(ROUTE_EXPIRED) } else { Ok(record) }
}

fn find<'a>(
    routes: &'a HashMap<String, Route>,
    records: &mut Records,
    payload: &Value,
    epoch: i64,
    active: bool,
    now: Duration,
) -> Outcome<(&'a Route, Record)> {
    let route = routes.get(text(payload, "bindingId")?).ok_or(ROUTE_UNKNOWN)?;
    if payload.get("ownershipRevision").is_some_and(|revision| *revision != route.record.ownership_revision) {
        return Err(BINDING_CONFLICT);
    }
    let record = check_route(records, route, epoch, active, now)?;
    Ok((route, record))
}

fn text<'a>(value: &'a Value, name: &str) -> Outcome<&'a str> {
    value[name].as_str().ok_or(PROTOCOL_INVALID)
}

fn number(value: &Value, name: &str) -> Outcome<i64> {
    value[name].as_i64().ok_or(PROTOCOL_INVALID)
}

fn owned(value: &Value, name: &str) -> Option<String> {
    value[name].as_str().map(str::to_owned)
}

/// What has to happen in memory once the store has accepted an operation.
enum Change {
    None,
    Install { record: Record, lease: Lease, acknowledged: bool },
    Renew { record: Record, lease: Lease },
    Retire { binding_id: String },
    Acknowledge { record: Record },
}

impl Inner {
    fn check_open(&self) -> Outcome<()> {
        if self.closed { Err(UNAVAILABLE) } else { Ok(()) }
    }

    fn check(&mut self, binding_id: &str, serial: u64) -> Outcome<Record> {
        self.check_open()?;
        let now = (self.clock.elapsed)();
        let Self { store, routes, .. } = self;
        let route = routes.get(binding_id).filter(|route| route.serial == serial).ok_or(ROUTE_RETIRED)?;
        store.run(route.record.core_epoch, |records| check_route(records, route, route.record.core_epoch, true, now))
    }

    fn refuse_request(&mut self, id: u64, refusal: Refusal) {
        if let Some(mut request) = self.requests.remove(&id) {
            request.stop.send_replace(true);
            if let Some(decided) = request.decided.take() {
                // The request may have ended by itself in the meantime.
                let _ = decided.send(Err(refusal));
            }
        }
    }

    fn requests_of(&self, serial: u64) -> Vec<u64> {
        self.requests.iter().filter(|(_, request)| request.route == serial).map(|(id, _)| *id).collect()
    }

    /// Stop everything that runs or waits on a route.
    fn stop_route(&mut self, binding_id: &str, refusal: Refusal) {
        let Some(route) = self.routes.get(binding_id) else { return };
        route.changed.notify_waiters();
        for id in self.requests_of(route.serial) {
            self.refuse_request(id, refusal);
        }
    }

    fn remove_route(&mut self, binding_id: &str, refusal: Refusal) {
        self.stop_route(binding_id, refusal);
        if let Some(route) = self.routes.remove(binding_id) {
            self.tokens.remove(&route.record.token_digest);
        }
    }

    /// A newer Nexus is known: routes of the older one end until it takes them over.
    fn stop_older_routes(&mut self) {
        let Ok(epoch) = self.store.read_epoch() else { return };
        let older: Vec<String> = self
            .routes
            .iter()
            .filter(|(_, route)| route.record.core_epoch < epoch)
            .map(|(binding_id, _)| binding_id.clone())
            .collect();
        for binding_id in older {
            self.stop_route(&binding_id, EPOCH_STALE);
        }
    }

    fn let_go(&mut self, id: u64) {
        let binding_id = self.requests[&id].binding_id.clone();
        let serial = self.requests[&id].route;
        match self.check(&binding_id, serial) {
            Err(refusal) => self.refuse_request(id, refusal),
            Ok(_) => {
                if let Some(decided) = self.requests.get_mut(&id).and_then(|request| request.decided.take()) {
                    // The request may have ended by itself in the meantime.
                    let _ = decided.send(Ok(()));
                }
            }
        }
    }

    fn apply(&mut self, change: Change) {
        match change {
            Change::None => {}
            Change::Install { record, lease, acknowledged } => {
                self.remove_route(&record.binding_id, BINDING_CONFLICT);
                self.next_serial += 1;
                self.tokens.insert(record.token_digest.clone(), record.binding_id.clone());
                let route = Route {
                    serial: self.next_serial,
                    lease_expires_at: lease.expires_at,
                    deadline: lease.deadline,
                    witness: None,
                    acknowledged,
                    quarantined: false,
                    changed: Arc::default(),
                    record,
                };
                self.routes.insert(route.record.binding_id.clone(), route);
            }
            Change::Renew { record, lease } => {
                if let Some(route) = self.routes.get_mut(&record.binding_id) {
                    route.lease_expires_at = lease.expires_at;
                    route.deadline = lease.deadline;
                    route.record = record;
                }
            }
            Change::Retire { binding_id } => self.remove_route(&binding_id, ROUTE_RETIRED),
            Change::Acknowledge { record } => {
                let Some(route) = self.routes.get_mut(&record.binding_id) else { return };
                route.acknowledged = true;
                route.record = record;
                let serial = route.serial;
                for id in self.requests_of(serial) {
                    self.let_go(id);
                }
            }
        }
    }
}

/// Permission for one model request. Dropping it gives it back.
pub struct Permit {
    state: ControlState,
    id: u64,
    serial: u64,
    binding_id: String,
    binding: Value,
    upstream: Upstream,
    downstream_path: String,
    stopped: watch::Receiver<bool>,
}

impl Permit {
    /// Route binding identifier assigned by Nexus.
    pub fn binding_id(&self) -> &str {
        &self.binding_id
    }

    /// Whose request this is.
    pub fn binding(&self) -> &Value {
        &self.binding
    }

    /// The upstream destination bound to this route.
    pub fn upstream(&self) -> &Upstream {
        &self.upstream
    }

    /// The request path below the route's secret address and optional suffix.
    pub fn downstream_path(&self) -> &str {
        &self.downstream_path
    }

    /// Ask one last time, directly before sending.
    pub fn claim(&self) -> Outcome<()> {
        let mut inner = self.state.lock();
        if !inner.requests.contains_key(&self.id) {
            return Err(UNAVAILABLE);
        }
        inner.check(&self.binding_id, self.serial).map(drop)
    }

    /// Resolves when the route ends while the request runs.
    pub fn stopped(&self) -> impl Future<Output = ()> + Send + use<> {
        let mut stopped = self.stopped.clone();
        async move {
            // An error means that the request was given back or the state is gone.
            let _ = stopped.wait_for(|stop| *stop).await;
        }
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        let mut inner = self.state.lock();
        inner.requests.remove(&self.id);
        // Nothing is left that the open witness could prove. The next request
        // of this route gets a fresh one.
        if inner.requests_of(self.serial).is_empty()
            && let Some(route) = inner.routes.get_mut(&self.binding_id)
            && route.serial == self.serial
            && !route.acknowledged
        {
            route.witness = None;
        }
    }
}

impl ControlState {
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn new(
        store: ControlStore,
        instance_id: &str,
        protocols: &[String],
        upstreams: BTreeMap<String, Upstream>,
    ) -> Self {
        Self::with(store, instance_id, protocols, upstreams, None, Clock::default(), Limits::default())
    }

    pub fn with_capabilities(
        store: ControlStore,
        instance_id: &str,
        protocols: &[String],
        upstreams: BTreeMap<String, Upstream>,
        raw_stream: bool,
        body_hooks: bool,
    ) -> Self {
        Self::with(
            store,
            instance_id,
            protocols,
            upstreams,
            Some((raw_stream, body_hooks)),
            Clock::default(),
            Limits::default(),
        )
    }

    fn with(
        store: ControlStore,
        instance_id: &str,
        protocols: &[String],
        upstreams: BTreeMap<String, Upstream>,
        capabilities: Option<(bool, bool)>,
        clock: Clock,
        limits: Limits,
    ) -> Self {
        let clock = Arc::new(clock);
        Self(Arc::new(Shared {
            instance_id: instance_id.into(),
            protocols: protocols.to_vec(),
            upstreams,
            capabilities,
            clock: Arc::clone(&clock),
            limits,
            exchanges: ActiveExchanges::default(),
            inner: Mutex::new(Inner {
                store,
                closed: false,
                next_serial: 0,
                routes: HashMap::new(),
                tokens: HashMap::new(),
                requests: HashMap::new(),
                pollers: 0,
                clock,
            }),
        }))
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        // A panic elsewhere must not block giving permits back.
        self.0.inner.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn active_exchanges(&self) -> ActiveExchanges {
        self.0.exchanges.clone()
    }

    pub fn read_epoch(&self) -> Outcome<i64> {
        let mut inner = self.lock();
        inner.check_open()?;
        inner.store.read_epoch()
    }

    pub fn close(&self) {
        let mut inner = self.lock();
        inner.closed = true;
        let bindings: Vec<String> = inner.routes.keys().cloned().collect();
        for binding_id in bindings {
            inner.remove_route(&binding_id, UNAVAILABLE);
        }
    }

    /// Carry out one operation of Nexus.
    pub async fn execute(&self, operation: &str, payload: &Value, epoch: i64) -> Outcome<Value> {
        validate_request(operation, payload)?;
        let response = {
            let mut inner = self.lock();
            inner.check_open()?;
            let Inner { store, routes, .. } = &mut *inner;
            let result = store.run(epoch, |records| self.decide(operation, payload, epoch, routes, records));
            inner.stop_older_routes();
            let (response, change) = result?;
            inner.apply(change);
            response
        };
        let response = match response {
            Some(response) => response,
            None => self.next_witness(payload).await?,
        };
        validate_response(operation, &response)?;
        Ok(response)
    }

    /// The answer to an operation, or `None` for one that waits.
    fn decide(
        &self,
        operation: &str,
        payload: &Value,
        epoch: i64,
        routes: &HashMap<String, Route>,
        records: &mut Records,
    ) -> Outcome<(Option<Value>, Change)> {
        let done = |response: Value, change: Change| Ok((Some(response), change));
        let clock = &self.0.clock;
        let now = (clock.elapsed)();
        match operation {
            "health" => {
                let mut body = json!({
                    "pluginInterface": 1,
                    "instanceId": self.0.instance_id,
                    "protocols": self.0.protocols,
                });
                let wants_caps = payload.get("includeCapabilities") == Some(&Value::Bool(true));
                if wants_caps
                    && let Some((raw_stream, body_hooks)) = self.0.capabilities
                {
                    body["capabilities"] = json!({
                        "rawStream": raw_stream,
                        "bodyHooks": body_hooks,
                    });
                }
                done(body, Change::None)
            }
            "launch" => {
                let protocol = payload.get("protocol").and_then(Value::as_str).unwrap_or("");
                let upstream = match payload.get("upstream") {
                    Some(value) => Upstream::from_value(value).ok_or(PROTOCOL_INVALID)?,
                    None => self.0.upstreams.get(protocol).cloned().ok_or(ROUTE_UNENFORCEABLE)?,
                };
                if routes.len() >= self.0.limits.routes {
                    return Err(CAPACITY);
                }
                let binding = payload["binding"].clone();
                let binding_id = text(&binding, "bindingId")?.to_owned();
                if records.get(&binding_id)?.is_some() {
                    return Err(BINDING_CONFLICT);
                }
                let route_suffix = payload.get("routeSuffix").and_then(Value::as_str).unwrap_or("").to_owned();
                let lease = lease(clock, number(payload, "leaseExpiresAtMs")?)?;
                let record = Record {
                    binding_id: binding_id.clone(),
                    token_digest: token_digest(text(payload, "routeToken")?)?,
                    binding,
                    native_instance: None,
                    ownership_revision: number(payload, "ownershipRevision")?,
                    first_witness: None,
                    core_epoch: epoch,
                    retired: false,
                    target: Some(RouteTarget { route_suffix: route_suffix.clone(), upstream }),
                };
                records.put(&record)?;
                done(
                    json!({
                        "bindingId": binding_id, "instanceId": self.0.instance_id,
                        "descriptor": {"protocol": protocol, "routeSuffix": route_suffix},
                        "leaseExpiresAtMs": lease.expires_at,
                    }),
                    Change::Install { record, lease, acknowledged: false },
                )
            }
            "renew" => {
                let (_, mut record) = find(routes, records, payload, epoch, false, now)?;
                let native = owned(payload, "nativeInstanceDigest");
                if record.native_instance.is_some() && record.native_instance != native {
                    return Err(BINDING_CONFLICT);
                }
                let lease = lease(clock, number(payload, "leaseExpiresAtMs")?)?;
                record.native_instance = native;
                records.put(&record)?;
                done(
                    json!({"bindingId": record.binding_id, "leaseExpiresAtMs": lease.expires_at}),
                    Change::Renew { record, lease },
                )
            }
            "rebind" => {
                let mut record = records.get(text(&payload["binding"], "bindingId")?)?.ok_or(ROUTE_UNKNOWN)?;
                if record.retired {
                    return Err(ROUTE_RETIRED);
                }
                let revision = number(payload, "ownershipRevision")?;
                if record.native_instance.is_none()
                    || record.native_instance != owned(payload, "nativeInstanceDigest")
                    || record.token_digest != token_digest(text(payload, "routeToken")?)?
                    || record.binding != payload["binding"]
                    || record.core_epoch != number(payload, "priorCoreEpoch")?
                    || epoch < record.core_epoch
                    || revision < record.ownership_revision
                    || epoch > record.core_epoch && revision <= record.ownership_revision
                    || record.first_witness != owned(payload, "firstRequestWitnessId")
                {
                    return Err(BINDING_CONFLICT);
                }
                if !routes.contains_key(&record.binding_id) && routes.len() >= self.0.limits.routes {
                    return Err(CAPACITY);
                }
                let lease = lease(clock, number(payload, "leaseExpiresAtMs")?)?;
                if let Some(value) = payload.get("upstream") {
                    let upstream = Upstream::from_value(value).ok_or(PROTOCOL_INVALID)?;
                    let suffix = record.target.as_ref().map(|t| t.route_suffix.clone()).unwrap_or_default();
                    record.target = Some(RouteTarget { route_suffix: suffix, upstream });
                }
                record.core_epoch = epoch;
                record.ownership_revision = revision;
                records.put(&record)?;
                done(
                    json!({
                        "bindingId": record.binding_id, "leaseExpiresAtMs": lease.expires_at,
                        "firstRequestWitnessId": record.first_witness,
                    }),
                    Change::Install { acknowledged: record.first_witness.is_some(), record, lease },
                )
            }
            "retire" => {
                let mut record = records.get(text(payload, "bindingId")?)?.ok_or(ROUTE_UNKNOWN)?;
                let revision = number(payload, "ownershipRevision")?;
                if revision < record.ownership_revision {
                    return Err(BINDING_CONFLICT);
                }
                record.retired = true;
                record.core_epoch = epoch;
                record.ownership_revision = revision;
                records.put(&record)?;
                done(
                    json!({"bindingId": record.binding_id, "retired": true}),
                    Change::Retire { binding_id: record.binding_id },
                )
            }
            "witness.next" => {
                find(routes, records, payload, epoch, true, now)?;
                Ok((None, Change::None))
            }
            "witness.ack" => {
                let (route, mut record) = find(routes, records, payload, epoch, true, now)?;
                let witness_id = text(payload, "witnessId")?;
                match &record.first_witness {
                    Some(first) if first != witness_id => return Err(BINDING_CONFLICT),
                    Some(_) => {}
                    None => {
                        if route.witness.as_ref().ok_or(WITNESS_PENDING)?["witnessId"] != witness_id {
                            return Err(BINDING_CONFLICT);
                        }
                        record.first_witness = Some(witness_id.into());
                        records.put(&record)?;
                    }
                }
                done(
                    json!({"bindingId": record.binding_id, "witnessId": witness_id, "acknowledged": true}),
                    Change::Acknowledge { record },
                )
            }
            "turn.boundary" => {
                // Nexus does not send this today. It is part of the contract, and
                // changes nothing here because no hook edits requests.
                find(routes, records, payload, epoch, true, now)?;
                done(json!({"boundaryId": payload["boundaryId"], "accepted": true}), Change::None)
            }
            "exchange.stop" => {
                let exchange_id = text(payload, "exchangeId")?;
                let reason = payload.get("reason").and_then(Value::as_str).map(str::to_owned);
                let stopped = self.0.exchanges.stop(exchange_id, reason);
                if stopped {
                    crate::log::record(json!({
                        "event": "proxy.hook.stop",
                        "stage": "response",
                        "exchange_id": exchange_id,
                    }));
                }
                done(json!({"stopped": stopped, "exchangeId": exchange_id}), Change::None)
            }
            _ => Err(PROTOCOL_INVALID),
        }
    }

    /// Wait until a request on the route needs confirmation, or the time is up.
    async fn next_witness(&self, payload: &Value) -> Outcome<Value> {
        struct Waiting<'a>(&'a ControlState);
        impl Drop for Waiting<'_> {
            fn drop(&mut self) {
                self.0.lock().pollers -= 1;
            }
        }
        let binding_id = text(payload, "bindingId")?;
        let wait = Duration::from_millis(number(payload, "waitMs")? as u64);
        let deadline = tokio::time::Instant::now() + wait;
        let mut serial = None;
        let mut waiting = None;
        loop {
            let (found, changed) = {
                let mut inner = self.lock();
                inner.check_open()?;
                let current = inner.routes.get(binding_id).ok_or(ROUTE_RETIRED)?.serial;
                if *serial.get_or_insert(current) != current {
                    return Err(BINDING_CONFLICT);
                }
                inner.check(binding_id, current)?;
                let route = &inner.routes[binding_id];
                let found =
                    route.witness.clone().filter(|witness| witness["witnessId"] != payload["afterWitnessId"]);
                // Registered under the lock, so no change can slip in between.
                let mut changed = Box::pin(route.changed.clone().notified_owned());
                changed.as_mut().enable();
                if waiting.is_none() && found.is_none() && !wait.is_zero() {
                    if inner.pollers >= self.0.limits.pollers {
                        return Err(CAPACITY);
                    }
                    inner.pollers += 1;
                    waiting = Some(Waiting(self));
                }
                (found, changed)
            };
            if found.is_some() || tokio::time::Instant::now() >= deadline {
                return Ok(json!({"bindingId": binding_id, "witness": found}));
            }
            // Both ends lead to the same second look at the route.
            let _ = tokio::time::timeout_at(deadline, changed).await;
        }
    }

    /// Before a finished answer is signed: is it still true?
    pub fn validate_acknowledgement(&self, operation: &str, payload: &Value, response: &Value, epoch: i64) -> Outcome<()> {
        let mut inner = self.lock();
        inner.check_open()?;
        if inner.store.read_epoch()? != epoch {
            return Err(EPOCH_STALE);
        }
        if operation == "health" || operation == "exchange.stop" {
            return Ok(());
        }
        let clock = &self.0.clock;
        let now = (clock.elapsed)();
        let Inner { store, routes, .. } = &mut *inner;
        store.run(epoch, |records| {
            if operation == "retire" {
                let retired = records.get(text(payload, "bindingId")?)?.is_some_and(|record| record.retired);
                return if retired { Ok(()) } else { Err(BINDING_CONFLICT) };
            }
            let source = match payload.get("binding") {
                Some(binding) => json!({
                    "bindingId": binding["bindingId"], "ownershipRevision": payload["ownershipRevision"],
                }),
                None => payload.clone(),
            };
            let (route, _) = find(routes, records, &source, epoch, operation != "launch", now)?;
            if let Some(expires) = response["leaseExpiresAtMs"].as_i64()
                && (expires <= (clock.wall_ms)()
                    || expires > route.lease_expires_at
                    || expires > number(payload, "leaseExpiresAtMs")?)
            {
                return Err(ROUTE_EXPIRED);
            }
            let native_matches = route.record.native_instance == owned(payload, "nativeInstanceDigest");
            let consistent = match operation {
                "launch" => route.record.native_instance.is_none(),
                "renew" => native_matches,
                "rebind" => {
                    native_matches
                        && route.record.binding == payload["binding"]
                        && route.record.first_witness == owned(response, "firstRequestWitnessId")
                }
                "witness.ack" => route.record.first_witness == owned(payload, "witnessId"),
                "witness.next" => match response["witness"]["witnessId"].as_str() {
                    None => true,
                    Some(id) => {
                        route.record.first_witness.as_deref() == Some(id)
                            || route.witness.as_ref().is_some_and(|witness| witness["witnessId"] == id)
                    }
                },
                _ => true,
            };
            if consistent { Ok(()) } else { Err(BINDING_CONFLICT) }
        })
    }

    /// The first request of a route is confirmed by its digest, so its body
    /// has to be read before it is sent. Later ones stream through.
    pub fn needs_payload_digest(&self, route_token: &str) -> bool {
        let Ok(digest) = token_digest(route_token) else { return false };
        let inner = self.lock();
        inner.tokens.get(&digest).and_then(|id| inner.routes.get(id)).is_some_and(|route| !route.acknowledged)
    }

    /// Wait for permission to send one model request. `after_token` is the path
    /// after `/a/<routeToken>` (starting with `/` or empty).
    pub async fn admit(&self, route_token: &str, after_token: &str, payload_digest: &str) -> Outcome<Permit> {
        let (permit, decided) = {
            let mut inner = self.lock();
            inner.check_open()?;
            let digest = token_digest(route_token)?;
            let binding_id = inner.tokens.get(&digest).cloned().ok_or(ROUTE_UNKNOWN)?;
            let serial = inner.routes.get(&binding_id).ok_or(ROUTE_UNKNOWN)?.serial;
            let record = inner.check(&binding_id, serial)?;
            let target = record.target.clone().ok_or(ROUTE_UNENFORCEABLE)?;
            // Before any trace of the request: a wrong route suffix must not use up
            // the first request of the right one.
            let downstream_path = strip_route_suffix(after_token, &target.route_suffix).ok_or(BINDING_CONFLICT)?;
            inner.next_serial += 1;
            let id = inner.next_serial;
            let (stop, stopped) = watch::channel(false);
            let (decide, decided) = oneshot::channel();
            inner
                .requests
                .insert(id, Pending { route: serial, binding_id: binding_id.clone(), stop, decided: Some(decide) });
            let route = inner.routes.get_mut(&binding_id).ok_or(ROUTE_UNKNOWN)?;
            if route.acknowledged {
                inner.let_go(id);
            } else if route.witness.is_none() {
                let witness_id = random_id();
                route.witness = Some(json!({
                    "witnessId": witness_id, "bindingId": binding_id, "nativeInstanceDigest": record.native_instance,
                    "requestId": random_id(), "payloadDigest": payload_digest, "observedAtMs": (self.0.clock.wall_ms)(),
                }));
                route.changed.notify_waiters();
                self.watch_confirmation(binding_id.clone(), serial, witness_id);
            }
            (
                Permit {
                    state: self.clone(),
                    id,
                    serial,
                    binding_id,
                    binding: record.binding,
                    upstream: target.upstream,
                    downstream_path,
                    stopped,
                },
                decided,
            )
        };
        decided.await.unwrap_or(Err(UNAVAILABLE))?;
        Ok(permit)
    }

    /// Without a confirmation in time the request fails, and the route stays
    /// shut until Nexus takes it over again.
    fn watch_confirmation(&self, binding_id: String, serial: u64, witness_id: String) {
        let shared = Arc::downgrade(&self.0);
        let confirmation = self.0.limits.confirmation;
        tokio::spawn(async move {
            tokio::time::sleep(confirmation).await;
            let Some(shared) = shared.upgrade() else { return };
            let state = ControlState(shared);
            let mut inner = state.lock();
            if let Some(route) = inner.routes.get_mut(&binding_id)
                && route.serial == serial
                && !route.acknowledged
                && route.witness.as_ref().is_some_and(|witness| witness["witnessId"] == witness_id.as_str())
            {
                route.quarantined = true;
                inner.stop_route(&binding_id, ROUTE_UNENFORCEABLE);
            }
        });
    }
}

#[cfg(test)]
mod tests;
