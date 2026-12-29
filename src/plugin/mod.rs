//! The plugin side of the program. Nexus keeps one worker running and asks it
//! on lines of standard input; when the plugin is switched on or updated it
//! runs `on-enable` or `on-upgrade` once, which prepares the tables.

mod database;
mod migration;

use serde_json::{Value, json};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use crate::clock::{iso, wall_ms};
use database::Database;

const MAX_WAITING_AUDITS: usize = 64;
const SLOW_AUDIT_MS: f64 = 100.0;
const ROUTE_ORDER: &str = "WHERE agent_id = ? AND (harness = ? OR harness = '')
     ORDER BY CASE WHEN harness = ? THEN 0 ELSE 1 END
     LIMIT 1";

type Failure = Box<dyn std::error::Error + Send + Sync>;

fn nexus_home() -> PathBuf {
    let set = std::env::var("NEXUS_HOME").ok().map(|home| home.trim().to_owned()).filter(|home| !home.is_empty());
    let user = || std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")).unwrap_or_else(|| "/".into());
    set.map_or_else(|| PathBuf::from(user()).join(".nexus"), PathBuf::from)
}

/// One line for the log of the daemon. Names and times, never a login.
fn log(event: &str, fields: Value) {
    let mut line = json!({"ts": iso(wall_ms()), "component": "nexus-proxy.plugin", "event": event});
    if let (Some(line), Value::Object(fields)) = (line.as_object_mut(), fields) {
        line.extend(fields.into_iter().filter(|(_, value)| !value.is_null()));
    }
    eprintln!("{line}");
}

fn milliseconds(since: Instant) -> f64 {
    (since.elapsed().as_secs_f64() * 100_000.0).round() / 100.0
}

/// The first of the named fields that says something.
fn text(from: &Value, names: &[&str]) -> String {
    names.iter().find_map(|name| from[*name].as_str().filter(|text| !text.is_empty())).unwrap_or_default().to_owned()
}

fn or_null(text: &str) -> Value {
    if text.is_empty() { Value::Null } else { text.into() }
}

struct Worker {
    database: Option<Arc<Database>>,
    audits: JoinSet<()>,
    audit_places: Arc<Semaphore>,
}

impl Worker {
    fn new() -> Self {
        let database = Database::from_environment(&nexus_home()).map(Arc::new);
        Self { database, audits: JoinSet::new(), audit_places: Arc::new(Semaphore::new(MAX_WAITING_AUDITS)) }
    }

    async fn answer(&mut self, request: &Value) -> Value {
        let method = request["method"].as_str().unwrap_or_default();
        let empty = json!({});
        let params = if request["params"].is_null() { &empty } else { &request["params"] };
        let result = match method {
            "proxy.session_credentials" => self.session_credentials(params).await,
            "proxy.route_request" => self.route_request(params).await,
            "proxy.lifecycle_transition" => self.lifecycle_transition(params).await,
            _ => Err(format!("unknown proxy plugin RPC method '{method}'").into()),
        };
        match result {
            Ok(result) => json!({"jsonrpc": "2.0", "id": request["id"], "result": result}),
            Err(error) => {
                let message = error.to_string();
                log("plugin.rpc.error", json!({"method": method, "message": message}));
                json!({"jsonrpc": "2.0", "id": request["id"], "error": {"code": -32_603, "message": message}})
            }
        }
    }

    fn database(&self, method: &str) -> Result<&Arc<Database>, Failure> {
        self.database.as_ref().ok_or_else(|| format!("{method} requires plugin DB client (fail-closed)").into())
    }

    /// Where a new session finds the proxy, or nothing if it goes direct.
    async fn session_credentials(&self, params: &Value) -> Result<Value, Failure> {
        if params["proxyRoutingEnabled"] == false {
            return Ok(Value::Null);
        }
        let database = self.database("proxy.session_credentials")?;
        let trace_id = text(params, &["traceId", "trace_id"]);
        let harness = text(params, &["harness"]).to_lowercase();
        let agent_id = text(params, &["agentId", "sessionId"]);
        let configured = || std::env::var("NEXUS_PROXY_BASE_URL").ok().filter(|address| !address.is_empty());
        let address = Some(text(params, &["proxyBaseUrl"]))
            .filter(|address| !address.is_empty())
            .or_else(configured)
            .unwrap_or_else(|| "http://127.0.0.1:4101".into());

        let mut mode = "active".to_owned();
        let mut took = 0.0;
        if !agent_id.is_empty() {
            let started = Instant::now();
            let sql = format!("SELECT mode, upstream_url FROM proxy_routes {ROUTE_ORDER}");
            let rows = database.query(&sql, json!([agent_id, harness, harness])).await?;
            took = milliseconds(started);
            if let Some(chosen @ ("bypass" | "deny")) = rows.first().and_then(|row| row[0].as_str()) {
                mode = chosen.into();
            }
        }
        log(
            "proxy.session_credentials.timing",
            json!({"trace_id": or_null(&trace_id), "harness": harness, "agent_id": or_null(&agent_id), "mode": mode, "route_query_ms": took}),
        );
        match mode.as_str() {
            "bypass" => return Ok(Value::Null),
            "deny" => return Err(format!("proxy routing explicitly denied for agent '{agent_id}'").into()),
            _ => {}
        }
        let variable = text(params, &["envVar"]);
        let environment = if variable.is_empty() {
            json!({"NEXUS_PROXY_BASE_URL": address})
        } else {
            json!({variable: address})
        };
        Ok(json!({"envSet": environment, "envOverrides": environment, "envUnset": []}))
    }

    /// The routing override a person has set for an agent.
    async fn route_request(&mut self, params: &Value) -> Result<Value, Failure> {
        let input = if params["input"].is_null() { params } else { &params["input"] };
        let trace_id = Some(text(input, &["traceId", "trace_id"]))
            .filter(|id| !id.is_empty())
            .unwrap_or_else(|| text(params, &["traceId", "trace_id"]));
        let session_id = text(input, &["sessionId"]);
        let agent_id = Some(text(input, &["agentId", "sessionId"])).filter(|id| !id.is_empty()).unwrap_or_else(|| "*".into());
        let harness = text(input, &["harness"]).to_lowercase();

        let started = Instant::now();
        let sql = format!("SELECT upstream_url, mode FROM proxy_routes {ROUTE_ORDER}");
        let database = Arc::clone(self.database("proxy.route_request")?);
        let rows = database.query(&sql, json!([agent_id, harness, harness])).await?;
        let took = milliseconds(started);
        let column = |index: usize| rows.first().and_then(|row| row[index].as_str()).unwrap_or_default();
        let denied = column(1) == "deny";
        let decision = if denied { "deny" } else { "allow" };

        let row = json!([session_id, agent_id, harness, decision, wall_ms()]);
        self.audit(database, row, decision, &trace_id);
        log(
            "proxy.route_request.timing",
            json!({
                "trace_id": or_null(&trace_id), "harness": harness, "agent_id": agent_id, "decision": decision,
                "route_query_ms": took, "permit_async": true,
            }),
        );
        if denied {
            return Ok(json!({"allow": false, "reason": format!("proxy route disabled for '{agent_id}'")}));
        }
        let mut answer = json!({"allow": true, "headers": {}, "headersSet": {}, "headersUnset": []});
        if !column(0).is_empty() {
            answer["upstreamUrl"] = column(0).into();
            answer["upstreamOverride"] = column(0).into();
        }
        Ok(answer)
    }

    /// Remember the decision without letting the request wait for the disk.
    fn audit(&mut self, database: Arc<Database>, row: Value, decision: &'static str, trace_id: &str) {
        while self.audits.try_join_next().is_some() {}
        let trace_id = or_null(trace_id);
        let Ok(place) = Arc::clone(&self.audit_places).try_acquire_owned() else {
            let fields = json!({"trace_id": trace_id, "decision": decision, "pending": MAX_WAITING_AUDITS, "reason": "audit_queue_saturated"});
            return log("proxy.permit_audit.dropped", fields);
        };
        self.audits.spawn(async move {
            let started = Instant::now();
            let sql = "INSERT INTO proxy_permits (session_id, agent_id, harness, decision, issued_at_ms)
                       VALUES (?, ?, ?, ?, ?)";
            let written = database.execute(sql, row).await;
            let took = milliseconds(started);
            let mut fields = json!({"trace_id": trace_id, "decision": decision, "permit_write_ms": took});
            match written {
                Err(error) => {
                    fields["message"] = error.to_string().into();
                    log("proxy.permit_audit.failed", fields);
                }
                Ok(()) if took >= SLOW_AUDIT_MS => log("proxy.permit_audit.slow", fields),
                Ok(()) => {}
            }
            drop(place);
        });
    }

    async fn lifecycle_transition(&self, params: &Value) -> Result<Value, Failure> {
        let state = text(params, &["state", "phase"]);
        Ok(json!({"ok": true, "sessionId": text(params, &["sessionId"]), "state": state}))
    }

    async fn finish(mut self) {
        while self.audits.join_next().await.is_some() {}
    }
}

async fn write_line(value: &Value) -> Result<(), Failure> {
    let mut out = tokio::io::stdout();
    out.write_all(format!("{value}\n").as_bytes()).await?;
    out.flush().await?;
    Ok(())
}

/// Answer line after line until Nexus closes the input.
pub async fn run_worker() -> Result<(), Failure> {
    let mut worker = Worker::new();
    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    while let Some(line) = lines.next_line().await? {
        if line.trim().is_empty() {
            continue;
        }
        let answer = match serde_json::from_str::<Value>(&line) {
            Ok(request) => worker.answer(&request).await,
            Err(error) => {
                json!({"jsonrpc": "2.0", "id": null, "error": {"code": -32_700, "message": format!("parse error: {error}")}})
            }
        };
        write_line(&answer).await?;
    }
    worker.finish().await;
    Ok(())
}

/// Answer the one request on standard input.
pub async fn run_once() -> Result<(), Failure> {
    let mut input = String::new();
    tokio::io::stdin().read_to_string(&mut input).await?;
    let request = if input.trim().is_empty() { json!({}) } else { serde_json::from_str(&input)? };
    let mut worker = Worker::new();
    write_line(&worker.answer(&request).await).await?;
    worker.finish().await;
    Ok(())
}

pub async fn enable() -> Result<(), Failure> {
    let home = nexus_home();
    let report = match Database::from_environment(&home) {
        Some(database) => migration::run(&database, &home).await?,
        None => Value::Null,
    };
    write_line(&json!({"ok": true, "migration": report})).await
}
