//! The plugin's tables. They live in the database of Nexus, which only the
//! daemon opens; the proxy sends it statements and proves itself with a token.

use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::time::Duration;

use super::Failure;
use crate::clock::wall_ms;
use crate::control_auth::random_id;
use crate::daemon::{CallError, METHOD_UNKNOWN, call};

const ANSWER_LIMIT: Duration = Duration::from_secs(15);

pub struct Database {
    endpoint_file: PathBuf,
    token: String,
}

impl Database {
    pub fn from_environment(home: &Path) -> Option<Self> {
        let token = std::env::var("NEXUS_PLUGIN_DB_TOKEN").ok()?.trim().to_owned();
        (!token.is_empty()).then(|| Self { endpoint_file: home.join("daemon-ipc-endpoint.json"), token })
    }

    async fn call(&self, method: &str, mut params: Value) -> Result<Value, CallError> {
        params["pluginToken"] = self.token.as_str().into();
        let request_id = format!("prxplg_{}_{}", wall_ms(), &random_id()[..12]);
        call(&self.endpoint_file, request_id, Value::Null, method, params, ANSWER_LIMIT).await
    }

    pub async fn query(&self, sql: &str, params: Value) -> Result<Vec<Value>, Failure> {
        let mut answer = self.call("plugin.db.query", json!({"sql": sql, "params": params})).await?;
        Ok(match answer["rows"].take() {
            Value::Array(rows) => rows,
            _ => Vec::new(),
        })
    }

    pub async fn execute(&self, sql: &str, params: Value) -> Result<(), Failure> {
        self.call("plugin.db.execute", json!({"sql": sql, "params": params})).await?;
        Ok(())
    }

    /// All statements or none. Only this way may tables be created.
    pub async fn migrate(&self, statements: &[Value]) -> Result<(), Failure> {
        self.call("plugin.db.batch", json!({"statements": statements, "mode": "migration"})).await?;
        Ok(())
    }

    /// Routes an older Nexus kept itself. A Nexus without them says so.
    pub async fn older_routes(&self) -> Result<Vec<Value>, Failure> {
        match self.call("plugin.legacy.export_proxy_grants", json!({})).await {
            Ok(answer) => Ok(answer["routes"].as_array().cloned().unwrap_or_default()),
            Err(CallError::Refused(METHOD_UNKNOWN)) => Ok(Vec::new()),
            Err(error) => Err(error.into()),
        }
    }
}
