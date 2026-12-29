//! Creates the plugin tables and takes over legacy route files. It can run
//! any number of times.

use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};

use super::database::Database;
use super::{Failure, text};
use crate::clock::{iso, wall_ms};

const MAX_FILE_BYTES: u64 = 256 * 1024;
const BATCH: usize = 200;

const TABLES: [&str; 6] = [
    "CREATE TABLE IF NOT EXISTS proxy_schema_version (
        version    INTEGER PRIMARY KEY,
        applied_at TEXT NOT NULL
      )",
    "CREATE TABLE IF NOT EXISTS proxy_routes (
        agent_id     TEXT NOT NULL,
        harness      TEXT NOT NULL DEFAULT '',
        upstream_url TEXT,
        mode         TEXT NOT NULL DEFAULT 'active',
        updated_at   TEXT NOT NULL,
        PRIMARY KEY (agent_id, harness)
      )",
    "CREATE TABLE IF NOT EXISTS proxy_grants (
        grant_id    TEXT PRIMARY KEY,
        subject     TEXT NOT NULL,
        host        TEXT NOT NULL,
        effect      TEXT NOT NULL CHECK(effect IN ('allow', 'deny')),
        source      TEXT NOT NULL DEFAULT 'migrated',
        updated_at  TEXT NOT NULL
      )",
    "CREATE INDEX IF NOT EXISTS idx_proxy_grants_subject_host
            ON proxy_grants(subject, host)",
    "CREATE TABLE IF NOT EXISTS proxy_permits (
        seq          INTEGER PRIMARY KEY AUTOINCREMENT,
        session_id   TEXT NOT NULL,
        agent_id     TEXT NOT NULL,
        harness      TEXT NOT NULL,
        decision     TEXT NOT NULL,
        issued_at_ms INTEGER NOT NULL
      )",
    "CREATE INDEX IF NOT EXISTS idx_proxy_permits_issued
            ON proxy_permits(issued_at_ms DESC)",
];

/// The entries of a folder, but only of a real one; a link could lead anywhere.
fn entries(folder: &Path) -> Result<Vec<PathBuf>, Failure> {
    if !fs::symlink_metadata(folder).is_ok_and(|stat| stat.is_dir()) {
        return Ok(Vec::new());
    }
    let mut paths = fs::read_dir(folder)?.map(|entry| Ok(entry?.path())).collect::<Result<Vec<_>, std::io::Error>>()?;
    paths.sort();
    Ok(paths)
}

fn file_grants(file: &Path, now: &str) -> Result<Vec<Value>, Failure> {
    let stat = fs::symlink_metadata(file)?;
    if !stat.is_file() {
        return Err(format!("refusing non-regular file: {}", file.display()).into());
    }
    if stat.len() > MAX_FILE_BYTES {
        return Err(format!("file exceeds {MAX_FILE_BYTES} byte bound: {}", file.display()).into());
    }
    let document: Value = serde_json::from_slice(&fs::read(file)?)?;
    let grants = match (&document, &document["grants"]) {
        (Value::Array(grants), _) | (_, Value::Array(grants)) => grants.clone(),
        _ => vec![document],
    };
    Ok(grants
        .iter()
        .filter_map(|grant| {
            let host = text(grant, &["host", "upstreamHost"]).trim().to_owned();
            let subject = text(grant, &["subject", "agentId"]).trim().to_owned();
            let subject = if subject.is_empty() { "*".into() } else { subject };
            let id = text(grant, &["id", "grantId"]);
            let id = if id.is_empty() { format!("file:{subject}:{host}") } else { id };
            let effect = if grant["effect"] == "deny" { "deny" } else { "allow" };
            (!host.is_empty()).then(|| {
                json!({
                    "sql": "INSERT INTO proxy_grants (grant_id, subject, host, effect, source, updated_at)
                            VALUES (?, ?, ?, ?, 'legacy_file', ?)
                            ON CONFLICT(grant_id) DO UPDATE SET
                              effect = excluded.effect,
                              updated_at = excluded.updated_at",
                    "params": [id, subject, host, effect, now],
                })
            })
        })
        .collect())
}

pub async fn run(database: &Database, home: &Path) -> Result<Value, Failure> {
    let now = iso(wall_ms());
    let mut tables: Vec<Value> = TABLES.iter().map(|sql| json!({"sql": sql})).collect();
    tables.push(json!({
        "sql": "INSERT OR IGNORE INTO proxy_schema_version (version, applied_at) VALUES (1, ?)", "params": [now],
    }));
    database.migrate(&tables).await?;

    let older = home.join("plugins").join("egregore.proxy");
    let mut statements = Vec::new();
    let mut from_files = 0;
    let folders = entries(&older)?;
    if !folders.is_empty() {
        for file in folders.iter().filter(|file| file.extension().is_some_and(|extension| extension == "json")) {
            let grants = file_grants(file, &now)?;
            from_files += grants.len();
            statements.extend(grants);
        }
    }
    for route in database.older_routes().await? {
        let agent = text(&route, &["agentId"]).trim().to_owned();
        let address = text(&route, &["proxyUrl", "upstreamUrl"]).trim().to_owned();
        if !agent.is_empty() && !address.is_empty() {
            statements.push(json!({
                "sql": "INSERT INTO proxy_routes (agent_id, harness, upstream_url, mode, updated_at)
                        VALUES (?, '', ?, 'active', ?)
                        ON CONFLICT(agent_id, harness) DO NOTHING",
                "params": [agent, address, now],
            }));
        }
    }
    for batch in statements.chunks(BATCH) {
        database.migrate(batch).await?;
    }
    Ok(json!({
        "schemaApplied": true, "importedFileGrants": from_files, "importedCoreGrants": 0,
    }))
}
