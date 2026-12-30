//! The proxy's lines in the shared Nexus log folder. They name agents
//! and outcomes; never a body, a header value or a token.

use serde_json::{Value, json};
use std::collections::HashMap;
use std::io::Write;
use std::path::PathBuf;
use std::sync::{LazyLock, Mutex};

use crate::clock::{iso, wall_ms};

const REPEAT_AFTER_MS: i64 = 10_000;
/// Written to stderr when there is no log folder; the rest would be noise.
const WORTH_STDERR: [&str; 6] = [
    "proxy.request.refused",
    "proxy.event.lost",
    "proxy.recorder_spool.warn_half_ceiling",
    "proxy.recorder_spool.warn_low_disk",
    "proxy.recorder_spool.gap",
    "proxy.recorder_spool.queue_overflow",
];

fn folder() -> Option<PathBuf> {
    let home = std::env::var("NEXUS_HOME").ok()?;
    let home = PathBuf::from(home.trim());
    home.is_absolute().then(|| home.join("logs"))
}

fn host_name() -> String {
    #[cfg(unix)]
    {
        let mut name = [0u8; 256];
        // SAFETY: the buffer is valid for its length, and the last byte stays zero.
        let result = unsafe { libc::gethostname(name.as_mut_ptr().cast(), name.len() - 1) };
        if result == 0 {
            let end = name.iter().position(|b| *b == 0).unwrap_or(0);
            return String::from_utf8_lossy(&name[..end]).into_owned();
        }
    }
    std::env::var("COMPUTERNAME").unwrap_or_else(|_| "local".into())
}

static NODE: LazyLock<String> = LazyLock::new(|| std::env::var("NEXUS_NODE_ID").unwrap_or_else(|_| host_name()));

fn append(level: &str, fields: Value) -> Option<()> {
    let folder = folder()?;
    let now = wall_ms();
    let mut entry = json!({
        "v": 1, "ts_ms": now, "ts": iso(now), "level": level, "component": "proxy", "node": *NODE,
    });
    entry.as_object_mut()?.extend(fields.as_object()?.clone());
    let line = format!("{entry}\n");
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
        let mut builder = std::fs::DirBuilder::new();
        let mut file = std::fs::OpenOptions::new();
        builder.recursive(true).mode(0o700);
        file.append(true).create(true).mode(0o600).custom_flags(libc::O_NOFOLLOW);
        builder.create(&folder).ok()?;
        file.open(folder.join("spool-proxy.jsonl")).ok()?.write_all(line.as_bytes()).ok()
    }
    #[cfg(windows)]
    {
        crate::private_files::create_private_dir_all(&folder).ok()?;
        crate::private_files::open_private_append(&folder.join("spool-proxy.jsonl"))
            .ok()?
            .write_all(line.as_bytes())
            .ok()
    }
    #[cfg(not(any(unix, windows)))]
    {
        let mut builder = std::fs::DirBuilder::new();
        let mut file = std::fs::OpenOptions::new();
        builder.recursive(true);
        file.append(true).create(true);
        builder.create(&folder).ok()?;
        file.open(folder.join("spool-proxy.jsonl")).ok()?.write_all(line.as_bytes()).ok()
    }
}

/// One line about a request. A log that cannot be written stops nothing.
pub fn record(fields: Value) {
    let failed = matches!(fields["outcome"].as_str(), Some("error" | "timeout"));
    let event = fields["event"].as_str().unwrap_or_default().to_owned();
    if folder().is_some() {
        append(if failed { "warn" } else { "info" }, fields);
    } else if WORTH_STDERR.contains(&event.as_str()) {
        eprintln!("[nexus-proxy] {fields}");
    }
}

/// A fault of the proxy's own work, at most once in ten seconds for each kind.
pub fn diagnostic(event: &'static str, summary: &str, error: &str, data: Value) {
    static LAST: LazyLock<Mutex<HashMap<&'static str, i64>>> = LazyLock::new(Mutex::default);
    let now = wall_ms();
    {
        let mut last = LAST.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if last.get(event).is_some_and(|at| now - at < REPEAT_AFTER_MS) {
            return;
        }
        last.insert(event, now);
    }
    let error: String = error.chars().take(500).collect();
    eprintln!("[nexus-proxy] {event}: {summary} ({error})");
    append(
        "warn",
        json!({
            "event": event, "summary": summary, "outcome": "fail",
            "error": {"kind": "Error", "message": error}, "data": data,
        }),
    );
}
