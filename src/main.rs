//! The Nexus model proxy as one program. Nexus starts it, tells it over a
//! signed control channel which agent may use which route, and the agents send
//! their model requests through it.

mod clock;
mod config;
mod control_auth;
mod control_http;
mod control_state;
mod control_store;
mod daemon;
mod hooks;
mod log;
mod model;
mod plugin;
mod private_files;
mod protocol;
mod recorder_feed;
mod refusal;
mod server;
mod single_length;
mod stream;
mod strict_json;

use serde_json::{Value, json};
use std::path::Path;
use std::process::ExitCode;

/// Set inside the session of an agent, which must not run the proxy's commands.
const AGENT_SESSION: [&str; 4] = ["NEXUS_CLIENT_KEY", "NEXUS_AGENT_ID", "NEXUS_SESSION_ID", "NEXUS_RUNTIME_ID"];

fn failed(code: &str, message: Option<String>) -> ExitCode {
    let mut error = json!({"code": code});
    if let Some(message) = message {
        error["message"] = message.into();
    }
    eprintln!("{}", json!({"error": error}));
    ExitCode::FAILURE
}

fn serve(path: &Path) -> refusal::Outcome<()> {
    let configuration = config::load(path)?;
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|_| refusal::UNAVAILABLE)?
        .block_on(server::run(configuration))
}

type PluginResult = Result<(), Box<dyn std::error::Error + Send + Sync>>;

/// A call of Nexus to the plugin, on one thread.
fn plugin_call(call: impl Future<Output = PluginResult>) -> ExitCode {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build();
    let result = runtime.map_err(Into::into).and_then(|runtime| {
        let result = runtime.block_on(call);
        // A read of standard input cannot be cancelled and must not hold up the end.
        runtime.shutdown_background();
        result
    });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{}", json!({"error": {"message": error.to_string()}}));
            ExitCode::FAILURE
        }
    }
}

fn nexus_home() -> std::path::PathBuf {
    if let Some(home) = std::env::var_os("NEXUS_HOME").filter(|v| !v.to_string_lossy().trim().is_empty()) {
        return std::path::PathBuf::from(home);
    }
    if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
        return std::path::PathBuf::from(home).join(".nexus");
    }
    std::path::PathBuf::from(".nexus")
}

fn verify_local_caller() -> Result<(), String> {
    let endpoint = nexus_home().join("daemon-ipc-endpoint.json");
    let plugin_token = std::env::var("NEXUS_PLUGIN_DB_TOKEN")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty());
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| "unable to initialize daemon IPC check".to_string())?;
    let limit = std::time::Duration::from_secs(5);
    if let Some(token) = plugin_token {
        runtime
            .block_on(daemon::call(
                &endpoint,
                format!("proxy-chk-{}", std::process::id()),
                Value::Null,
                "plugin.db.tables",
                json!({ "pluginToken": token }),
                limit,
            ))
            .map(|_| ())
            .map_err(|err| format!("unable to verify caller with daemon ({err})"))
    } else {
        let whoami = runtime
            .block_on(daemon::call(
                &endpoint,
                format!("proxy-chk-{}", std::process::id()),
                daemon::operator(),
                "whoami",
                Value::Null,
                limit,
            ))
            .map_err(|err| format!("unable to verify caller with daemon ({err})"))?;
        let has_agent_id = whoami.get("agentId").or_else(|| whoami.get("agent_id")).is_some_and(|v| !v.is_null());
        let session_id = whoami.get("sessionId").and_then(Value::as_str).unwrap_or("");
        let tier = whoami.get("tier").and_then(Value::as_str).unwrap_or("");
        if has_agent_id || session_id != "local-operator" || tier != "admin" {
            return Err("caller does not hold local operator authority".into());
        }
        Ok(())
    }
}

fn main() -> ExitCode {
    for name in AGENT_SESSION {
        if std::env::var_os(name).is_some_and(|value| !value.to_string_lossy().trim().is_empty()) {
            let message = format!("refusing operator-only proxy entrypoint inside agent session ({name} is set)");
            return failed("operator_only", Some(message));
        }
    }
    let arguments: Vec<_> = std::env::args_os().skip(1).collect();
    let first = arguments.first().and_then(|argument| argument.to_str()).unwrap_or_default();
    if matches!((first, arguments.len()), ("--help" | "-h", 1)) {
        println!("Usage: nexus proxy --config <path>");
        println!("Start the managed proxy using the supplied configuration file.");
        return ExitCode::SUCCESS;
    }
    if let Err(message) = verify_local_caller() {
        return failed("operator_only", Some(message));
    }
    if arguments.iter().any(|argument| argument == "--plugin-worker") {
        return plugin_call(plugin::run_worker());
    }
    if arguments.iter().any(|argument| argument == "--plugin-rpc") {
        return plugin_call(plugin::run_once());
    }
    match (first, arguments.len()) {
        ("on-enable" | "on-upgrade", _) => plugin_call(plugin::enable()),
        // The tables stay; what to do with them is for Nexus to decide.
        ("on-disable" | "on-remove", _) => {
            println!("{}", json!({"ok": true, "hook": first}));
            ExitCode::SUCCESS
        }
        ("--config", 2) => match serve(Path::new(&arguments[1])) {
            Ok(()) => ExitCode::SUCCESS,
            Err(refusal) => failed(refusal.0, None),
        },
        _ => failed("proxy_unavailable", None),
    }
}
