//! Talking to the Nexus daemon: a local socket, or a named pipe on Windows,
//! with one length-prefixed JSON message each way per connection.

pub mod events;

use serde_json::{Value, json};
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const VERSION: i64 = 1;
const MAX_ENDPOINT_BYTES: u64 = 16 * 1024;
const MAX_REPLY_BYTES: usize = 24 * 1024 * 1024;
const MAX_FRAME_BYTES: usize = 24 * 1024 * 1024;

/// Why a call came to nothing. It holds no text of the daemon: a plugin's
/// message may quote anything, and this ends up in logs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CallError {
    /// The daemon did not answer in time.
    TimedOut,
    /// The daemon answered that something behind it did not in time.
    TimedOutBehind,
    /// The daemon answered with an error of this number.
    Refused(i64),
    Unreachable(io::ErrorKind),
    /// What went wrong between the two, in our words.
    Unusable(&'static str),
}

pub const METHOD_UNKNOWN: i64 = -32_601;

impl fmt::Display for CallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TimedOut => f.write_str("the daemon timed out"),
            Self::TimedOutBehind => f.write_str("something behind the daemon timed out"),
            Self::Refused(code) => write!(f, "the daemon refused ({code})"),
            Self::Unreachable(kind) => write!(f, "the daemon cannot be reached ({kind})"),
            Self::Unusable(what) => f.write_str(what),
        }
    }
}

impl std::error::Error for CallError {}

impl CallError {
    #[allow(dead_code)]
    pub fn is_timeout(self) -> bool {
        matches!(self, Self::TimedOut | Self::TimedOutBehind)
    }

    /// Nobody is there, as during a new start of Nexus. An error is an answer.
    #[allow(dead_code)]
    pub fn is_silence(self) -> bool {
        matches!(self, Self::TimedOut | Self::Unreachable(_))
    }
}

impl From<io::Error> for CallError {
    fn from(error: io::Error) -> Self {
        Self::Unreachable(error.kind())
    }
}

/// Where the daemon listens. The file changes with every start of the daemon,
/// so it is read again for every call.
struct Endpoint {
    path: PathBuf,
    token: String,
}

#[cfg(windows)]
fn is_transient_endpoint_error(error: &io::Error) -> bool {
    use windows_sys::Win32::Foundation::ERROR_SHARING_VIOLATION;
    error.raw_os_error() == Some(ERROR_SHARING_VIOLATION as i32)
        || error.kind() == io::ErrorKind::PermissionDenied
}

#[cfg(not(windows))]
fn is_transient_endpoint_error(_error: &io::Error) -> bool {
    false
}

fn read_endpoint_once(file: &Path) -> Result<Endpoint, (CallError, bool)> {
    // As while a new daemon is writing it.
    let invalid = || (CallError::Unreachable(io::ErrorKind::InvalidData), false);
    let from_io = |error: io::Error| {
        let retryable = is_transient_endpoint_error(&error);
        (CallError::from(error), retryable)
    };
    let stat = std::fs::symlink_metadata(file).map_err(from_io)?;
    if !stat.is_file() || stat.len() > MAX_ENDPOINT_BYTES {
        return Err(invalid());
    }
    let bytes = std::fs::read(file).map_err(from_io)?;
    let value: Value = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
    let path = PathBuf::from(value["path"].as_str().ok_or_else(invalid)?);
    let token = value["token"].as_str().filter(|token| !token.trim().is_empty()).ok_or_else(invalid)?;
    if value["version"] != VERSION || !path.is_absolute() {
        return Err(invalid());
    }
    Ok(Endpoint { path, token: token.into() })
}

#[cfg(unix)]
async fn read_endpoint(file: &Path) -> Result<Endpoint, CallError> {
    read_endpoint_once(file).map_err(|(error, _)| error)
}

#[cfg(windows)]
async fn read_endpoint(file: &Path) -> Result<Endpoint, CallError> {
    const MAX_ATTEMPTS: usize = 5;
    const RETRY_DELAY: Duration = Duration::from_millis(20);
    let mut attempt = 0;
    loop {
        match read_endpoint_once(file) {
            Ok(endpoint) => return Ok(endpoint),
            Err((_, true)) if attempt + 1 < MAX_ATTEMPTS => {
                attempt += 1;
                tokio::time::sleep(RETRY_DELAY).await;
            }
            Err((error, _)) => return Err(error),
        }
    }
}

#[cfg(unix)]
async fn connect(path: &Path) -> io::Result<impl AsyncRead + AsyncWrite + Unpin + use<>> {
    tokio::net::UnixStream::connect(path).await
}

#[cfg(windows)]
async fn connect(path: &Path) -> io::Result<impl AsyncRead + AsyncWrite + Unpin + use<>> {
    use windows_sys::Win32::Storage::FileSystem::{SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT};
    const ALL_INSTANCES_BUSY: i32 = 231;
    loop {
        match tokio::net::windows::named_pipe::ClientOptions::new()
            .security_qos_flags(SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION)
            .open(path)
        {
            Err(error) if error.raw_os_error() == Some(ALL_INSTANCES_BUSY) => {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            result => return result,
        }
    }
}

fn frame(message: &Value) -> Result<Vec<u8>, CallError> {
    let body = message.to_string().into_bytes();
    if body.len() > MAX_FRAME_BYTES {
        return Err(CallError::Unusable("the message to the daemon is too large"));
    }
    Ok([&(body.len() as u32).to_be_bytes()[..], &body].concat())
}

fn message(endpoint: &Endpoint, request_id: String, caller: Value, method: &str, params: Value) -> Value {
    json!({
        "version": VERSION, "token": endpoint.token, "requestId": request_id, "caller": caller,
        "call": {"mode": "query", "method": method, "params": params},
    })
}

/// Some questions Nexus answers only to the operator, on whose behalf the
/// proxy runs.
pub fn operator() -> Value {
    json!({
        "name": "nexus-proxy", "project": "default", "sessionId": "local-operator", "runtimeId": "local-operator",
        "kind": "human", "locality": "local", "access": "local-operator", "tier": "admin",
    })
}

/// Ask the daemon and wait for its answer.
pub async fn call(
    endpoint_file: &Path,
    request_id: String,
    caller: Value,
    method: &str,
    params: Value,
    limit: Duration,
) -> Result<Value, CallError> {
    let endpoint = read_endpoint(endpoint_file).await?;
    let request = frame(&message(&endpoint, request_id.clone(), caller, method, params))?;
    let exchange = async {
        let mut stream = connect(&endpoint.path).await?;
        stream.write_all(&request).await?;
        let length = stream.read_u32().await? as usize;
        if length == 0 || length > MAX_REPLY_BYTES {
            return Err(CallError::Unusable("an answer of the daemon has an invalid length"));
        }
        let mut reply = vec![0; length];
        stream.read_exact(&mut reply).await?;
        serde_json::from_slice::<Value>(&reply)
            .map_err(|_| CallError::Unusable("an answer of the daemon is not JSON"))
    };
    let mut reply = tokio::time::timeout(limit, exchange)
        .await
        .map_err(|_| CallError::TimedOut)??;
    if reply["version"] != VERSION {
        return Err(CallError::Unusable("an answer of the daemon has another version"));
    }
    if reply["requestId"] != request_id {
        return Err(CallError::Unusable("an answer of the daemon belongs to another question"));
    }
    if let Some(error) = reply.get("error").filter(|error| !error.is_null()) {
        let message = error["message"].as_str().unwrap_or_default().to_ascii_lowercase();
        if message.contains("timed out") || message.contains("timeout") {
            return Err(CallError::TimedOutBehind);
        }
        return Err(CallError::Refused(error["code"].as_i64().unwrap_or(0)));
    }
    Ok(reply["result"].take())
}
