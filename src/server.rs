//! Starts both listeners, reports ready, and stops cleanly.

use hyper::body::{Body, Incoming};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::{TokioIo, TokioTimer};
use std::convert::Infallible;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, mpsc, watch};

use crate::config::Configuration;
use crate::control_auth::{Identity, random_id};
use crate::control_http::{ControlService, Limits, Routes};
use crate::control_state::ControlState;
use crate::control_store::ControlStore;
use crate::daemon::events::Events;
use crate::hooks::Hooks;
use crate::model::{MAX_HEADERS, ModelService};
use crate::recorder_feed::{RecorderFeed, RecorderFeedRuntime};
use crate::refusal::{Outcome, UNAVAILABLE};
use crate::single_length::SingleLength;
use crate::stream::RawStream;

const CONTROL_HEAD_TIMEOUT: Duration = Duration::from_secs(10);
const MODEL_HEAD_TIMEOUT: Duration = Duration::from_secs(15);
/// Nexus waits two seconds for the end. The requests get at most one of them;
/// what is left goes to the last events.
const STOP_TIMEOUT: Duration = Duration::from_secs(1);
const EVENT_TIMEOUT: Duration = Duration::from_millis(250);

async fn listen(port: u16) -> Outcome<TcpListener> {
    TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await.map_err(|_| UNAVAILABLE)
}

async fn told_to_stop(mut stop: watch::Receiver<bool>) {
    // An error means that the sender is gone, which is a stop as well.
    let _ = stop.wait_for(|stop| *stop).await;
}

/// Serve connections until `stop`. Every connection holds a clone of `running`.
async fn accept<S>(listener: TcpListener, stop: watch::Receiver<bool>, running: mpsc::Sender<()>, serve: S)
where
    S: Fn(TcpStream, watch::Receiver<bool>, mpsc::Sender<()>),
{
    let mut stopping = std::pin::pin!(told_to_stop(stop.clone()));
    loop {
        tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => {
                    // Pieces of an answer must not wait for each other.
                    let _ = stream.set_nodelay(true);
                    serve(stream, stop.clone(), running.clone());
                }
                // Out of handles, for example: try again, but not in a tight loop.
                Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
            },
            () = &mut stopping => return,
        }
    }
}

/// `held` is given back when the connection has ended.
fn connection<H, F, B>(
    http: http1::Builder,
    stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    stop: watch::Receiver<bool>,
    held: impl Send + 'static,
    handler: H,
) where
    H: Fn(Request<Incoming>) -> F + Send + 'static,
    F: Future<Output = Response<B>> + Send + 'static,
    B: Body + Send + 'static,
    B::Data: Send,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    tokio::spawn(async move {
        let service = service_fn(move |request| {
            let answer = handler(request);
            async move { Ok::<_, Infallible>(answer.await) }
        });
        let mut serving = std::pin::pin!(http.serve_connection(TokioIo::new(stream), service));
        // How a connection ends is the other side's business; there is nobody to tell.
        tokio::select! {
            // Either way the connection is over.
            _ = &mut serving => {}
            () = told_to_stop(stop) => {
                serving.as_mut().graceful_shutdown();
                // As above. A half-sent request is not waited for.
                let _ = tokio::time::timeout(STOP_TIMEOUT, serving).await;
            }
        }
        drop(held);
    });
}

/// One request per connection.
pub async fn serve_control<R: Routes>(
    listener: TcpListener,
    control: Arc<ControlService<R>>,
    head_timeout: Duration,
    stop: watch::Receiver<bool>,
    running: mpsc::Sender<()>,
) {
    let places = Arc::new(Semaphore::new(control.connections()));
    accept(listener, stop, running, move |stream, stop, running| {
        // Closed unread: whoever fills all places is not Nexus.
        let Ok(place) = Arc::clone(&places).try_acquire_owned() else { return };
        let mut http = http1::Builder::new();
        http.timer(TokioTimer::new()).header_read_timeout(head_timeout).keep_alive(false).max_buf_size(32_768);
        let control = Arc::clone(&control);
        connection(http, SingleLength::new(stream), stop, (running, place), move |request| Arc::clone(&control).handle(request));
    })
    .await;
}

#[cfg(unix)]
async fn stop_signal() {
    use tokio::signal::unix::{SignalKind, signal};
    match (signal(SignalKind::terminate()), signal(SignalKind::interrupt())) {
        (Ok(mut terminate), Ok(mut interrupt)) => {
            tokio::select! { _ = terminate.recv() => {}, _ = interrupt.recv() => {} }
        }
        _ => std::future::pending().await,
    }
}

#[cfg(windows)]
async fn stop_signal() {
    use tokio::signal::windows::{ctrl_break, ctrl_c, ctrl_close, ctrl_shutdown};
    let (mut c, mut brk, mut close, mut shutdown) = (ctrl_c(), ctrl_break(), ctrl_close(), ctrl_shutdown());
    let wait_c = async {
        match &mut c {
            Ok(sig) => {
                sig.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    let wait_brk = async {
        match &mut brk {
            Ok(sig) => {
                sig.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    let wait_close = async {
        match &mut close {
            Ok(sig) => {
                sig.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    let wait_shutdown = async {
        match &mut shutdown {
            Ok(sig) => {
                sig.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    tokio::select! {
        () = wait_c => {},
        () = wait_brk => {},
        () = wait_close => {},
        () = wait_shutdown => {},
    }
}

struct ParentStdinHandles {
    open_model_rx: Option<tokio::sync::oneshot::Receiver<()>>,
    eof_rx: Option<tokio::sync::oneshot::Receiver<()>>,
}

fn is_open_model_command(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed == "open_model_listener" {
        return true;
    }
    serde_json::from_str::<serde_json::Value>(trimmed)
        .ok()
        .and_then(|v| v.get("command").and_then(|c| c.as_str()).map(|s| s == "open_model_listener"))
        .unwrap_or(false)
}

/// Watches the parent daemon's piped stdin for both the optional `open_model_listener` readiness
/// cue (when `NEXUS_PROXY_DEFER_MODEL_LISTENER=1`) and EOF (when `NEXUS_PROXY_PARENT_WATCH_STDIN=1`).
fn start_parent_stdin_watcher(defer_model: bool, watch_eof: bool) -> ParentStdinHandles {
    if !defer_model && !watch_eof {
        return ParentStdinHandles { open_model_rx: None, eof_rx: None };
    }
    let (open_tx, open_rx) = if defer_model {
        let (tx, rx) = tokio::sync::oneshot::channel();
        (Some(tx), Some(rx))
    } else {
        (None, None)
    };
    let (eof_tx, eof_rx) = if watch_eof {
        let (tx, rx) = tokio::sync::oneshot::channel();
        (Some(tx), Some(rx))
    } else {
        (None, None)
    };
    // Detached parent stdin watcher thread; process exits on shutdown.
    let _ = std::thread::Builder::new()
        .name("parent-stdin-watch".into())
        .spawn(move || {
            use std::io::BufRead;
            let stdin = std::io::stdin();
            let mut reader = std::io::BufReader::new(stdin.lock());
            let mut open_tx = open_tx;
            let mut line = String::new();
            loop {
                line.clear();
                match reader.read_line(&mut line) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        if open_tx.is_some()
                            && is_open_model_command(&line)
                            && let Some(tx) = open_tx.take()
                        {
                            // Receiver may already be dropped during shutdown.
                            let _ = tx.send(());
                        }
                    }
                }
            }
            if let Some(tx) = eof_tx {
                // Receiver may already be dropped during shutdown.
                let _ = tx.send(());
            }
        });
    ParentStdinHandles { open_model_rx: open_rx, eof_rx }
}

async fn wait_optional(rx: Option<tokio::sync::oneshot::Receiver<()>>) {
    match rx {
        Some(rx) => {
            // Sender drop means watcher exited; caller proceeds to stop.
            let _ = rx.await;
        }
        None => std::future::pending::<()>().await,
    }
}

async fn wait_oneshot_ok(rx: Option<tokio::sync::oneshot::Receiver<()>>) {
    match rx {
        Some(rx) => {
            if rx.await.is_err() {
                std::future::pending::<()>().await;
            }
        }
        None => std::future::pending::<()>().await,
    }
}

fn spawn_model_listener(
    model_listener: TcpListener,
    model: Arc<ModelService>,
    stopping: watch::Receiver<bool>,
    running: mpsc::Sender<()>,
) {
    tokio::spawn(accept(model_listener, stopping, running, move |stream, stop, running| {
        let mut http = http1::Builder::new();
        http.timer(TokioTimer::new())
            .header_read_timeout(MODEL_HEAD_TIMEOUT)
            .preserve_header_case(true)
            .max_headers(MAX_HEADERS);
        let model = Arc::clone(&model);
        connection(http, stream, stop, running, move |request| Arc::clone(&model).handle(request));
    }));
}

pub async fn run(configuration: Configuration) -> Outcome<()> {
    let instance_id = random_id();
    let defer_model = std::env::var("NEXUS_PROXY_DEFER_MODEL_LISTENER").ok().as_deref() == Some("1");
    let watch_eof = std::env::var("NEXUS_PROXY_PARENT_WATCH_STDIN").ok().as_deref() == Some("1");
    // Reserve the fixed control listener first so a second start fails before touching SQLite.
    // Delay binding the model listener until state is initialized (and, when deferred, until the
    // supervisor finishes rebinding active routes) so early retries receive ECONNREFUSED instead
    // of a startup 503.
    let control_listener = listen(configuration.control_port).await?;
    let store = ControlStore::open(
        &configuration.state_directory,
        &configuration.grant_id,
        &configuration.manifest_digest,
        &instance_id,
    )?;
    let state = ControlState::with_capabilities(
        store,
        &instance_id,
        &configuration.protocols,
        configuration.upstreams.clone(),
        true,
        configuration.daemon_endpoint.is_some(),
    );
    let events = match &configuration.daemon_endpoint {
        Some(endpoint) => Events::start(endpoint.clone(), &configuration.state_directory),
        None => Events::default(),
    };
    let hooks = Hooks::new(configuration.daemon_endpoint.clone());
    let raw_stream = RawStream::with_instance(instance_id.clone());
    let (recorder_feed, recorder_runtime) = match configuration.recorder_feed {
        Some(cfg) => RecorderFeed::start(
            &configuration.state_directory,
            cfg,
            instance_id.clone(),
            raw_stream.clone(),
        )?,
        None => (RecorderFeed::disabled(), RecorderFeedRuntime::disabled()),
    };
    let model = ModelService::with_hooks_and_recorder(
        state.clone(),
        events.clone(),
        raw_stream.clone(),
        hooks,
        recorder_feed,
    )?;
    let identity = Identity {
        grant_id: configuration.grant_id,
        manifest_digest: configuration.manifest_digest,
        instance_id: instance_id.clone(),
    };
    let control = ControlService::with_stream(
        configuration.key,
        identity,
        state.clone(),
        Limits::default(),
        raw_stream.clone(),
    );

    let signal = stop_signal();
    let stdin_handles = start_parent_stdin_watcher(defer_model, watch_eof);
    let (stop, stopping) = watch::channel(false);
    let (running, mut ended) = mpsc::channel(1);
    tokio::spawn(serve_control(control_listener, control, CONTROL_HEAD_TIMEOUT, stopping.clone(), running.clone()));

    let mut model_error_rx: Option<tokio::sync::oneshot::Receiver<()>> = None;
    if defer_model {
        let (err_tx, err_rx) = tokio::sync::oneshot::channel();
        model_error_rx = Some(err_rx);
        let open_rx = stdin_handles.open_model_rx;
        let model_port = configuration.model_port;
        let model_for_open = Arc::clone(&model);
        let stopping_for_open = stopping.clone();
        let running_for_open = running.clone();
        tokio::spawn(async move {
            let Some(rx) = open_rx else { return };
            if rx.await.is_err() {
                return;
            }
            if *stopping_for_open.borrow() {
                return;
            }
            match listen(model_port).await {
                Ok(model_listener) => {
                    spawn_model_listener(model_listener, model_for_open, stopping_for_open, running_for_open);
                    println!("{}", serde_json::json!({"status": "model_ready"}));
                }
                Err(_) => {
                    println!("{}", serde_json::json!({"status": "model_error", "code": "proxy_unavailable"}));
                    // Receiver may already be dropped during shutdown.
                    let _ = err_tx.send(());
                }
            }
        });
        println!("{}", serde_json::json!({
            "pluginInterface": 1,
            "instanceId": instance_id,
            "status": "ready",
            "modelDeferred": true,
        }));
    } else {
        let model_listener = listen(configuration.model_port).await?;
        spawn_model_listener(model_listener, Arc::clone(&model), stopping.clone(), running.clone());
        println!("{}", serde_json::json!({"pluginInterface": 1, "instanceId": instance_id, "status": "ready"}));
    }

    let mut model_bind_failed = false;
    tokio::select! {
        () = signal => {},
        () = wait_optional(stdin_handles.eof_rx) => {},
        () = wait_oneshot_ok(model_error_rx) => { model_bind_failed = true; },
    }
    // Ending the routes first ends every request that still runs.
    model.close();
    state.close();
    raw_stream.close();
    stop.send_replace(true);
    // Whoever has not finished by then is cut off with the process.
    let _ = tokio::time::timeout(STOP_TIMEOUT, ended.recv()).await;
    recorder_runtime.close(EVENT_TIMEOUT).await;
    events.close(EVENT_TIMEOUT).await;
    if model_bind_failed {
        return Err(UNAVAILABLE);
    }
    Ok(())
}
