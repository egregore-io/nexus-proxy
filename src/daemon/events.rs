//! What the proxy has seen, on its way to the daemon. Sending never delays a
//! model request. An event is on disk before anything else happens to it, and
//! stays there until the daemon has said that it has this very event. So it may
//! arrive twice after a crash. It is given up only when the daemon refuses it
//! for good or when too much is waiting, and that is written down. Live text is
//! the exception: it is worthless later and never written.

use serde_json::{Value, json};
use std::collections::VecDeque;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use tokio::sync::Notify;

use super::{CallError, METHOD_UNKNOWN, call, operator};
use crate::log::{self, diagnostic};

/// With more waiting than this, usage and statistics are given up.
const MAX_WAITING: usize = 512;
/// What tells that a message arrived, or why not, waits up to here. A daemon
/// that is away for that long has bigger losses.
const MAX_WAITING_DELIVERIES: usize = 4_096;
const MAX_PREVIEWS: usize = 32;
const MAX_JOINED_PREVIEW_BYTES: usize = 48 * 1024;
const PREVIEW_LIMIT: Duration = Duration::from_millis(1_500);
/// Long, because an event that is given up too early arrives twice.
const ANSWER_LIMIT: Duration = Duration::from_secs(15);
const INVALID_PARAMS: i64 = -32_602;
/// An event the daemon keeps failing on must not hold up all later ones.
const MAX_REFUSALS: u32 = 8;
const NOT_ACCEPTED: CallError = CallError::Unusable("the daemon has not accepted the event");
const FIRST_RETRY: Duration = Duration::from_millis(250);
const LAST_RETRY: Duration = Duration::from_secs(5);

/// Sent in this order. `Preview` is never written to disk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Lane {
    Recording,
    Delivery,
    Analytics,
    Preview,
}

const LANES: [(Lane, &str); 4] = [
    (Lane::Recording, "recording"),
    (Lane::Delivery, "delivery"),
    (Lane::Analytics, "analytics"),
    (Lane::Preview, "preview"),
];

impl Lane {
    fn named(name: &str) -> Option<Self> {
        LANES.iter().find(|(_, known)| *known == name).map(|(lane, _)| *lane)
    }

    fn name(self) -> &'static str {
        LANES[self as usize].1
    }

    fn of(event: &Value) -> Self {
        if let Some(lane) = event["lane"].as_str().map(str::trim).and_then(Self::named) {
            return lane;
        }
        match event["kind"].as_str().unwrap_or_default() {
            "text_preview" | "text_preview_clear" => Self::Preview,
            "input_seen" | "proxy_error" | "rate_limit_wait" => Self::Delivery,
            kind if kind == "recording" || kind.starts_with("pact_") => Self::Recording,
            _ => Self::Analytics,
        }
    }
}

struct Waiting {
    /// Tells an event from an equal one, when it left the queue meanwhile.
    serial: u64,
    /// How often the daemon has said no to this one.
    refusals: u32,
    event: Value,
}

/// The queue itself, without any sending.
struct Queue {
    lanes: [VecDeque<Waiting>; 4],
    next_serial: u64,
    /// Counts the changes that belong on disk.
    revision: u64,
    maximum: usize,
    maximum_deliveries: usize,
}

impl Default for Queue {
    fn default() -> Self {
        Self { lanes: Default::default(), next_serial: 0, revision: 0, maximum: MAX_WAITING, maximum_deliveries: MAX_WAITING_DELIVERIES }
    }
}

impl Queue {
    fn lane(&mut self, lane: Lane) -> &mut VecDeque<Waiting> {
        &mut self.lanes[lane as usize]
    }

    fn durable(&self) -> usize {
        self.lanes[..3].iter().map(VecDeque::len).sum()
    }

    fn append(&mut self, lane: Lane, event: Value) {
        self.next_serial += 1;
        let serial = self.next_serial;
        self.lane(lane).push_back(Waiting { serial, refusals: 0, event });
    }

    /// Returns the event that is given up for this one, or this one itself. The
    /// least important goes first; a recording never does.
    fn push(&mut self, event: Value) -> Option<(Lane, Value)> {
        let lane = Lane::of(&event);
        if lane == Lane::Preview {
            self.push_preview(event);
            return None;
        }
        let lost = if self.durable() < self.maximum {
            None
        } else if lane == Lane::Analytics {
            return Some((lane, event));
        } else if let Some(oldest) = self.lane(Lane::Analytics).pop_front() {
            Some((Lane::Analytics, oldest.event))
        } else if lane == Lane::Delivery && self.lane(lane).len() >= self.maximum_deliveries {
            self.lane(lane).pop_front().map(|oldest| (lane, oldest.event))
        } else {
            None
        };
        self.append(lane, event);
        self.revision += 1;
        lost
    }

    /// Text that has not left yet is joined, so a slow daemon gets fewer,
    /// larger pieces instead of losing some.
    fn push_preview(&mut self, event: Value) {
        let previews = self.lane(Lane::Preview);
        let earlier = previews.iter_mut().rev().map(|waiting| &mut waiting.event).find(|earlier| {
            earlier["sessionId"] == event["sessionId"] && earlier["previewId"] == event["previewId"]
        });
        if event["kind"] == "text_preview"
            && let Some(earlier) = earlier
            && earlier["kind"] == "text_preview"
            && earlier["done"] != true
        {
            let (before, more) = (earlier["delta"].as_str().unwrap_or(""), event["delta"].as_str().unwrap_or(""));
            if before.len() + more.len() <= MAX_JOINED_PREVIEW_BYTES {
                earlier["delta"] = [before, more].concat().into();
                for name in ["seq", "done", "ts"] {
                    earlier[name] = event[name].clone();
                }
                return;
            }
        }
        if previews.len() >= MAX_PREVIEWS {
            // The end of a preview matters more than one of its pieces.
            let piece = previews.iter().position(|waiting| waiting.event["kind"] == "text_preview").unwrap_or(0);
            previews.remove(piece);
        }
        self.append(Lane::Preview, event);
    }

    /// The next event. A preview leaves the queue at once, so that new text is
    /// never joined to one that is already on its way.
    fn next(&mut self) -> Option<(Lane, u64, Value)> {
        for (lane, _) in LANES {
            if let Some(first) = self.lane(lane).front() {
                let next = (lane, first.serial, first.event.clone());
                if lane == Lane::Preview {
                    self.lane(lane).pop_front();
                }
                return Some(next);
            }
        }
        None
    }

    fn sent(&mut self, lane: Lane, serial: u64) {
        // It may have been pushed out while it was on its way.
        if self.lane(lane).front().is_some_and(|first| first.serial == serial) {
            self.lane(lane).pop_front();
            self.revision += 1;
        }
    }

    /// Count a no of the daemon for the event it was about. `None` when that one
    /// has been given up meanwhile.
    fn refused(&mut self, lane: Lane, serial: u64) -> Option<u32> {
        let first = self.lane(lane).front_mut().filter(|first| first.serial == serial)?;
        first.refusals += 1;
        Some(first.refusals)
    }

    fn file_text(&self) -> String {
        let mut text = String::new();
        for (lane, name) in &LANES[..3] {
            for waiting in &self.lanes[*lane as usize] {
                text += &format!("{}\n", json!({"lane": name, "event": waiting.event}));
            }
        }
        text
    }

    fn restore(&mut self, text: &str) -> Result<(), serde_json::Error> {
        for line in text.lines().filter(|line| !line.is_empty()) {
            let mut saved: Value = serde_json::from_str(line)?;
            let lane = saved["lane"].as_str().and_then(Lane::named).filter(|lane| *lane != Lane::Preview);
            if let Some(lane) = lane
                && saved["event"].is_object()
            {
                self.append(lane, saved["event"].take());
            }
        }
        Ok(())
    }
}

fn write_private(file: &Path, text: &str) -> std::io::Result<()> {
    let mut temporary = file.as_os_str().to_owned();
    temporary.push(".tmp");
    let temporary_path = Path::new(&temporary);
    let mut handle = {
        #[cfg(unix)]
        {
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create(true).truncate(true);
            std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
            options.open(temporary_path)?
        }
        #[cfg(windows)]
        {
            crate::private_files::open_private_write(temporary_path)?
        }
    };
    let written = handle.write_all(text.as_bytes()).and_then(|()| handle.sync_all());
    drop(handle);
    if let Err(error) = written {
        // Best-effort cleanup of the half-written temp file before returning the write error.
        let _ = std::fs::remove_file(temporary_path);
        return Err(error);
    }
    #[cfg(unix)]
    let replaced = std::fs::rename(temporary_path, file);
    #[cfg(windows)]
    let replaced = crate::private_files::replace_file(temporary_path, file);
    if let Err(error) = replaced {
        // Best-effort cleanup of the temp file before returning the replace error.
        let _ = std::fs::remove_file(temporary_path);
        return Err(error);
    }
    Ok(())
}

struct Shared {
    queue: Mutex<Queue>,
    changed: Notify,
    /// Nothing is left to send.
    empty: Notify,
    /// Do not wait any longer before the next try.
    hurry: Notify,
    file: PathBuf,
    /// The revision on disk. Held while writing, so that an older text never
    /// replaces a newer one.
    saved: Mutex<u64>,
}

/// An event the daemon will not get. One line for each, never fewer.
fn write_down_loss(lane: Lane, event: &Value, reason: &str, detail: Option<CallError>) {
    log::record(json!({
        "event": "proxy.event.lost", "reason": reason, "lane": lane.name(), "kind": event["kind"],
        "agent_id": event["agentId"], "session_id": event["sessionId"], "trace_id": event["traceId"],
        "client_message_id": event["clientMessageId"], "detail": detail.map(|error| error.to_string()), "outcome": "error",
    }));
}

/// Hands events over. Without a daemon it takes them and does nothing.
#[derive(Clone, Default)]
pub struct Events {
    shared: Option<Arc<Shared>>,
    /// Every event as it was handed over, for tests.
    #[cfg(test)]
    pub emitted: Arc<Mutex<Vec<Value>>>,
}

impl Shared {
    fn queue(&self) -> MutexGuard<'_, Queue> {
        self.queue.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Bring the file up to date. After a failure it counts as behind, and the
    /// next event, the next try to send or the stop writes it.
    fn save(&self) {
        let mut saved = self.saved.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let (text, revision, waiting) = {
            let queue = self.queue();
            if queue.revision == *saved {
                return;
            }
            (queue.file_text(), queue.revision, queue.durable())
        };
        match write_private(&self.file, &text) {
            Ok(()) => *saved = revision,
            Err(error) => {
                let data = json!({"queue_path": self.file.to_string_lossy(), "pending": waiting});
                diagnostic("proxy.queue.persist_error", "failed to persist proxy event queue", &error.to_string(), data);
            }
        }
    }

    /// The daemon has the event, or will never take it.
    fn done(&self, lane: Lane, serial: u64) {
        self.queue().sent(lane, serial);
        self.save();
    }
}

impl Events {
    pub fn start(endpoint_file: PathBuf, state_directory: &Path) -> Self {
        let file = state_directory.join("daemon-events.queue.jsonl");
        let mut queue = Queue::default();
        let restored = match std::fs::read_to_string(&file) {
            Ok(text) => queue.restore(&text).map_err(|error| error.to_string()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error.to_string()),
        };
        if let Err(error) = restored {
            let data = json!({"queue_path": file.to_string_lossy()});
            diagnostic("proxy.queue.restore_error", "failed to restore proxy event queue", &error, data);
        }
        let shared = Arc::new(Shared {
            queue: Mutex::new(queue),
            changed: Notify::new(),
            empty: Notify::new(),
            hurry: Notify::new(),
            file,
            saved: Mutex::new(0),
        });
        tokio::spawn(send_all(Arc::clone(&shared), endpoint_file));
        Self {
            shared: Some(shared),
            #[cfg(test)]
            emitted: Arc::default(),
        }
    }

    pub fn emit(&self, event: Value) {
        #[cfg(test)]
        self.emitted.lock().unwrap().push(event.clone());
        if let Some(shared) = &self.shared {
            let lost = shared.queue().push(event);
            // The caller watches a request or refuses one; none that is on its
            // way waits for the disk.
            shared.save();
            if let Some((lane, lost)) = lost {
                write_down_loss(lane, &lost, "queue_full", None);
            }
            shared.changed.notify_one();
        }
    }

    /// Send what is waiting if that is quick. The rest is kept for the next start.
    pub async fn close(&self, limit: Duration) {
        let Some(shared) = &self.shared else { return };
        shared.hurry.notify_one();
        let sent = async {
            loop {
                let empty = shared.empty.notified();
                if shared.queue().durable() == 0 {
                    return;
                }
                empty.await;
            }
        };
        // What did not leave in time is on disk.
        let _ = tokio::time::timeout(limit, sent).await;
        shared.save();
    }
}

fn plugin_token_from_env() -> Option<String> {
    std::env::var("NEXUS_PLUGIN_DB_TOKEN")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

fn with_plugin_token(mut event: Value, token: Option<&str>) -> Value {
    if let (Some(tok), Some(obj)) = (token.filter(|s| !s.is_empty()), event.as_object_mut()) {
        obj.insert("pluginToken".to_string(), Value::String(tok.to_string()));
    }
    event
}

async fn send_all(shared: Arc<Shared>, endpoint_file: PathBuf) {
    let mut retry = FIRST_RETRY;
    let plugin_token = plugin_token_from_env();
    loop {
        // Only behind when writing has failed before.
        shared.save();
        let next = shared.queue().next();
        let Some((lane, serial, event)) = next else {
            shared.empty.notify_waiters();
            shared.changed.notified().await;
            continue;
        };
        let trace_id = event["traceId"].as_str().filter(|id| id.starts_with("tr_"));
        let request_id = match trace_id {
            Some(trace_id) => format!("{trace_id}:proxy_{serial}"),
            None => format!("proxy_ev_{serial}"),
        };
        let limit = if lane == Lane::Preview { PREVIEW_LIMIT } else { ANSWER_LIMIT };
        let params = with_plugin_token(event.clone(), plugin_token.as_deref());
        let error = match call(&endpoint_file, request_id, operator(), "proxy.event", params, limit).await {
            // Late live text is of no use to anyone.
            _ if lane == Lane::Preview => continue,
            Ok(answer) if answer["accepted"] == true => {
                shared.done(lane, serial);
                retry = FIRST_RETRY;
                continue;
            }
            Ok(_) => NOT_ACCEPTED,
            Err(error) => error,
        };
        if matches!(error, CallError::Refused(_) | CallError::TimedOutBehind) || error == NOT_ACCEPTED {
            let Some(refusals) = shared.queue().refused(lane, serial) else { continue };
            if refusals >= MAX_REFUSALS || matches!(error, CallError::Refused(INVALID_PARAMS | METHOD_UNKNOWN)) {
                write_down_loss(lane, &event, "refused", Some(error));
                shared.done(lane, serial);
                retry = FIRST_RETRY;
                continue;
            }
        }
        let data = json!({
            "lane": lane.name(), "kind": event["kind"], "trace_id": event["traceId"],
            "client_message_id": event["clientMessageId"], "retry_ms": retry.as_millis() as u64,
            "pending": shared.queue().durable(),
        });
        let summary = "failed to forward proxy event to daemon IPC";
        diagnostic("delivery.proxy.ipc_error", summary, &error.to_string(), data);
        tokio::select! {
            () = tokio::time::sleep(retry) => {}
            () = shared.hurry.notified() => {}
        }
        retry = (retry * 2).min(LAST_RETRY);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn order(queue: &mut Queue) -> Vec<String> {
        let mut out = Vec::new();
        while let Some((lane, serial, event)) = queue.next() {
            queue.sent(lane, serial);
            out.push(event["id"].as_str().or(event["delta"].as_str()).unwrap().to_owned());
        }
        out
    }

    fn full(maximum: usize) -> Queue {
        Queue { maximum, ..Queue::default() }
    }

    fn note(id: &str) -> Value {
        json!({"kind": "git_attribution", "lane": "analytics", "sessionId": "s_1", "id": id})
    }

    fn recording(id: &str) -> Value {
        json!({"kind": "pact_record", "lane": "recording", "sessionId": "s_1", "id": id})
    }

    /// priority queue drains recording > delivery > analytics, sheds low lanes
    /// under backpressure, and survives daemon restart
    #[test]
    fn a_full_queue_drops_the_least_important_and_survives_a_restart() {
        let mut queue = full(3);
        queue.push(note("an_1"));
        queue.push(note("an_2"));
        queue.push(json!({"kind": "input_seen", "sessionId": "s_1", "id": "del_1"}));
        queue.push(recording("rec_1"));
        queue.push(note("an_3"));
        let lengths: Vec<usize> = queue.lanes.iter().map(VecDeque::len).collect();
        assert_eq!(lengths, [1, 1, 1, 0]);
        let mut restored = full(3);
        restored.restore(&queue.file_text()).unwrap();
        assert_eq!(order(&mut restored), ["rec_1", "del_1", "an_2"]);
        assert!(Queue::default().restore("not json\n").is_err());
    }

    #[test]
    fn deliveries_outlast_usage_and_every_loss_is_named() {
        let mut queue = Queue { maximum: 2, maximum_deliveries: 3, ..Queue::default() };
        let delivery = |id: &str| json!({"kind": "input_seen", "id": id});
        let mut lost = Vec::new();
        for event in [note("u_1"), delivery("d_1"), note("u_2"), delivery("d_2"), delivery("d_3"), recording("r_1"), delivery("d_4")] {
            lost.extend(queue.push(event).map(|(lane, event)| (lane, event["id"].as_str().unwrap().to_owned())));
        }
        let expected = [(Lane::Analytics, "u_2"), (Lane::Analytics, "u_1"), (Lane::Delivery, "d_1")];
        assert_eq!(lost, expected.map(|(lane, id)| (lane, id.to_owned())));
        assert_eq!(order(&mut queue), ["r_1", "d_2", "d_3", "d_4"]);
    }

    /// concurrent backpressure eviction of an in-flight head does not
    /// drop the next unsent item
    #[test]
    fn dropping_the_event_on_its_way_does_not_drop_the_next_one() {
        let mut queue = full(2);
        queue.push(note("an_1"));
        let (lane, serial, on_its_way) = queue.next().unwrap();
        assert_eq!(on_its_way["id"], "an_1");
        queue.push(note("an_2"));
        queue.push(recording("rec_1"));
        queue.sent(lane, serial);
        assert_eq!(order(&mut queue), ["rec_1", "an_2"]);
    }

    fn piece(id: &str, seq: u64, offset: usize, delta: &str, done: bool) -> Value {
        json!({"kind": "text_preview", "lane": "preview", "sessionId": "s_1", "previewId": id, "seq": seq,
               "offset": offset, "delta": delta, "done": done})
    }

    /// daemon-events preview lane is memory-only, coalesced, lowest priority.
    /// That it drops on an IPC error is in `send_all`.
    #[test]
    fn live_text_is_joined_stays_off_the_disk_and_goes_last() {
        let mut queue = Queue::default();
        queue.push(piece("msg_1", 0, 0, "Hel", false));
        queue.push(piece("msg_1", 1, 3, "lo", false));
        queue.push(json!({"kind": "input_seen", "lane": "delivery", "sessionId": "s_1", "id": "input_seen"}));
        queue.push(json!({"kind": "pact_recorded", "lane": "recording", "sessionId": "s_1", "id": "pact_recorded"}));
        assert_eq!(queue.lane(Lane::Preview).len(), 1);
        let saved = queue.file_text();
        assert!(!saved.contains("text_preview") && saved.contains("pact_recorded") && saved.contains("input_seen"));
        assert_eq!(order(&mut queue), ["pact_recorded", "input_seen", "Hello"]);

        queue.push(piece("msg_2", 0, 0, "A🚀", false));
        queue.push(piece("msg_2", 1, 2, "B", true));
        let (_, _, last) = queue.next().unwrap();
        assert_eq!((&last["offset"], &last["delta"], &last["done"]), (&json!(0), &json!("A🚀B"), &json!(true)));
    }

    /// daemon-events preview coalescing does not resend in-flight delta, ...
    /// and respects 48 KiB cap
    #[test]
    fn live_text_on_its_way_is_not_sent_again() {
        let mut queue = Queue::default();
        queue.push(piece("msg_1", 0, 0, "A", false));
        assert_eq!(queue.next().unwrap().2["delta"], "A");
        queue.push(piece("msg_1", 1, 1, "B", false));
        queue.push(piece("msg_1", 2, 2, "C", false));
        let (_, _, next) = queue.next().unwrap();
        assert_eq!((&next["offset"], &next["delta"]), (&json!(1), &json!("BC")));
        assert!(queue.next().is_none());

        let big = "x".repeat(30 * 1024);
        queue.push(piece("msg_big", 0, 0, &big, false));
        queue.push(piece("msg_big", 1, 30 * 1024, &big, true));
        assert_eq!(queue.lane(Lane::Preview).len(), 2);
    }

    #[test]
    fn too_much_live_text_keeps_the_ends() {
        let mut queue = Queue::default();
        queue.push(json!({"kind": "text_preview_clear", "sessionId": "s", "previewId": "end"}));
        for index in 0..MAX_PREVIEWS {
            queue.push(piece(&format!("msg_{index}"), 0, 0, "x", false));
        }
        assert_eq!(queue.lane(Lane::Preview).len(), MAX_PREVIEWS);
        assert_eq!(queue.lane(Lane::Preview).front().unwrap().event["previewId"], "end");
    }

    /// ... and drops on IPC error: live text is neither kept nor tried again,
    /// and does not make the others wait
    #[tokio::test]
    async fn live_text_is_dropped_while_the_daemon_is_away() {
        let folder = crate::control_store::tests::Folder::new();
        let events = Events::start(folder.0.join("no-daemon.json"), &folder.0);
        let shared = Arc::clone(events.shared.as_ref().unwrap());
        let waiting = |lane: Lane| shared.queue().lane(lane).len();
        for index in 0..5 {
            events.emit(piece(&format!("msg_{index}"), 0, 0, "gone", false));
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(waiting(Lane::Preview), 0, "five failures took no waiting time");
        events.emit(recording("rec_1"));
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(waiting(Lane::Recording), 1, "a recording is kept");
        let saved = std::fs::read_to_string(folder.0.join("daemon-events.queue.jsonl")).unwrap();
        assert!(saved.contains("rec_1") && !saved.contains("gone"));
    }

    #[test]
    fn plugin_token_is_attached_only_on_wire_copy() {
        let queued = recording("rec_tok");
        let on_wire = with_plugin_token(queued.clone(), Some("nx_plg_test"));
        assert_eq!(on_wire["pluginToken"], "nx_plg_test");
        assert!(queued.get("pluginToken").is_none());

        let unchanged = with_plugin_token(queued.clone(), None);
        assert!(unchanged.get("pluginToken").is_none());
        let unchanged_empty = with_plugin_token(queued, Some(""));
        assert!(unchanged_empty.get("pluginToken").is_none());
    }
}
