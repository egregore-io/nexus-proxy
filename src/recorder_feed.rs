//! Lossless, non-blocking, disk-spooled recorder feed (`proxy.record`).
//!
//! Captures the exact provider-blind traffic at Stage 3 (outbound after all
//! `proxy.request` hooks and auth, minus logins) and Stage 4 (inbound raw model
//! response before `proxy.response` hooks mutate/hold/stop it, plus compact
//! post-hook outcome markers).
//!
//! Model forwarding only performs a non-blocking `try_send` into a bounded
//! memory queue (64 MiB / 8,192 records) so a slow, stalled, or killed recorder
//! never holds up a single byte of model traffic. A background writer appends
//! every frame sequentially to private `0600` rotating spool segments under
//! `<stateDirectory>/recorder-spool/` and notifies the connected recorder over
//! a dedicated private Unix socket or Windows owner-only named pipe. Segments
//! are unlinked only after the recorder sends a durable `{ "ack": spoolSeq }`.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use hyper::HeaderMap;
use serde_json::{Value, json};
use std::collections::BTreeMap;
#[cfg(unix)]
use std::fs::OpenOptions;
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Notify, mpsc, watch};

use crate::clock::wall_ms;
use crate::hooks::HookChange;
use crate::log;
#[cfg(unix)]
use crate::private_files::check_private_directory;
use crate::refusal::{Outcome, UNAVAILABLE};
use crate::stream::RawStream;

pub const DEFAULT_MAX_SPOOL_BYTES: u64 = 512 * 1024 * 1024;
pub const MIN_SPOOL_BYTES: u64 = 64 * 1024;
pub const MAX_SPOOL_BYTES: u64 = 4 * 1024 * 1024 * 1024;
const DEFAULT_LOW_DISK_WARN_BYTES: u64 = 256 * 1024 * 1024;
const SEGMENT_ROTATE_BYTES: u64 = 8 * 1024 * 1024;
const SEGMENT_ROTATE_RECORDS: u64 = 4_096;
const QUEUE_MAX_RECORDS: usize = 8_192;
const QUEUE_MAX_BYTES: usize = 64 * 1024 * 1024;
const MAX_WIRE_FRAME_BYTES: usize = 32 * 1024 * 1024;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const PROTOCOL_VERSION: u64 = 1;

/// Configuration for the dedicated recorder feed endpoint.
#[derive(Clone, Debug)]
pub struct RecorderFeedConfig {
    pub transport: RecorderTransport,
    pub address: String,
    pub token: String,
    pub max_spool_bytes: u64,
    pub low_disk_warn_bytes: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecorderTransport {
    Unix,
    Pipe,
}

impl RecorderFeedConfig {
    pub fn effective_max_spool_bytes(configured: Option<u64>) -> u64 {
        let from_env = std::env::var("NEXUS_PROXY_RECORDER_SPOOL_MAX_BYTES")
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok());
        from_env
            .or(configured)
            .unwrap_or(DEFAULT_MAX_SPOOL_BYTES)
            .clamp(MIN_SPOOL_BYTES, MAX_SPOOL_BYTES)
    }

    pub fn effective_low_disk_warn_bytes() -> u64 {
        std::env::var("NEXUS_PROXY_RECORDER_LOW_DISK_BYTES")
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(DEFAULT_LOW_DISK_WARN_BYTES)
    }
}

struct QueuedRecord {
    payload: Value,
    approx_bytes: usize,
}

#[derive(Clone, Debug)]
struct SegmentMeta {
    id: u64,
    path: PathBuf,
    first_seq: u64,
    last_seq: u64,
    record_count: u64,
    byte_len: u64,
}

struct SpoolIndex {
    spool_dir: PathBuf,
    segments: BTreeMap<u64, SegmentMeta>,
    active_id: u64,
    next_seq: u64,
    acked_seq: u64,
    total_bytes: u64,
    oldest_available_seq: u64,
    max_spool_bytes: u64,
    low_disk_warn_bytes: u64,
    warned_half: bool,
    warned_low_disk: bool,
}

impl SpoolIndex {
    fn open(spool_dir: PathBuf, max_spool_bytes: u64, low_disk_warn_bytes: u64) -> io::Result<Self> {
        ensure_private_dir(&spool_dir)?;
        let acked_seq = read_ack_file(&spool_dir)?;
        let mut segments = BTreeMap::new();
        let mut total_bytes = 0u64;
        let mut max_seq = acked_seq;
        let mut max_seg_id = 0u64;

        for entry in fs::read_dir(&spool_dir)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else { continue };
            let Some(id) = parse_segment_id(name_str) else { continue };
            let path = entry.path();
            match scan_segment(id, &path)? {
                Some(meta) => {
                    max_seq = max_seq.max(meta.last_seq);
                    max_seg_id = max_seg_id.max(id);
                    total_bytes = total_bytes.saturating_add(meta.byte_len);
                    segments.insert(id, meta);
                }
                None => {
                    // Only remove a truly 0-byte segment left by a crash before first write;
                    // preserve non-empty files and advance max_seg_id so new writes never
                    // append behind torn/invalid bytes in that segment.
                    if fs::metadata(&path)?.len() == 0 {
                        // best-effort removal of an empty leftover segment file before first write
                        let _ = fs::remove_file(&path);
                    } else {
                        max_seg_id = max_seg_id.max(id);
                    }
                }
            }
        }

        // Prune any already-acked segments left over before crash.
        let stale: Vec<u64> = segments
            .values()
            .filter(|s| s.last_seq <= acked_seq)
            .map(|s| s.id)
            .collect();
        for id in stale {
            if let Some(meta) = segments.remove(&id) {
                total_bytes = total_bytes.saturating_sub(meta.byte_len);
                // Best-effort cleanup of already-acknowledged spool segment on startup.
                let _ = fs::remove_file(&meta.path);
            }
        }

        let oldest_available_seq = segments
            .values()
            .next()
            .map(|s| s.first_seq)
            .unwrap_or(max_seq.saturating_add(1));
        let active_id = max_seg_id.saturating_add(1);

        Ok(Self {
            spool_dir,
            segments,
            active_id,
            next_seq: max_seq.saturating_add(1),
            acked_seq,
            total_bytes,
            oldest_available_seq,
            max_spool_bytes,
            low_disk_warn_bytes,
            warned_half: false,
            warned_low_disk: false,
        })
    }

    fn segment_path(&self, id: u64) -> PathBuf {
        self.spool_dir.join(format!("seg-{id:010}.bin"))
    }

    fn append(&mut self, mut payload: Value) -> io::Result<u64> {
        let seq = self.next_seq;
        if let Some(obj) = payload.as_object_mut() {
            obj.insert("spoolSeq".to_string(), seq.into());
        }
        let body = payload.to_string().into_bytes();
        // Validate frame size BEFORE any ceiling eviction or `next_seq` mutation so a rejected
        // oversized frame never evicts healthy segments or creates a silent sequence hole.
        if body.is_empty() || body.len() > MAX_WIRE_FRAME_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "recorder frame exceeds MAX_WIRE_FRAME_BYTES",
            ));
        }
        let frame_bytes = (4 + 8 + body.len()) as u64;

        // Enforce disk spool ceiling before appending; evict oldest unacked segments
        // and emit an explicit `recorder_gap` marker (never silent loss).
        if self.total_bytes.saturating_add(frame_bytes) > self.max_spool_bytes {
            let mut evicted_from: Option<u64> = None;
            let mut evicted_to: u64 = 0;
            let mut evicted_count: u64 = 0;
            while self.total_bytes.saturating_add(frame_bytes) > self.max_spool_bytes {
                let Some((&oldest_id, _)) = self.segments.iter().next() else {
                    break;
                };
                if let Some(old) = self.segments.remove(&oldest_id) {
                    if oldest_id == self.active_id {
                        self.active_id = self.active_id.saturating_add(1);
                    }
                    if evicted_from.is_none() {
                        evicted_from = Some(old.first_seq);
                    }
                    evicted_to = evicted_to.max(old.last_seq);
                    evicted_count = evicted_count.saturating_add(old.record_count);
                    self.total_bytes = self.total_bytes.saturating_sub(old.byte_len);
                    // Best-effort removal of evicted spool segment; missing file is harmless.
                    let _ = fs::remove_file(&old.path);
                }
            }
            if let Some(from_seq) = evicted_from {
                log::record(json!({
                    "event": "proxy.recorder_spool.gap",
                    "reason": "spool_ceiling",
                    "from_seq": from_seq,
                    "to_seq": evicted_to,
                    "dropped_count": evicted_count,
                    "spool_bytes": self.total_bytes,
                    "max_spool_bytes": self.max_spool_bytes,
                }));
                let gap_seq = self.next_seq;
                let gap_val = json!({
                    "spoolSeq": gap_seq,
                    "kind": "recorder_gap",
                    "reason": "spool_ceiling",
                    "fromSeq": from_seq,
                    "toSeq": evicted_to,
                    "droppedCount": evicted_count,
                    "ts": wall_ms(),
                });
                if self
                    .write_frame_raw(gap_seq, &gap_val.to_string().into_bytes())
                    .is_ok()
                {
                    self.next_seq = self.next_seq.saturating_add(1);
                }
                // Re-stamp the incoming record with the new next_seq after the gap marker.
                let new_seq = self.next_seq;
                if let Some(obj) = payload.as_object_mut() {
                    obj.insert("spoolSeq".to_string(), new_seq.into());
                }
                let new_body = payload.to_string().into_bytes();
                self.write_frame_raw(new_seq, &new_body)?;
                self.next_seq = self.next_seq.saturating_add(1);
                self.refresh_oldest();
                self.check_warnings();
                return Ok(new_seq);
            }
        }

        self.write_frame_raw(seq, &body)?;
        self.next_seq = self.next_seq.saturating_add(1);
        self.refresh_oldest();
        self.check_warnings();
        Ok(seq)
    }

    fn write_frame_raw(&mut self, seq: u64, body: &[u8]) -> io::Result<()> {
        self.write_frame_raw_with(seq, body, |file, len_bytes, seq_bytes, payload| {
            file.write_all(&len_bytes)?;
            file.write_all(&seq_bytes)?;
            file.write_all(payload)?;
            file.flush()
        })
    }

    fn write_frame_raw_with<F>(&mut self, seq: u64, body: &[u8], write_fn: F) -> io::Result<()>
    where
        F: FnOnce(&mut File, [u8; 4], [u8; 8], &[u8]) -> io::Result<()>,
    {
        if body.is_empty() || body.len() > MAX_WIRE_FRAME_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "recorder frame exceeds MAX_WIRE_FRAME_BYTES",
            ));
        }
        let rotate_bytes = SEGMENT_ROTATE_BYTES.min((self.max_spool_bytes / 4).max(256));
        let should_rotate = self.segments.get(&self.active_id).is_some_and(|seg| {
            seg.byte_len >= rotate_bytes || seg.record_count >= SEGMENT_ROTATE_RECORDS
        });
        if should_rotate {
            self.active_id = self.active_id.saturating_add(1);
        }
        let path = self.segment_path(self.active_id);
        let mut file = open_private_append(&path)?;
        let pre_len = file.metadata()?.len();
        let len_u32 = u32::try_from(body.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "recorder frame exceeds u32"))?;
        if let Err(err) = write_fn(&mut file, len_u32.to_be_bytes(), seq.to_be_bytes(), body) {
            // Roll back partial bytes and retire this segment so no subsequent frame
            // (including an immediate recorder_gap) can ever append behind torn bytes
            // in the same process.
            let _ = file.set_len(pre_len);
            self.active_id = self.active_id.saturating_add(1);
            return Err(err);
        }
        let added = (4 + 8 + body.len()) as u64;
        self.total_bytes = self.total_bytes.saturating_add(added);
        self.segments
            .entry(self.active_id)
            .and_modify(|seg| {
                seg.last_seq = seq;
                seg.record_count = seg.record_count.saturating_add(1);
                seg.byte_len = seg.byte_len.saturating_add(added);
            })
            .or_insert_with(|| SegmentMeta {
                id: self.active_id,
                path,
                first_seq: seq,
                last_seq: seq,
                record_count: 1,
                byte_len: added,
            });
        Ok(())
    }

    fn acknowledge(&mut self, ack_seq: u64) -> io::Result<()> {
        let max_valid_seq = self.next_seq.saturating_sub(1);
        let ack_seq = ack_seq.min(max_valid_seq);
        if ack_seq <= self.acked_seq {
            return Ok(());
        }
        // Persist checkpoint FIRST; never advance acked_seq or unlink segments if this fails.
        write_ack_file(&self.spool_dir, ack_seq)?;
        self.acked_seq = ack_seq;

        // If the active segment itself is now completely acked, rotate so it can be unlinked too.
        if let Some(active) = self.segments.get(&self.active_id)
            && active.last_seq <= ack_seq
        {
            self.active_id = self.active_id.saturating_add(1);
        }

        let done_ids: Vec<u64> = self
            .segments
            .values()
            .filter(|seg| seg.id != self.active_id && seg.last_seq <= ack_seq)
            .map(|seg| seg.id)
            .collect();
        for id in done_ids {
            if let Some(meta) = self.segments.remove(&id) {
                self.total_bytes = self.total_bytes.saturating_sub(meta.byte_len);
                // Best-effort unlink of acknowledged spool segment after durable checkpoint.
                let _ = fs::remove_file(&meta.path);
            }
        }
        self.refresh_oldest();
        if self.warned_half && self.total_bytes < (self.max_spool_bytes * 2) / 5 {
            self.warned_half = false;
        }
        Ok(())
    }

    fn refresh_oldest(&mut self) {
        self.oldest_available_seq = self
            .segments
            .values()
            .next()
            .map(|s| s.first_seq)
            .unwrap_or(self.next_seq);
    }

    fn check_warnings(&mut self) {
        let half = self.max_spool_bytes / 2;
        if !self.warned_half && self.total_bytes >= half {
            self.warned_half = true;
            log::record(json!({
                "event": "proxy.recorder_spool.warn_half_ceiling",
                "spool_bytes": self.total_bytes,
                "max_spool_bytes": self.max_spool_bytes,
            }));
        }
        if let Some(avail) = available_disk_bytes(&self.spool_dir) {
            if !self.warned_low_disk && avail < self.low_disk_warn_bytes {
                self.warned_low_disk = true;
                log::record(json!({
                    "event": "proxy.recorder_spool.warn_low_disk",
                    "available_bytes": avail,
                    "low_disk_warn_bytes": self.low_disk_warn_bytes,
                }));
            } else if self.warned_low_disk && avail >= self.low_disk_warn_bytes.saturating_mul(2) {
                self.warned_low_disk = false;
            }
        }
    }

    fn snapshot_segments_after(&self, after_seq: u64) -> Vec<SegmentMeta> {
        self.segments
            .values()
            .filter(|seg| seg.last_seq > after_seq)
            .cloned()
            .collect()
    }
}

fn parse_segment_id(name: &str) -> Option<u64> {
    let rest = name.strip_prefix("seg-")?.strip_suffix(".bin")?;
    if rest.is_empty() || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    rest.parse().ok()
}

fn scan_segment(id: u64, path: &Path) -> io::Result<Option<SegmentMeta>> {
    let mut file = File::open(path)?;
    let mut first_seq: Option<u64> = None;
    let mut last_seq = 0u64;
    let mut count = 0u64;
    let mut valid_len = 0u64;
    let mut hdr = [0u8; 12];
    loop {
        match file.read_exact(&mut hdr) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(e),
        }
        let body_len = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
        let seq = u64::from_be_bytes([
            hdr[4], hdr[5], hdr[6], hdr[7], hdr[8], hdr[9], hdr[10], hdr[11],
        ]);
        if body_len == 0 || body_len > MAX_WIRE_FRAME_BYTES {
            break;
        }
        let mut body = vec![0u8; body_len];
        match file.read_exact(&mut body) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(e),
        }
        if first_seq.is_none() {
            first_seq = Some(seq);
        }
        last_seq = seq;
        count = count.saturating_add(1);
        valid_len = valid_len.saturating_add((12 + body_len) as u64);
    }
    Ok(first_seq.map(|first| SegmentMeta {
        id,
        path: path.to_path_buf(),
        first_seq: first,
        last_seq,
        record_count: count,
        byte_len: valid_len,
    }))
}

type SegmentRecords = (Vec<(u64, Vec<u8>)>, u64);

fn read_segment_records_after(
    path: &Path,
    after_seq: u64,
    start_offset: u64,
) -> io::Result<SegmentRecords> {
    let mut file = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok((Vec::new(), start_offset)),
        Err(e) => return Err(e),
    };
    if start_offset > 0 {
        file.seek(SeekFrom::Start(start_offset))?;
    }
    let mut offset = start_offset;
    let mut out = Vec::new();
    let mut hdr = [0u8; 12];
    loop {
        match file.read_exact(&mut hdr) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(e),
        }
        let body_len = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
        let seq = u64::from_be_bytes([
            hdr[4], hdr[5], hdr[6], hdr[7], hdr[8], hdr[9], hdr[10], hdr[11],
        ]);
        if body_len == 0 || body_len > MAX_WIRE_FRAME_BYTES {
            break;
        }
        if seq <= after_seq {
            // Skip already-delivered records without allocating their body.
            if file.seek(SeekFrom::Current(body_len as i64)).is_err() {
                break;
            }
            offset = offset.saturating_add((12 + body_len) as u64);
            continue;
        }
        let mut body = vec![0u8; body_len];
        match file.read_exact(&mut body) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(e),
        }
        offset = offset.saturating_add((12 + body_len) as u64);
        out.push((seq, body));
    }
    Ok((out, offset))
}

fn read_ack_file(spool_dir: &Path) -> io::Result<u64> {
    let path = spool_dir.join("ack.json");
    let bytes = match fs::read(&path) {
        Ok(b) => b,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(e),
    };
    let val: Value = serde_json::from_slice(&bytes)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("invalid ack.json: {e}")))?;
    val["ackedSeq"].as_u64().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidData, "invalid ack.json: missing ackedSeq")
    })
}

fn write_ack_file(spool_dir: &Path, acked_seq: u64) -> io::Result<()> {
    let tmp = spool_dir.join(format!("ack.json.tmp-{}", std::process::id()));
    let dst = spool_dir.join("ack.json");
    let payload = json!({ "ackedSeq": acked_seq }).to_string();
    let write_res = (|| -> io::Result<()> {
        let mut f = open_private_truncate(&tmp)?;
        f.write_all(payload.as_bytes())?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        // best-effort cleanup of the failed temp file before returning the original write error
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    let rename_res = {
        #[cfg(windows)]
        {
            crate::private_files::replace_file(&tmp, &dst)
        }
        #[cfg(not(windows))]
        {
            fs::rename(&tmp, &dst)
        }
    };
    if let Err(err) = rename_res {
        // best-effort cleanup of the unrenamed temp file before returning the original rename error
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    #[cfg(unix)]
    {
        File::open(spool_dir)?.sync_all()?;
    }
    Ok(())
}

fn ensure_private_dir(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::create_dir_all(path)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
        Ok(())
    }
    #[cfg(windows)]
    {
        crate::private_files::create_private_dir_all(path)
    }
}

fn open_private_append(path: &Path) -> io::Result<File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
    }
    #[cfg(windows)]
    {
        crate::private_files::open_private_append(path)
    }
}

fn open_private_truncate(path: &Path) -> io::Result<File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
    }
    #[cfg(windows)]
    {
        crate::private_files::open_private_write(path)
    }
}

#[cfg(unix)]
#[allow(clippy::useless_conversion)]
fn available_disk_bytes(path: &Path) -> Option<u64> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let c_path = CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) };
    if rc != 0 {
        return None;
    }
    // Use `#[allow(clippy::unnecessary_cast)]` so both 64-bit Linux and 32-bit `fsblkcnt_t` macOS compile cleanly.
    #[allow(clippy::unnecessary_cast)]
    Some((stat.f_bavail as u64).saturating_mul(stat.f_frsize as u64))
}

#[cfg(windows)]
fn available_disk_bytes(path: &Path) -> Option<u64> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut free_avail = 0u64;
    let ok = unsafe {
        GetDiskFreeSpaceExW(
            wide.as_ptr(),
            &mut free_avail,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    (ok != 0).then_some(free_avail)
}

fn constant_time_eq(a: &str, b: &str) -> bool {
    let (ab, bb) = (a.as_bytes(), b.as_bytes());
    if ab.is_empty() || ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

struct FeedInner {
    tx: mpsc::Sender<QueuedRecord>,
    queued_bytes: Arc<AtomicUsize>,
    dropped_records: Arc<AtomicU64>,
    overflow_warned: Arc<AtomicBool>,
    #[allow(dead_code)]
    spool: Arc<Mutex<SpoolIndex>>,
    #[allow(dead_code)]
    notify: Arc<Notify>,
    stream: RawStream,
}

/// Handle to the non-blocking disk-spooled recorder feed.
#[derive(Clone, Default)]
pub struct RecorderFeed(Option<Arc<FeedInner>>);

/// Running background tasks for [`RecorderFeed`]; closed cleanly on proxy shutdown.
pub struct RecorderFeedRuntime {
    stop_tx: watch::Sender<bool>,
    writer_task: Option<tokio::task::JoinHandle<()>>,
    server_task: Option<tokio::task::JoinHandle<()>>,
    socket_cleanup: Option<PathBuf>,
}

impl RecorderFeedRuntime {
    pub fn disabled() -> Self {
        let (stop_tx, _) = watch::channel(true);
        Self { stop_tx, writer_task: None, server_task: None, socket_cleanup: None }
    }

    pub async fn close(mut self, timeout: Duration) {
        self.stop_tx.send_replace(true);
        if let Some(task) = self.server_task.take() {
            // Stop accepting new connections immediately.
            task.abort();
        }
        if let Some(task) = self.writer_task.take() {
            // Allow queued records to drain to disk cleanly before exit.
            let _ = tokio::time::timeout(timeout, task).await;
        }
        if let Some(sock) = self.socket_cleanup.take() {
            // Best-effort removal of listener socket file during shutdown.
            let _ = fs::remove_file(sock);
        }
    }
}

impl RecorderFeed {
    pub fn disabled() -> Self {
        Self(None)
    }

    pub fn is_enabled(&self) -> bool {
        self.0.is_some()
    }

    /// Start the persistent disk spool writer and dedicated private socket/pipe server.
    pub fn start(
        state_dir: &Path,
        config: RecorderFeedConfig,
        instance_id: String,
        stream: RawStream,
    ) -> Outcome<(Self, RecorderFeedRuntime)> {
        let spool_dir = state_dir.join("recorder-spool");
        let index = SpoolIndex::open(spool_dir, config.max_spool_bytes, config.low_disk_warn_bytes)
            .map_err(|_| UNAVAILABLE)?;
        let spool = Arc::new(Mutex::new(index));
        let notify = Arc::new(Notify::new());
        let (tx, rx) = mpsc::channel::<QueuedRecord>(QUEUE_MAX_RECORDS);
        let queued_bytes = Arc::new(AtomicUsize::new(0));
        let dropped_records = Arc::new(AtomicU64::new(0));
        let overflow_warned = Arc::new(AtomicBool::new(false));
        let (stop_tx, stop_rx) = watch::channel(false);

        let writer_task = tokio::spawn(run_spool_writer(
            rx,
            Arc::clone(&queued_bytes),
            Arc::clone(&dropped_records),
            Arc::clone(&overflow_warned),
            Arc::clone(&spool),
            Arc::clone(&notify),
            stop_rx.clone(),
        ));

        let (server_task, socket_cleanup) = start_feed_server(
            config,
            instance_id,
            Arc::clone(&spool),
            Arc::clone(&notify),
            stop_rx,
        )?;

        let feed = Self(Some(Arc::new(FeedInner {
            tx,
            queued_bytes,
            dropped_records,
            overflow_warned,
            spool,
            notify,
            stream,
        })));
        let runtime = RecorderFeedRuntime {
            stop_tx,
            writer_task: Some(writer_task),
            server_task: Some(server_task),
            socket_cleanup,
        };
        Ok((feed, runtime))
    }

    /// Enqueue one record without ever blocking or awaiting disk or recorder I/O.
    pub fn enqueue(&self, payload: Value) {
        let Some(inner) = &self.0 else { return };
        let approx = payload.to_string().len();
        let prev = inner.queued_bytes.fetch_add(approx, Ordering::Relaxed);
        if prev.saturating_add(approx) > QUEUE_MAX_BYTES {
            inner.queued_bytes.fetch_sub(approx, Ordering::Relaxed);
            let dropped = inner.dropped_records.fetch_add(1, Ordering::Relaxed) + 1;
            if !inner.overflow_warned.swap(true, Ordering::Relaxed) {
                log::record(json!({
                    "event": "proxy.recorder_spool.queue_overflow",
                    "dropped_records": dropped,
                    "queue_max_bytes": QUEUE_MAX_BYTES,
                }));
            }
            return;
        }
        match inner.tx.try_send(QueuedRecord { payload, approx_bytes: approx }) {
            Ok(()) => {}
            Err(_) => {
                inner.queued_bytes.fetch_sub(approx, Ordering::Relaxed);
                let dropped = inner.dropped_records.fetch_add(1, Ordering::Relaxed) + 1;
                if !inner.overflow_warned.swap(true, Ordering::Relaxed) {
                    log::record(json!({
                        "event": "proxy.recorder_spool.queue_overflow",
                        "dropped_records": dropped,
                        "queue_max_records": QUEUE_MAX_RECORDS,
                    }));
                }
            }
        }
    }

    /// Snapshot of current spool counters (used by tests and diagnostics).
    #[allow(dead_code)]
    pub fn stats(&self) -> (u64, u64, u64) {
        let Some(inner) = &self.0 else { return (0, 0, 0) };
        let guard = inner.spool.lock().unwrap_or_else(|p| p.into_inner());
        (
            guard.next_seq.saturating_sub(1),
            guard.acked_seq,
            guard.total_bytes,
        )
    }

    pub fn begin_exchange(
        &self,
        exchange_id: String,
        binding_id: String,
        binding: Value,
    ) -> RecorderExchange {
        RecorderExchange {
            feed: self.clone(),
            exchange_id,
            binding_id,
            binding,
            ended: Arc::new(AtomicBool::new(false)),
        }
    }
}

async fn run_spool_writer(
    mut rx: mpsc::Receiver<QueuedRecord>,
    queued_bytes: Arc<AtomicUsize>,
    dropped_records: Arc<AtomicU64>,
    overflow_warned: Arc<AtomicBool>,
    #[allow(dead_code)]
    spool: Arc<Mutex<SpoolIndex>>,
    #[allow(dead_code)]
    notify: Arc<Notify>,
    mut stop_rx: watch::Receiver<bool>,
) {
    loop {
        let item = tokio::select! {
            biased;
            msg = rx.recv() => match msg {
                Some(rec) => rec,
                None => return,
            },
            // Shutdown signal exits after draining any already-queued records to disk.
            _ = stop_rx.changed() => {
                while let Ok(rec) = rx.try_recv() {
                    queued_bytes.fetch_sub(rec.approx_bytes, Ordering::Relaxed);
                    let mut guard = spool.lock().unwrap_or_else(|p| p.into_inner());
                    // Best-effort flush during shutdown; process is exiting.
                    let _ = guard.append(rec.payload);
                }
                notify.notify_waiters();
                return;
            }
        };
        queued_bytes.fetch_sub(item.approx_bytes, Ordering::Relaxed);

        let dropped = dropped_records.swap(0, Ordering::Relaxed);
        if dropped > 0 {
            overflow_warned.store(false, Ordering::Relaxed);
        }

        let spool_for_io = Arc::clone(&spool);
        let write_res = tokio::task::spawn_blocking(move || {
            let mut guard = spool_for_io.lock().unwrap_or_else(|p| p.into_inner());
            if dropped > 0 {
                // Best-effort gap record before appending the current record; write errors reported below.
                let _ = guard.append(json!({
                    "kind": "recorder_gap",
                    "reason": "queue_overflow",
                    "droppedCount": dropped,
                    "ts": wall_ms(),
                }));
            }
            guard.append(item.payload)
        })
        .await;

        match write_res {
            Ok(Ok(_seq)) => notify.notify_waiters(),
            Ok(Err(_)) | Err(_) => {
                // Record a gap so a rejected or failed frame write is never silently lost.
                dropped_records.fetch_add(1, Ordering::Relaxed);
                log::record(json!({
                    "event": "proxy.recorder_spool.write_error",
                }));
                let spool_for_gap = Arc::clone(&spool);
                let dropped_now = dropped_records.swap(0, Ordering::Relaxed);
                if dropped_now > 0 {
                    // Best-effort immediate gap marker; if disk is still failing, restore count.
                    let gap_res = tokio::task::spawn_blocking(move || {
                        let mut guard = spool_for_gap.lock().unwrap_or_else(|p| p.into_inner());
                        guard.append(json!({
                            "kind": "recorder_gap",
                            "reason": "write_error",
                            "droppedCount": dropped_now,
                            "ts": wall_ms(),
                        }))
                    })
                    .await;
                    if matches!(gap_res, Ok(Ok(_))) {
                        notify.notify_waiters();
                    } else {
                        dropped_records.fetch_add(dropped_now, Ordering::Relaxed);
                    }
                }
            }
        }
    }
}

#[cfg(unix)]
fn start_feed_server(
    config: RecorderFeedConfig,
    instance_id: String,
    #[allow(dead_code)]
    spool: Arc<Mutex<SpoolIndex>>,
    #[allow(dead_code)]
    notify: Arc<Notify>,
    mut stop_rx: watch::Receiver<bool>,
) -> Outcome<(tokio::task::JoinHandle<()>, Option<PathBuf>)> {
    use std::os::unix::fs::PermissionsExt;
    if config.transport != RecorderTransport::Unix {
        return Err(UNAVAILABLE);
    }
    let path = PathBuf::from(&config.address);
    let parent = path.parent().ok_or(UNAVAILABLE)?;
    check_private_directory(parent)?;
    if path.exists() {
        // Remove stale socket left behind by an ungraceful previous shutdown before binding.
        let _ = fs::remove_file(&path);
    }
    let listener = tokio::net::UnixListener::bind(&path).map_err(|_| UNAVAILABLE)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).map_err(|_| UNAVAILABLE)?;
    let cleanup = path.clone();

    let handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                accepted = listener.accept() => match accepted {
                    Ok((conn, _)) => {
                        let token = config.token.clone();
                        let inst = instance_id.clone();
                        let spool = Arc::clone(&spool);
                        let notify = Arc::clone(&notify);
                        let conn_stop = stop_rx.clone();
                        tokio::spawn(async move {
                            serve_recorder_conn(conn, token, inst, spool, notify, conn_stop).await;
                        });
                    }
                    Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
                },
                // Stop accepting new recorder connections when the proxy shuts down.
                _ = stop_rx.changed() => {
                    if *stop_rx.borrow() {
                        break;
                    }
                }
            }
        }
    });
    Ok((handle, Some(cleanup)))
}

#[cfg(windows)]
fn start_feed_server(
    config: RecorderFeedConfig,
    instance_id: String,
    #[allow(dead_code)]
    spool: Arc<Mutex<SpoolIndex>>,
    #[allow(dead_code)]
    notify: Arc<Notify>,
    mut stop_rx: watch::Receiver<bool>,
) -> Outcome<(tokio::task::JoinHandle<()>, Option<PathBuf>)> {
    if config.transport != RecorderTransport::Pipe {
        return Err(UNAVAILABLE);
    }
    let first = create_owner_only_pipe(&config.address, true).map_err(|_| UNAVAILABLE)?;
    let handle = tokio::spawn(async move {
        let mut current = first;
        loop {
            tokio::select! {
                res = current.connect() => match res {
                    Ok(()) => {
                        let connected = current;
                        let token = config.token.clone();
                        let inst = instance_id.clone();
                        let spool = Arc::clone(&spool);
                        let notify = Arc::clone(&notify);
                        let conn_stop = stop_rx.clone();
                        tokio::spawn(async move {
                            serve_recorder_conn(connected, token, inst, spool, notify, conn_stop).await;
                        });
                        let next_pipe = loop {
                            match create_owner_only_pipe(&config.address, false) {
                                Ok(next) => break Some(next),
                                Err(_) => {
                                    log::record(json!({
                                        "event": "proxy.recorder_feed.pipe_retry",
                                    }));
                                    tokio::select! {
                                        () = tokio::time::sleep(Duration::from_millis(50)) => {}
                                        // Stop retrying pipe creation on proxy shutdown.
                                        _ = stop_rx.changed() => {
                                            if *stop_rx.borrow() {
                                                break None;
                                            }
                                        }
                                    }
                                }
                            }
                        };
                        let Some(next) = next_pipe else { break };
                        current = next;
                    }
                    Err(_) => {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                },
                // Stop accepting new named-pipe connections on proxy shutdown.
                _ = stop_rx.changed() => {
                    if *stop_rx.borrow() {
                        break;
                    }
                }
            }
        }
    });
    Ok((handle, None))
}

#[cfg(windows)]
fn create_owner_only_pipe(
    name: &str,
    first_instance: bool,
) -> io::Result<tokio::net::windows::named_pipe::NamedPipeServer> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{FALSE, LocalFree};
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;

    // Explicit current-user SID owner-only DACL matching `private_files.rs`
    // (`O:{sid}D:P(A;;FA;;;{sid})`) so elevated-admin processes do not lock out
    // non-elevated same-user recorder processes.
    let sddl_str = crate::private_files::owner_only_sddl()
        .ok_or_else(|| io::Error::new(io::ErrorKind::PermissionDenied, "failed to resolve current user SID"))?;
    let sddl: Vec<u16> = OsStr::new(&sddl_str).encode_wide().chain(Some(0)).collect();
    let mut sd = std::ptr::null_mut();
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 || sd.is_null() {
        return Err(io::Error::last_os_error());
    }
    let mut sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd,
        bInheritHandle: FALSE,
    };
    let mut opts = tokio::net::windows::named_pipe::ServerOptions::new();
    opts.first_pipe_instance(first_instance)
        .reject_remote_clients(true);
    let created = unsafe { opts.create_with_security_attributes_raw(name, (&mut sa as *mut SECURITY_ATTRIBUTES).cast()) };
    unsafe {
        LocalFree(sd);
    }
    created
}

async fn write_frame<W: AsyncWrite + Unpin>(writer: &mut W, payload: &[u8]) -> io::Result<()> {
    let len = u32::try_from(payload.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "frame too large"))?;
    writer.write_all(&len.to_be_bytes()).await?;
    writer.write_all(payload).await?;
    writer.flush().await
}

async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<Vec<u8>> {
    let len = reader.read_u32().await? as usize;
    if len == 0 || len > MAX_WIRE_FRAME_BYTES {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid frame length"));
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).await?;
    Ok(buf)
}

async fn serve_recorder_conn<S>(
    stream: S,
    expected_token: String,
    instance_id: String,
    #[allow(dead_code)]
    spool: Arc<Mutex<SpoolIndex>>,
    #[allow(dead_code)]
    notify: Arc<Notify>,
    mut stop_rx: watch::Receiver<bool>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut reader, mut writer) = tokio::io::split(stream);
    let handshake_bytes = match tokio::time::timeout(HANDSHAKE_TIMEOUT, read_frame(&mut reader)).await {
        Ok(Ok(bytes)) => bytes,
        _ => return,
    };
    let Ok(handshake) = serde_json::from_slice::<Value>(&handshake_bytes) else {
        return;
    };
    let token = handshake["token"].as_str().unwrap_or("");
    let version = handshake["version"].as_u64().unwrap_or(0);
    if version != PROTOCOL_VERSION || !constant_time_eq(token, &expected_token) {
        let reply = json!({
            "version": PROTOCOL_VERSION,
            "ok": false,
            "error": "unauthorized",
        })
        .to_string();
        // Best-effort unauthorized reply before closing the rejected connection.
        let _ = write_frame(&mut writer, reply.as_bytes()).await;
        return;
    }

    let mut cursor = handshake["afterSeq"].as_u64().unwrap_or(0);
    let (oldest_available, last_acked) = {
        let guard = spool.lock().unwrap_or_else(|p| p.into_inner());
        (guard.oldest_available_seq, guard.acked_seq)
    };
    let ready = json!({
        "version": PROTOCOL_VERSION,
        "ok": true,
        "instanceId": instance_id,
        "oldestAvailableSeq": oldest_available,
        "lastAckedSeq": last_acked,
    })
    .to_string();
    if write_frame(&mut writer, ready.as_bytes()).await.is_err() {
        return;
    }

    // Spawn concurrent ack reader so recorder acks truncate spool segments immediately
    // even while records are streaming in the opposite direction.
    let (conn_closed_tx, mut conn_closed_rx) = watch::channel(false);
    let spool_ack = Arc::clone(&spool);
    let ack_task = tokio::spawn(async move {
        while let Ok(bytes) = read_frame(&mut reader).await {
            if let Ok(msg) = serde_json::from_slice::<Value>(&bytes)
                && let Some(ack_seq) = msg["ack"].as_u64()
            {
                let spool_io = Arc::clone(&spool_ack);
                // Blocking ack persistence; task panic/cancel only happens on runtime teardown.
                let _ = tokio::task::spawn_blocking(move || {
                    let mut guard = spool_io.lock().unwrap_or_else(|p| p.into_inner());
                    if let Err(err) = guard.acknowledge(ack_seq) {
                        log::record(json!({
                            "event": "proxy.recorder_spool.ack_failed",
                            "ack_seq": ack_seq,
                            "error": err.to_string(),
                        }));
                    }
                })
                .await;
            }
        }
        conn_closed_tx.send_replace(true);
    });

    let mut last_seg_id: Option<u64> = None;
    let mut last_offset: u64 = 0;

    loop {
        if *stop_rx.borrow() || *conn_closed_rx.borrow() {
            break;
        }
        // Register notification BEFORE inspecting spool so no write between check and wait is missed.
        let notified = notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        let segs = {
            let guard = spool.lock().unwrap_or_else(|p| p.into_inner());
            guard.snapshot_segments_after(cursor)
        };
        let mut sent_any = false;
        for seg in segs {
            let path = seg.path.clone();
            let after = cursor;
            let start_off = if last_seg_id == Some(seg.id) { last_offset } else { 0 };
            let (records, next_off) = match tokio::task::spawn_blocking(move || {
                read_segment_records_after(&path, after, start_off)
            })
            .await
            {
                Ok(Ok(res)) => res,
                _ => break,
            };
            last_seg_id = Some(seg.id);
            last_offset = next_off;
            for (seq, body) in records {
                if seq <= cursor {
                    continue;
                }
                let write_res = tokio::select! {
                    res = write_frame(&mut writer, &body) => res,
                    // Reader half closed while streaming outbound frames.
                    _ = conn_closed_rx.changed() => Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed")),
                    // Proxy shutdown interrupts any blocked write immediately.
                    _ = stop_rx.changed() => Err(io::Error::new(io::ErrorKind::BrokenPipe, "stopping")),
                };
                if write_res.is_err() {
                    ack_task.abort();
                    return;
                }
                cursor = seq;
                sent_any = true;
            }
        }
        if !sent_any {
            tokio::select! {
                () = notified => {}
                // Peer disconnected while idle waiting for new spool records.
                _ = conn_closed_rx.changed() => break,
                // Proxy shutdown terminates idle recorder connections cleanly.
                _ = stop_rx.changed() => break,
            }
        }
    }
    ack_task.abort();
}

/// Request head fields captured at Stage 3 for the recorder feed.
pub struct RecordRequestHead<'a> {
    pub attempt: u32,
    pub method: &'a str,
    pub path: &'a str,
    pub query: &'a str,
    pub headers: &'a HeaderMap,
    pub step: Option<&'a Value>,
    pub prompt_refs: Option<&'a Value>,
    pub event_meta: Option<&'a serde_json::Map<String, Value>>,
    pub hook_changes: &'a [HookChange],
    pub before_headers: Option<&'a [(String, String)]>,
    pub before_body: Option<&'a [u8]>,
}

/// Per-exchange handle for emitting Stage 3 (outbound post-hook) and Stage 4
/// (inbound raw pre-hook + post-hook outcome) records onto [`RecorderFeed`].
#[derive(Clone)]
pub struct RecorderExchange {
    feed: RecorderFeed,
    exchange_id: String,
    binding_id: String,
    binding: Value,
    ended: Arc<AtomicBool>,
}

impl RecorderExchange {
    fn scrub_headers(&self, headers: &HeaderMap) -> Vec<(String, String)> {
        match &self.feed.0 {
            Some(inner) => inner.stream.scrub_headers(headers),
            None => Vec::new(),
        }
    }

    fn scrub_query(&self, query: &str) -> String {
        match &self.feed.0 {
            Some(inner) => inner.stream.scrub_query(query),
            None => String::new(),
        }
    }

    pub fn record_request_start(&self, head: &RecordRequestHead<'_>) {
        if !self.feed.is_enabled() {
            return;
        }
        let mut obj = json!({
            "kind": "request_start",
            "exchangeId": self.exchange_id,
            "bindingId": self.binding_id,
            "binding": self.binding,
            "attempt": head.attempt,
            "ts": wall_ms(),
            "method": head.method,
            "path": head.path,
            "query": self.scrub_query(head.query),
            "headers": self.scrub_headers(head.headers),
        });
        if let Some(step) = head.step {
            obj["step"] = step.clone();
        }
        if let Some(prompt_refs) = head.prompt_refs {
            obj["promptRefs"] = prompt_refs.clone();
        }
        if let Some(event_meta) = head.event_meta {
            obj["eventMeta"] = Value::Object(event_meta.clone());
        }
        if !head.hook_changes.is_empty() {
            obj["hookChanges"] = Value::Array(head.hook_changes.iter().map(HookChange::to_json).collect());
        }
        if let Some(before_headers) = head.before_headers {
            obj["beforeHeaders"] = json!(before_headers);
        }
        if let Some(before_body) = head.before_body {
            obj["beforeBodyBase64"] = BASE64.encode(before_body).into();
        }
        self.feed.enqueue(obj);
    }

    pub fn record_request_piece(&self, attempt: u32, data: &[u8]) {
        if !self.feed.is_enabled() || data.is_empty() {
            return;
        }
        self.feed.enqueue(json!({
            "kind": "request_piece",
            "exchangeId": self.exchange_id,
            "bindingId": self.binding_id,
            "attempt": attempt,
            "ts": wall_ms(),
            "data": BASE64.encode(data),
        }));
    }

    pub fn record_request_stopped(&self, head: &RecordRequestHead<'_>, status: u16) {
        if !self.feed.is_enabled() {
            return;
        }
        let mut obj = json!({
            "kind": "request_stopped",
            "exchangeId": self.exchange_id,
            "bindingId": self.binding_id,
            "binding": self.binding,
            "attempt": head.attempt,
            "status": status,
            "ts": wall_ms(),
            "method": head.method,
            "path": head.path,
            "query": self.scrub_query(head.query),
            "headers": self.scrub_headers(head.headers),
        });
        if let Some(step) = head.step {
            obj["step"] = step.clone();
        }
        if let Some(prompt_refs) = head.prompt_refs {
            obj["promptRefs"] = prompt_refs.clone();
        }
        if let Some(event_meta) = head.event_meta {
            obj["eventMeta"] = Value::Object(event_meta.clone());
        }
        if !head.hook_changes.is_empty() {
            obj["hookChanges"] = Value::Array(head.hook_changes.iter().map(HookChange::to_json).collect());
        }
        if let Some(before_headers) = head.before_headers {
            obj["beforeHeaders"] = json!(before_headers);
        }
        if let Some(before_body) = head.before_body {
            obj["beforeBodyBase64"] = BASE64.encode(before_body).into();
        }
        self.feed.enqueue(obj);
    }

    pub fn record_attempt_failed(&self, attempt: u32, status: u16, reason: &str) {
        if !self.feed.is_enabled() {
            return;
        }
        self.feed.enqueue(json!({
            "kind": "attempt_failed",
            "exchangeId": self.exchange_id,
            "bindingId": self.binding_id,
            "attempt": attempt,
            "status": status,
            "reason": reason,
            "ts": wall_ms(),
        }));
    }

    /// Stage 4: raw model response head BEFORE `proxy.response` hooks run.
    pub fn record_raw_response_head(&self, attempt: u32, status: u16, headers: &HeaderMap) {
        if !self.feed.is_enabled() {
            return;
        }
        self.feed.enqueue(json!({
            "kind": "response_head",
            "exchangeId": self.exchange_id,
            "bindingId": self.binding_id,
            "attempt": attempt,
            "status": status,
            "headers": self.scrub_headers(headers),
            "ts": wall_ms(),
        }));
    }

    /// Stage 4: raw model response piece BEFORE `proxy.response` hooks run.
    pub fn record_raw_response_piece(&self, attempt: u32, data: &[u8]) {
        if !self.feed.is_enabled() || data.is_empty() {
            return;
        }
        self.feed.enqueue(json!({
            "kind": "response_piece",
            "exchangeId": self.exchange_id,
            "bindingId": self.binding_id,
            "attempt": attempt,
            "ts": wall_ms(),
            "data": BASE64.encode(data),
        }));
    }

    /// Stage 5 marker: records when a `proxy.response` hook mutated or stopped the answer.
    #[allow(clippy::too_many_arguments)]
    pub fn record_response_hook_outcome(
        &self,
        attempt: u32,
        stage: &str,
        action: &str,
        actor: Option<&str>,
        reason: Option<&str>,
        status: Option<u16>,
        replacement: Option<&[u8]>,
    ) {
        if !self.feed.is_enabled() {
            return;
        }
        let mut obj = json!({
            "kind": "response_hook_outcome",
            "exchangeId": self.exchange_id,
            "bindingId": self.binding_id,
            "attempt": attempt,
            "stage": stage,
            "action": action,
            "ts": wall_ms(),
        });
        if let Some(a) = actor {
            obj["actor"] = a.into();
        }
        if let Some(r) = reason {
            obj["reason"] = r.into();
        }
        if let Some(code) = status {
            obj["status"] = code.into();
        }
        if let Some(bytes) = replacement {
            obj["data"] = BASE64.encode(bytes).into();
        }
        self.feed.enqueue(obj);
    }

    pub fn finish(&self, attempt: u32, ok: bool, status: Option<u16>, reason: Option<&str>) {
        if !self.feed.is_enabled() || self.ended.swap(true, Ordering::SeqCst) {
            return;
        }
        let mut obj = json!({
            "kind": "exchange_end",
            "exchangeId": self.exchange_id,
            "bindingId": self.binding_id,
            "attempt": attempt,
            "ok": ok,
            "ts": wall_ms(),
        });
        if let Some(code) = status {
            obj["status"] = code.into();
        }
        if let Some(why) = reason {
            obj["reason"] = why.into();
        }
        self.feed.enqueue(obj);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spool_persists_acks_unlinks_and_emits_gap_at_ceiling() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("nexus-spool-unit-{}-{nanos}", std::process::id()));
        ensure_private_dir(&dir).unwrap();

        let mut idx = SpoolIndex::open(dir.clone(), 1024, 0).unwrap();
        let first_seq = idx.append(json!({"kind": "request_piece", "data": "aaaa"})).unwrap();
        let second_seq = idx.append(json!({"kind": "request_piece", "data": "bbbb"})).unwrap();
        assert_eq!((first_seq, second_seq), (1, 2));
        // Reopen from disk recovers monotonic seq cleanly.
        drop(idx);
        let mut idx = SpoolIndex::open(dir.clone(), 1024, 0).unwrap();
        let third_seq = idx.append(json!({"kind": "request_piece", "data": "cccc"})).unwrap();
        assert_eq!(third_seq, 3);

        idx.acknowledge(3).unwrap();
        assert_eq!(idx.total_bytes, 0, "fully acked segments must unlink");

        // Trigger ceiling eviction -> emits explicit recorder_gap marker.
        let mut idx = SpoolIndex::open(dir.clone(), 512, 0).unwrap();
        for _ in 0..8 {
            idx.append(json!({"kind": "request_piece", "data": "x".repeat(120)})).unwrap();
        }
        let mut saw_gap = false;
        for seg in idx.snapshot_segments_after(0) {
            let (recs, _) = read_segment_records_after(&seg.path, 0, 0).unwrap();
            for (_seq, body) in recs {
                let v: Value = serde_json::from_slice(&body).unwrap();
                if v["kind"] == "recorder_gap" {
                    saw_gap = true;
                }
            }
        }
        assert!(saw_gap, "hitting spool ceiling must emit explicit recorder_gap");

        // Clamping a bogus future ack must never advance acked_seq beyond next_seq - 1.
        let tip = idx.next_seq.saturating_sub(1);
        idx.acknowledge(tip + 9_999).unwrap();
        assert_eq!(idx.acked_seq, tip, "ack_seq must clamp to highest written sequence");

        // Oversized frames (> MAX_WIRE_FRAME_BYTES) are rejected upfront without mutating
        // next_seq or evicting existing segments.
        let too_big = vec![b'z'; MAX_WIRE_FRAME_BYTES + 1];
        assert!(idx.write_frame_raw(idx.next_seq, &too_big).is_err());

        let first_new = idx.append(json!({"kind": "request_piece", "data": "one"})).unwrap();
        let seq_before_reject = idx.next_seq;
        let bytes_before_reject = idx.total_bytes;
        assert!(
            idx.append(json!({
                "kind": "request_piece",
                "data": "x".repeat(MAX_WIRE_FRAME_BYTES + 64),
            }))
            .is_err(),
            "oversized append must fail before mutating spool state"
        );
        assert_eq!(
            idx.next_seq, seq_before_reject,
            "rejected append must not leave a spoolSeq hole"
        );
        assert_eq!(
            idx.total_bytes, bytes_before_reject,
            "rejected append must not evict existing segments"
        );

        // Incremental offset reading skips prior bytes without re-reading from byte 0.
        let seg = idx.snapshot_segments_after(0).pop().unwrap();
        let (batch_a, offset_a) = read_segment_records_after(&seg.path, 0, 0).unwrap();
        assert_eq!(batch_a.len(), 1);
        assert_eq!(batch_a[0].0, first_new);
        let second_new = idx.append(json!({"kind": "request_piece", "data": "two"})).unwrap();
        let (batch_b, offset_b) = read_segment_records_after(&seg.path, first_new, offset_a).unwrap();
        assert_eq!(batch_b.len(), 1);
        assert_eq!(batch_b[0].0, second_new);
        assert!(offset_b > offset_a);
        // Best-effort temp directory cleanup in unit test.
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn spool_preserves_segments_on_ack_and_ack_read_failures_and_never_reuses_seq() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "nexus-spool-checkpoint-{}-{nanos}",
            std::process::id()
        ));
        ensure_private_dir(&dir).unwrap();

        // 1. Failing ack checkpoint (ack.json replaced by a directory) must NOT advance acked_seq
        //    or unlink any unacknowledged segment, and reopening must continue monotonic seq.
        let mut idx = SpoolIndex::open(dir.clone(), 4096, 0).unwrap();
        let s1 = idx.append(json!({"kind": "request_piece", "data": "keep-1"})).unwrap();
        let s2 = idx.append(json!({"kind": "request_piece", "data": "keep-2"})).unwrap();
        let seg_paths: Vec<PathBuf> = idx.segments.values().map(|m| m.path.clone()).collect();
        assert!(!seg_paths.is_empty());

        let ack_path = dir.join("ack.json");
        fs::create_dir(&ack_path).unwrap();
        assert!(idx.acknowledge(s2).is_err(), "ack failure must propagate");
        assert_eq!(idx.acked_seq, 0, "failed checkpoint must not advance acked_seq");
        for p in &seg_paths {
            assert!(p.exists(), "failed checkpoint must preserve segment {}", p.display());
        }

        // Reopen while ack.json is unreadable (a directory) must fail explicitly.
        assert!(
            SpoolIndex::open(dir.clone(), 4096, 0).is_err(),
            "unreadable ack.json must not silently reset to 0"
        );
        fs::remove_dir(&ack_path).unwrap();

        // Reopen with missing ack.json preserves segments and continues monotonic seq without reuse.
        drop(idx);
        let mut reopened = SpoolIndex::open(dir.clone(), 4096, 0).unwrap();
        let s3 = reopened.append(json!({"kind": "request_piece", "data": "keep-3"})).unwrap();
        assert_eq!((s1, s2, s3), (1, 2, 3));

        // 2. Corrupt ack.json must fail open explicitly.
        fs::write(&ack_path, b"{not json").unwrap();
        assert!(
            SpoolIndex::open(dir.clone(), 4096, 0).is_err(),
            "corrupt ack.json must fail open"
        );
        fs::write(&ack_path, b"{}").unwrap();
        assert!(
            SpoolIndex::open(dir.clone(), 4096, 0).is_err(),
            "ack.json missing ackedSeq must fail open"
        );
        // best-effort test cleanup before reopening without a corrupt ack file
        let _ = fs::remove_file(&ack_path);

        // 3. Read failure on an existing segment must fail open and preserve the file (non-root Unix).
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let seg = &seg_paths[0];
            fs::set_permissions(seg, fs::Permissions::from_mode(0o000)).unwrap();
            let opened = SpoolIndex::open(dir.clone(), 4096, 0);
            let still_exists = seg.exists();
            fs::set_permissions(seg, fs::Permissions::from_mode(0o600)).unwrap();
            // Skip permission assertion only if running as root (uid 0 ignores 0o000).
            if fs::read(seg).is_ok() && std::env::var("USER").as_deref() != Ok("root") {
                assert!(opened.is_err(), "unreadable segment must fail open");
            }
            assert!(still_exists, "scan error must never unlink unacknowledged segment");
        }

        // 4. Torn first header (four zero bytes) in seg-0000000001.bin must be preserved,
        //    advance max_seg_id so new appends go to a fresh segment, remain readable, and
        //    survive reopen.
        let torn_dir = std::env::temp_dir().join(format!(
            "nexus-spool-torn-{}-{nanos}",
            std::process::id()
        ));
        ensure_private_dir(&torn_dir).unwrap();
        let torn_seg = torn_dir.join("seg-0000000001.bin");
        fs::write(&torn_seg, [0u8, 0, 0, 0]).unwrap();
        let mut torn_idx = SpoolIndex::open(torn_dir.clone(), 4096, 0).unwrap();
        assert!(torn_seg.exists(), "nonempty torn segment must be preserved");
        assert!(torn_idx.active_id > 1, "active_id must advance past torn segment");
        let after_torn = torn_idx.append(json!({"kind": "request_piece", "data": "ok"})).unwrap();
        let segs_after = torn_idx.snapshot_segments_after(0);
        assert_eq!(segs_after.len(), 1);
        let (recs, _) = read_segment_records_after(&segs_after[0].path, 0, 0).unwrap();
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].0, after_torn);
        drop(torn_idx);
        let reopened_torn = SpoolIndex::open(torn_dir.clone(), 4096, 0).unwrap();
        assert!(torn_seg.exists(), "torn segment stays preserved across reopen");
        assert_eq!(reopened_torn.snapshot_segments_after(0).len(), 1);
        // best-effort cleanup of temporary test directory
        let _ = fs::remove_dir_all(&torn_dir);

        // 5. Same-process partial write (fails after 4-byte length prefix): must roll back and
        //    retire active_id so an immediate gap + record WITHOUT reopen are both readable and
        //    survive reopen.
        let partial_dir = std::env::temp_dir().join(format!(
            "nexus-spool-partial-{}-{nanos}",
            std::process::id()
        ));
        ensure_private_dir(&partial_dir).unwrap();
        let mut partial_idx = SpoolIndex::open(partial_dir.clone(), 4096, 0).unwrap();
        let old_active = partial_idx.active_id;
        let first_body = br#"{"kind":"request_piece","data":"before-fail"}"#;
        partial_idx.write_frame_raw(1, first_body).unwrap();
        partial_idx.next_seq = 2;
        let partial_err = partial_idx.write_frame_raw_with(
            2,
            br#"{"kind":"request_piece","data":"torn"}"#,
            |file, len_bytes, _seq_bytes, _payload| {
                file.write_all(&len_bytes)?;
                Err(io::Error::new(io::ErrorKind::BrokenPipe, "injected after length"))
            },
        );
        assert!(partial_err.is_err());
        assert!(
            partial_idx.active_id > old_active,
            "failed write must retire active segment in the same process"
        );
        let gap_seq = partial_idx
            .append(json!({"kind": "recorder_gap", "reason": "write_error", "droppedCount": 1}))
            .unwrap();
        let ok_seq = partial_idx
            .append(json!({"kind": "request_piece", "data": "after-fail"}))
            .unwrap();
        assert_eq!((gap_seq, ok_seq), (2, 3));

        // Read back WITHOUT reopen: all 3 valid frames (seq 1, 2, 3) must decode cleanly.
        let mut seen = Vec::new();
        for seg in partial_idx.snapshot_segments_after(0) {
            let (recs, _) = read_segment_records_after(&seg.path, 0, 0).unwrap();
            for (s, body) in recs {
                let v: Value = serde_json::from_slice(&body).unwrap();
                seen.push((s, v["kind"].as_str().unwrap().to_string()));
            }
        }
        assert_eq!(
            seen,
            vec![
                (1, "request_piece".to_string()),
                (2, "recorder_gap".to_string()),
                (3, "request_piece".to_string()),
            ]
        );
        // Reopen and verify the exact same 3 frames survive cleanly.
        drop(partial_idx);
        let reopened_partial = SpoolIndex::open(partial_dir.clone(), 4096, 0).unwrap();
        let mut seen_after = Vec::new();
        for seg in reopened_partial.snapshot_segments_after(0) {
            let (recs, _) = read_segment_records_after(&seg.path, 0, 0).unwrap();
            for (s, body) in recs {
                let v: Value = serde_json::from_slice(&body).unwrap();
                seen_after.push((s, v["kind"].as_str().unwrap().to_string()));
            }
        }
        assert_eq!(seen_after, seen);
        // best-effort cleanup of temporary test directory
        let _ = fs::remove_dir_all(&partial_dir);

        // best-effort cleanup of temporary test directory
        let _ = fs::remove_dir_all(&dir);
    }
}
