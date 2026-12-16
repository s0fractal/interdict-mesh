//! Durable block state (ADR-4, R26-04, R27-03/04).
//!
//! One writer thread owns the file: callers hand it snapshots numbered by generation and never
//! wait for the disk, so a slow or hung filesystem cannot stall the maintenance tick (expiry,
//! reconciliation, heartbeat). One replaceable handoff retains the newest submission while the
//! writer owns one in-flight/retry snapshot; a burst cannot accumulate retained snapshots behind
//! a hung write. The writer never writes an older generation after a newer one; a failed write
//! is retried until a newer snapshot replaces it.
//!
//! Contract: an operator decision waits for its generation to be durable, up to
//! [`DURABLE_WAIT`]; past that the answer says the outcome is not yet known. A detector decision
//! is durable within one tick plus two write times, once the next copy is due: a copy is handed
//! over only into a free slot and starts no earlier than [`COPY_SPACING`] times the last one's
//! length after it (RC-2), so a change made meanwhile goes with the next. Health turns bad when a
//! change has waited longer than [`STALE_AFTER`], handed over or still in the table (hung or
//! failing disk, or copies spaced that far), and stays bad after a failed restore until the
//! operator accepts the loss.
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

use crate::block_table::Persisted;

/// How long an operator decision waits for its write before answering.
pub const DURABLE_WAIT: Duration = Duration::from_secs(2);
/// A change not durable after this long makes the node DEGRADED.
pub const STALE_AFTER: Duration = Duration::from_secs(5);
/// A copy of the state for the writer starts at least this many times its predecessor's
/// duration after that one started, so copies hold the table lock at most a quarter of the time
/// and a maintenance tick shorter than the gap waits behind at most one (RC-2, ROADMAP 0a).
pub const COPY_SPACING: u32 = 4;
/// Retry timeout while no wake arrives; a buffered wake can cause an earlier retry.
const RETRY_AFTER: Duration = Duration::from_secs(1);

pub type WriteFn = dyn Fn(&Path, &Persisted) -> std::io::Result<()> + Send + Sync;

/// What startup found in the state file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Restore {
    /// No state file: a first start.
    Fresh,
    Restored {
        restored: usize,
        refused: usize,
    },
    /// The file could not be read or parsed; its bytes are kept at `kept` if they could be.
    Failed {
        why: String,
        kept: Option<PathBuf>,
    },
    /// The operator accepted starting without the lost state (`ACCEPT_STATE_LOSS`).
    LossAccepted,
}

impl Restore {
    pub fn ok(&self) -> bool {
        !matches!(self, Restore::Failed { .. })
    }
}

struct Snapshot {
    generation: u64,
    state: Persisted,
    /// First handoff still queued, retained when newer snapshots replace it.
    since_ms: u64,
}

/// One copy of the state, to be made on the copy thread ([`StateStore::copy_for_writer`]).
type CopyJob = Box<dyn FnOnce() + Send>;

/// How long the last piece of work of one kind took, and the longest since start, in microseconds.
#[derive(Default)]
struct Took {
    last_us: AtomicU64,
    max_us: AtomicU64,
}

impl Took {
    fn record(&self, took: Duration) {
        let us = u64::try_from(took.as_micros()).unwrap_or(u64::MAX);
        self.last_us.store(us, Ordering::Relaxed);
        self.max_us.fetch_max(us, Ordering::Relaxed);
    }

    /// (last, longest), in seconds.
    fn secs(&self) -> (f64, f64) {
        let secs = |us: &AtomicU64| Duration::from_micros(us.load(Ordering::Relaxed)).as_secs_f64();
        (secs(&self.last_us), secs(&self.max_us))
    }
}

struct Shared {
    /// What an answer that waits for the disk is made of: a copy (the next starts
    /// [`COPY_SPACING`] times its length after it) and one or two writes.
    copy_took: Took,
    write_took: Took,
    /// Last generation handed to the writer, and the last one on disk.
    submitted: AtomicU64,
    durable: AtomicU64,
    /// When the oldest change not yet on disk was handed over (ms since epoch; 0: none).
    pending_since_ms: AtomicU64,
    /// When a change was first left in the table uncopied (the copy spaced or the slot full;
    /// ms since epoch; 0: none). The next handoff carries it (Codex finding cf6b0e5b on #83).
    uncopied_since_ms: AtomicU64,
    last_error: Mutex<Option<String>>,
    restore: Mutex<Restore>,
    durable_tx: tokio::sync::watch::Sender<u64>,
    /// One replaceable snapshot, separate from the writer's in-flight/retry state.
    /// This lock also orders generation assignment and completion accounting.
    latest: Mutex<Option<Snapshot>>,
    /// Held while a copy is made and while the writer frees a written one. Both are about a million
    /// small pieces of one malloc arena, and done at once they fight for its lock: a copy of 70 ms
    /// took 220 to 380 (measurement 2026-12-16).
    arena_turn: Mutex<()>,
    /// The writer is about to free, or is freeing, the snapshot it wrote (`wait_handoff`).
    releasing: AtomicBool,
    /// Signalled when a snapshot is handed over, when the writer takes it and when it has freed
    /// the one it wrote (`wait_handoff`).
    handoff_tx: tokio::sync::watch::Sender<()>,
    /// When the last copy for the writer started and how long it took (`copy_due_in`).
    last_copy: Mutex<Option<(std::time::Instant, Duration)>>,
    /// The thread the last copy was made on.
    #[cfg(test)]
    last_copier: Mutex<Option<std::thread::ThreadId>>,
}

impl Shared {
    /// Records a copy made for the writer: started at `started`, took `took`.
    fn copied(&self, started: std::time::Instant, took: Duration) {
        self.copy_took.record(took);
        *self
            .last_copy
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some((started, took));
        #[cfg(test)]
        {
            *self.last_copier.lock().unwrap() = Some(std::thread::current().id());
        }
    }
}

pub struct StateStore {
    path: PathBuf,
    shared: Arc<Shared>,
    tx: mpsc::SyncSender<()>,
    copier: mpsc::Sender<CopyJob>,
}

impl StateStore {
    pub fn new(path: PathBuf) -> Self {
        Self::with_writer(path, Arc::new(save_state))
    }

    pub fn with_writer(path: PathBuf, write: Arc<WriteFn>) -> Self {
        // Notifications carry no state; one outstanding wake is enough. Snapshots
        // coalesce at submission, even while the writer is stuck in the filesystem.
        let (tx, rx) = mpsc::sync_channel::<()>(1);
        let (durable_tx, _) = tokio::sync::watch::channel(0);
        let (handoff_tx, _) = tokio::sync::watch::channel(());
        let shared = Arc::new(Shared {
            copy_took: Took::default(),
            write_took: Took::default(),
            submitted: AtomicU64::new(0),
            durable: AtomicU64::new(0),
            pending_since_ms: AtomicU64::new(0),
            uncopied_since_ms: AtomicU64::new(0),
            last_error: Mutex::new(None),
            restore: Mutex::new(Restore::Fresh),
            durable_tx,
            latest: Mutex::new(None),
            arena_turn: Mutex::new(()),
            releasing: AtomicBool::new(false),
            handoff_tx,
            last_copy: Mutex::new(None),
            #[cfg(test)]
            last_copier: Mutex::new(None),
        });
        let (writer_shared, writer_path) = (shared.clone(), path.clone());
        std::thread::Builder::new()
            .name("interdict-state".into())
            .spawn(move || writer_loop(&writer_path, &rx, &writer_shared, &*write))
            .map_err(|e| log::error!("[State] Cannot start the state writer: {}", e))
            .ok();
        let (copier, jobs) = mpsc::channel::<CopyJob>();
        std::thread::Builder::new()
            .name("interdict-copy".into())
            .spawn(move || {
                for job in jobs {
                    job();
                }
            })
            .map_err(|e| log::error!("[State] Cannot start the copy thread: {}", e))
            .ok();
        Self {
            path,
            shared,
            tx,
            copier,
        }
    }

    /// Makes a copy for the writer on the one thread that makes them all, waits for it as the
    /// caller would for its own work, and records its start and length (`copy_due_in`). glibc
    /// keeps what is freed in the arena of the thread that allocated it, so copies made on
    /// whichever runtime worker came by left a copy's size in the arena of each (RC-2,
    /// measurement 2026-12-15: 3.2 GB at the claim bound with ten workers, 1.3 GB with two).
    /// Where the thread does not run, the copy is made here: memory is the lesser loss.
    pub fn copy_for_writer<T: Send + 'static>(
        &self,
        copy: impl FnOnce() -> T + Send + 'static,
    ) -> T {
        let shared = self.shared.clone();
        let (done, result) = mpsc::sync_channel(1);
        let job: CopyJob = Box::new(move || {
            let started = std::time::Instant::now();
            let turn = shared
                .arena_turn
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let made = copy();
            drop(turn);
            shared.copied(started, started.elapsed());
            // The caller waits below, so the receiver is there.
            let _ = done.send(made);
        });
        if let Err(mpsc::SendError(job)) = self.copier.send(job) {
            job();
        }
        #[allow(
            clippy::expect_used,
            reason = "the job always sends; only a panic in the copy drops the sender, and the node aborts on one"
        )]
        result.recv().expect("the state's copy was made")
    }

    /// Hands a snapshot to the writer and returns its generation. Never waits for the disk.
    pub fn submit(&self, state: Persisted, now_ms: u64) -> u64 {
        let generation = {
            let mut latest = self.shared.latest.lock().unwrap_or_else(|p| p.into_inner());
            let generation = self.shared.submitted.fetch_add(1, Ordering::SeqCst) + 1;
            // A change left uncopied before this copy has waited since then.
            let first = match self.shared.uncopied_since_ms.swap(0, Ordering::SeqCst) {
                0 => now_ms.max(1),
                since => since,
            };
            let _ = self.shared.pending_since_ms.compare_exchange(
                0,
                first,
                Ordering::SeqCst,
                Ordering::SeqCst,
            );
            let since_ms = latest.as_ref().map_or(first, |s| s.since_ms);
            *latest = Some(Snapshot {
                generation,
                state,
                since_ms,
            });
            self.shared.handoff_tx.send_replace(());
            generation
        };
        // A full notification channel already wakes the writer. Do not wait for
        // it, and do not discard the latest snapshot just because the wake coalesced.
        if let Err(mpsc::TrySendError::Disconnected(_)) = self.tx.try_send(()) {
            self.set_error("the state writer is gone".into());
        }
        generation
    }

    /// A snapshot is handed over and the writer has not taken it yet. A copy handed over now
    /// would only replace it unwritten (RC-2, ROADMAP 0a).
    pub fn handoff_waiting(&self) -> bool {
        self.shared
            .latest
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_some()
    }

    /// The writer is freeing the snapshot it wrote. A copy started now would hold the table while
    /// it waits for that, so one that can wait does so before it takes the table.
    pub fn releasing(&self) -> bool {
        self.shared.releasing.load(Ordering::SeqCst)
    }

    /// A change stays in the table uncopied (the copy is not due, or the slot is full); it
    /// counts as pending from the first such call until a copy is handed over (`pending_for`).
    pub fn left_uncopied(&self, now_ms: u64) {
        let _ = self.shared.uncopied_since_ms.compare_exchange(
            0,
            now_ms.max(1),
            Ordering::SeqCst,
            Ordering::SeqCst,
        );
    }

    /// Records a copy as made, for tests that set its length.
    #[cfg(test)]
    pub fn copied(&self, started: std::time::Instant, took: Duration) {
        self.shared.copied(started, took);
    }

    /// The thread the last copy was made on.
    #[cfg(test)]
    pub fn last_copier(&self) -> Option<std::thread::ThreadId> {
        *self.shared.last_copier.lock().unwrap()
    }

    /// How long the last copy for the writer held the table, and the longest since start (seconds).
    pub fn copy_secs(&self) -> (f64, f64) {
        self.shared.copy_took.secs()
    }

    /// How long the last attempt to write the state file took, sorting and fsync included, and the
    /// longest since start (seconds). A write still running shows in `pending_for` alone.
    pub fn write_secs(&self) -> (f64, f64) {
        self.shared.write_took.secs()
    }

    /// How long until the next copy may start (`COPY_SPACING`); zero when it may now.
    pub fn copy_due_in(&self, now: std::time::Instant) -> Duration {
        match *self
            .shared
            .last_copy
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
        {
            Some((started, took)) => {
                (started + took.saturating_mul(COPY_SPACING)).saturating_duration_since(now)
            }
            None => Duration::ZERO,
        }
    }

    /// Waits, at most `wait`, until the writer has taken the snapshot handed over and freed the
    /// one it wrote.
    pub async fn wait_handoff(&self, wait: Duration) {
        let mut rx = self.shared.handoff_tx.subscribe();
        let _ = tokio::time::timeout(wait, async {
            while self.handoff_waiting() || self.releasing() {
                if rx.changed().await.is_err() {
                    return;
                }
            }
        })
        .await;
    }

    /// Waits until `generation` (or a newer one) is on disk, at most `wait`.
    pub async fn wait_durable(&self, generation: u64, wait: Duration) -> Result<(), String> {
        let mut rx = self.shared.durable_tx.subscribe();
        let reached = tokio::time::timeout(wait, rx.wait_for(|d| *d >= generation)).await;
        match reached {
            Ok(Ok(_)) => Ok(()),
            _ => Err(match self.last_error() {
                Some(e) => format!("not yet durable: {}", e),
                None => format!(
                    "not yet durable after {} ms (write pending)",
                    wait.as_millis()
                ),
            }),
        }
    }

    /// The generation last handed to the writer (0: none yet).
    pub fn submitted(&self) -> u64 {
        self.shared.submitted.load(Ordering::SeqCst)
    }

    #[cfg(test)]
    pub fn durable(&self) -> u64 {
        self.shared.durable.load(Ordering::SeqCst)
    }

    /// How long the oldest change not yet on disk has waited: handed over to the writer, or
    /// left in the table uncopied (`left_uncopied`).
    pub fn pending_for(&self, now_ms: u64) -> Duration {
        [
            &self.shared.pending_since_ms,
            &self.shared.uncopied_since_ms,
        ]
        .iter()
        .map(|since| match since.load(Ordering::SeqCst) {
            0 => Duration::ZERO,
            since => Duration::from_millis(now_ms.saturating_sub(since)),
        })
        .max()
        .unwrap_or_default()
    }

    pub fn last_error(&self) -> Option<String> {
        self.shared
            .last_error
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    fn set_error(&self, e: String) {
        *self
            .shared
            .last_error
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Some(e);
    }

    pub fn restore_status(&self) -> Restore {
        self.shared
            .restore
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    pub fn set_restore(&self, status: Restore) {
        *self
            .shared
            .restore
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = status;
    }

    /// `ACCEPT_STATE_LOSS`: the operator chose to run without the state that failed to restore.
    pub fn accept_loss(&self) -> bool {
        let mut restore = self
            .shared
            .restore
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let failed = !restore.ok();
        if failed {
            *restore = Restore::LossAccepted;
        }
        failed
    }

    /// Healthy: the restore did not fail (or its loss was accepted), no write error stands and
    /// no change has waited longer than [`STALE_AFTER`].
    pub fn healthy(&self, now_ms: u64) -> bool {
        self.restore_status().ok()
            && self.last_error().is_none()
            && self.pending_for(now_ms) <= STALE_AFTER
    }

    #[cfg(test)]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Reads the state file. A file that cannot be parsed is kept aside (never overwritten) so the
    /// next write does not destroy the evidence; the caller records the outcome with
    /// [`StateStore::set_restore`].
    pub fn read(&self) -> Result<Option<Persisted>, Restore> {
        read_state(&self.path)
    }
}

#[cfg(test)]
fn now() -> u64 {
    crate::p2p::now_ms()
}

fn writer_loop(path: &Path, rx: &mpsc::Receiver<()>, shared: &Shared, write: &WriteFn) {
    let mut pending: Option<(u64, Persisted)> = None;
    let mut written = 0u64;
    loop {
        // Wait for work; while a failed write is pending, wait at most RETRY_AFTER.
        let wake = match &pending {
            None => rx.recv().ok(),
            Some(_) => match rx.recv_timeout(RETRY_AFTER) {
                Ok(item) => Some(item),
                Err(mpsc::RecvTimeoutError::Timeout) => None,
                Err(mpsc::RecvTimeoutError::Disconnected) => return,
            },
        };
        if pending.is_none() && wake.is_none() {
            return; // every sender is gone
        }
        // Take one newest handoff. No backlog drain can grow or starve writes.
        {
            let mut latest = shared.latest.lock().unwrap_or_else(|p| p.into_inner());
            if latest
                .as_ref()
                .is_some_and(|item| pending.as_ref().is_none_or(|(g, _)| item.generation > *g))
            {
                // Drop the failed predecessor before taking its replacement, while
                // producers cannot refill the slot: retain at most two snapshots.
                drop(pending.take());
                pending = latest.take().map(|s| (s.generation, s.state));
                shared.handoff_tx.send_replace(());
            }
        }
        let Some((generation, mut state)) = pending.take() else {
            continue;
        };
        if generation <= written {
            continue;
        }
        // The table lock is not held here: the snapshot is put in its file order now (RC-2).
        let started = std::time::Instant::now();
        state.sort();
        let outcome = write(path, &state);
        // Also of a failed write: a disk that answers late and then refuses is slow too.
        shared.write_took.record(started.elapsed());
        match outcome {
            Ok(()) => {
                written = generation;
                // Serialize this reset with submit: a concurrently handed newer
                // snapshot must not lose its pending-age marker after this write.
                let latest = shared.latest.lock().unwrap_or_else(|p| p.into_inner());
                shared.durable.store(generation, Ordering::SeqCst);
                // The queued work keeps its first submission time across coalescing.
                // Completing an older write must not renew its health grace period.
                let since_ms = latest.as_ref().map_or(0, |s| s.since_ms);
                shared.pending_since_ms.store(since_ms, Ordering::SeqCst);
                drop(latest);
                let was = shared
                    .last_error
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .take();
                if was.is_some() {
                    log::warn!("[State] {} writable again", path.display());
                }
                // Announced before the answers go out: their callers ask for the next copy.
                shared.releasing.store(true, Ordering::SeqCst);
                shared.durable_tx.send_replace(generation);
                let turn = shared
                    .arena_turn
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                drop(state);
                drop(turn);
                shared.releasing.store(false, Ordering::SeqCst);
                shared.handoff_tx.send_replace(());
            }
            Err(e) => {
                let mut last = shared.last_error.lock().unwrap_or_else(|p| p.into_inner());
                if last.is_none() {
                    log::error!(
                        "[State] Cannot write {}: {}; node is DEGRADED, retrying",
                        path.display(),
                        e
                    );
                }
                *last = Some(e.to_string());
                pending = Some((generation, state));
            }
        }
    }
}

/// The state writer's buffer: large enough that a state at every bound takes a few hundred
/// writes, small beside the state itself.
const STATE_WRITE_BUFFER: usize = 1 << 20;

pub fn save_state(path: &Path, state: &Persisted) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let tmp = state_tmp(path);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)?;
    // Streamed through a buffer, not serialized whole first: at every bound the serialized
    // state is about 228 MiB, and a whole copy of it was part of the node's peak (RC-2,
    // measurement 2026-11-07). The bytes are the same as `serde_json::to_vec`'s.
    let mut out = std::io::BufWriter::with_capacity(STATE_WRITE_BUFFER, &mut f);
    serde_json::to_writer(&mut out, state).map_err(std::io::Error::from)?;
    out.flush()?;
    drop(out);
    f.sync_all()?;
    std::fs::rename(&tmp, path)?;
    // The rename is durable only once the directory entry is (R26-04).
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::File::open(dir)?.sync_all()?;
    }
    Ok(())
}

/// The temporary file a state is written through: the state file's own name plus `.tmp`, as
/// `interdict-suricata` does for its cursor. `with_extension("tmp")` would be the state file itself
/// for `--state-file sokol.tmp`, and the save would truncate it in place instead of replacing it
/// atomically (ADR-0004).
fn state_tmp(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".tmp");
    PathBuf::from(name)
}

/// `Ok(None)`: no state file (a first start).
pub fn read_state(path: &Path) -> Result<Option<Persisted>, Restore> {
    let file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            // An unreadable regular file (EACCES, EIO) is not a first start either, and the next
            // save would rename over it: keep it aside like an unparseable one. The hard link
            // needs no read permission. A directory or another non-regular path has no bytes
            // to keep.
            let regular = std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_file());
            return Err(Restore::Failed {
                why: format!("cannot read {}: {}", path.display(), e),
                kept: if regular { keep_aside(path) } else { None },
            });
        }
    };
    if file
        .metadata()
        .is_ok_and(|m| m.len() > crate::state_input::MAX_STATE_BYTES as u64)
    {
        return Err(Restore::Failed {
            why: format!("{} exceeds state byte limit", path.display()),
            kept: keep_aside(path),
        });
    }
    crate::state_input::parse(file)
        .map(Some)
        .map_err(|e| Restore::Failed {
            why: format!("{} is not a valid state file: {}", path.display(), e),
            kept: keep_aside(path),
        })
}

/// Links the unreadable file to the first free `<path>.corrupt[.N]` (never replacing one).
fn keep_aside(path: &Path) -> Option<PathBuf> {
    (0..1000)
        .map(|n| {
            let mut name = path.as_os_str().to_owned();
            name.push(".corrupt");
            if n > 0 {
                name.push(format!(".{}", n));
            }
            PathBuf::from(name)
        })
        .find_map(|candidate| match std::fs::hard_link(path, &candidate) {
            Ok(()) => Some(Some(candidate)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => None,
            Err(_) => Some(None),
        })
        .flatten()
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_file_over_the_writer_byte_budget_is_refused_without_reading_or_replacing_it() {
        // Equality reaches the decoder: corruption at the bound is not mislabeled as
        // excess input. A sparse NUL file fails on its first byte, without reading 1 GiB.
        let exact = temp("sparse-exact-budget");
        let file = std::fs::File::create(&exact).unwrap();
        file.set_len(crate::state_input::MAX_STATE_BYTES as u64)
            .unwrap();
        match read_state(&exact) {
            Err(Restore::Failed { why, .. }) => {
                assert!(why.contains("not a valid state file"), "{why}");
            }
            other => panic!("expected decoder refusal at exact byte budget: {other:?}"),
        }
        let path = temp("sparse-oversized");
        let file = std::fs::File::create(&path).unwrap();
        let bytes = crate::state_input::MAX_STATE_BYTES as u64 + 1;
        file.set_len(bytes).unwrap();
        match read_state(&path) {
            Err(Restore::Failed {
                why,
                kept: Some(kept),
            }) => {
                assert!(why.contains("state byte limit"), "{why}");
                assert_eq!(std::fs::metadata(kept).unwrap().len(), bytes);
                assert_eq!(std::fs::metadata(path).unwrap().len(), bytes);
            }
            other => panic!("oversized file was accepted: {other:?}"),
        }
    }

    #[test]
    fn an_overlong_saved_reason_is_refused_and_the_original_bytes_are_kept() {
        let path = temp("oversized-reason");
        let mut saved = state(1);
        saved.claims.push(crate::block_table::Claim {
            issuer: 1,
            kind: crate::block_table::ClaimKind::Operator,
            target: "198.51.100.1".into(),
            issued_ms: 0,
            expires_ms: None,
            reason: "x".repeat(crate::block_table::MAX_REASON_BYTES + 1),
        });
        save_state(&path, &saved).unwrap();
        let bytes = std::fs::read(&path).unwrap();
        match read_state(&path) {
            Err(Restore::Failed {
                kept: Some(kept), ..
            }) => {
                assert_eq!(std::fs::read(kept).unwrap(), bytes);
                assert_eq!(std::fs::read(path).unwrap(), bytes);
            }
            other => panic!("an impossible writer state was admitted: {other:?}"),
        }
    }

    use super::*;

    /// The streamed file is byte for byte what one whole serialization gives, also past the
    /// writer's buffer, and it reads back as the state saved.
    #[test]
    fn a_streamed_state_file_is_the_bytes_of_one_serialization() {
        let path = temp("streamed");
        let saved = state(2 * STATE_WRITE_BUFFER / 64);
        save_state(&path, &saved).unwrap();
        let bytes = std::fs::read(&path).unwrap();
        assert!(bytes.len() > STATE_WRITE_BUFFER);
        assert_eq!(bytes, serde_json::to_vec(&saved).unwrap());
        assert_eq!(read_state(&path).unwrap(), Some(saved));
    }

    fn state(n: usize) -> Persisted {
        Persisted {
            operator_lifts: (0..n).map(|i| (format!("{:064x}", i), None)).collect(),
            ..Persisted::default()
        }
    }

    fn temp(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("sokol-state-{}-{}", name, std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("state.json")
    }

    /// A disk that blocks until released, recording the generations (by size) it wrote.
    #[allow(clippy::type_complexity)]
    fn gated() -> (
        Arc<WriteFn>,
        Arc<(Mutex<bool>, std::sync::Condvar)>,
        Arc<Mutex<Vec<usize>>>,
    ) {
        let gate = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
        let written = Arc::new(Mutex::new(Vec::new()));
        let (g, w) = (gate.clone(), written.clone());
        let write: Arc<WriteFn> = Arc::new(move |_: &Path, s: &Persisted| {
            let (lock, cv) = &*g;
            let mut open = lock.lock().unwrap();
            while !*open {
                open = cv.wait(open).unwrap();
            }
            w.lock().unwrap().push(s.operator_lifts.len());
            Ok(())
        });
        (write, gate, written)
    }

    fn release(gate: &(Mutex<bool>, std::sync::Condvar)) {
        *gate.0.lock().unwrap() = true;
        gate.1.notify_all();
    }

    #[tokio::test]
    async fn the_writer_writes_a_snapshot_in_its_file_order() {
        // ADR-0031 RC-2: submit_state hands over the durable part unsorted, so the table lock is
        // not held for the sort; the writer sorts before it writes.
        let seen = Arc::new(Mutex::new(Vec::new()));
        let s2 = seen.clone();
        let write: Arc<WriteFn> = Arc::new(move |_: &Path, s: &Persisted| {
            s2.lock().unwrap().push(s.retracted.clone());
            Ok(())
        });
        let store = StateStore::with_writer(temp("order"), write);
        let unsorted: Vec<(String, Option<u64>)> = (0..16u64)
            .rev()
            .map(|i| (format!("{:064x}", i), Some(i)))
            .collect();
        let g = store.submit(
            Persisted {
                retracted: unsorted.clone(),
                ..Persisted::default()
            },
            now(),
        );
        store.wait_durable(g, Duration::from_secs(5)).await.unwrap();
        let mut want = unsorted;
        want.sort();
        assert_eq!(*seen.lock().unwrap(), vec![want]);
    }

    /// A copy or a write that takes `ms`, on the store's own threads.
    fn taking(ms: u64) {
        std::thread::sleep(Duration::from_millis(ms));
    }

    #[tokio::test]
    async fn the_last_and_the_longest_copy_and_write_are_kept_a_failed_write_too() {
        // RC-2: an operator's answer waits for both, and a slow tail named neither
        // (docs/measurements/2026-12-15-rc2-candidate-7ac9cf7).
        let calls = AtomicU64::new(0);
        let write: Arc<WriteFn> = Arc::new(move |_: &Path, _: &Persisted| {
            if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                taking(80);
                return Err(std::io::Error::other("late, and refused"));
            }
            Ok(())
        });
        let store = StateStore::with_writer(temp("took"), write);
        assert_eq!(
            (store.copy_secs(), store.write_secs()),
            ((0.0, 0.0), (0.0, 0.0))
        );
        store.copy_for_writer(|| taking(60));
        let (last, max) = store.copy_secs();
        assert!(last >= 0.06 && last == max, "{last} {max}");
        store.copy_for_writer(|| ());
        let (last, max) = store.copy_secs();
        assert!(last < 0.06 && max >= 0.06, "{last} {max}");

        let g = store.submit(state(1), now());
        store.wait_durable(g, Duration::from_secs(5)).await.unwrap();
        let (last, max) = store.write_secs();
        assert!(last < 0.08 && max >= 0.08, "{last} {max}");
    }

    #[tokio::test]
    async fn a_copy_and_the_freeing_of_a_written_one_take_turns() {
        // RC-2, measurement 2026-12-16: at once they fight for one malloc arena's lock.
        let (write, gate, _written) = gated();
        release(&gate);
        let store = Arc::new(StateStore::with_writer(temp("turns"), write));

        // A copy is being made when a write ends: its answer goes out, the freeing waits.
        let (end, ended) = mpsc::channel::<()>();
        let (began, begun) = mpsc::channel::<()>();
        let s2 = store.clone();
        let copy = std::thread::spawn(move || {
            s2.copy_for_writer(move || {
                began.send(()).unwrap();
                ended.recv().unwrap();
            });
        });
        begun.recv().unwrap();
        let g = store.submit(state(1), now());
        store.wait_durable(g, Duration::from_secs(5)).await.unwrap();
        assert!(store.releasing(), "freed under a running copy");
        // The slot is free, yet the next copy waits for the freeing, before it takes the table.
        assert!(!store.handoff_waiting());
        store.wait_handoff(Duration::from_millis(50)).await;
        assert!(store.releasing());
        end.send(()).unwrap();
        copy.join().unwrap();
        store.wait_handoff(Duration::from_secs(5)).await;
        assert!(!store.releasing() && !store.handoff_waiting());

        // A copy asked for while the writer frees is made after it.
        let turn = store.shared.arena_turn.lock().unwrap();
        let (made, seen) = mpsc::channel::<()>();
        let s3 = store.clone();
        let copy = std::thread::spawn(move || s3.copy_for_writer(move || made.send(()).unwrap()));
        assert!(seen.recv_timeout(Duration::from_millis(50)).is_err());
        drop(turn);
        seen.recv_timeout(Duration::from_secs(5)).unwrap();
        copy.join().unwrap();
    }

    #[tokio::test]
    async fn a_hung_disk_neither_blocks_callers_nor_looks_healthy() {
        // R27-03: submitting returns at once while the write hangs; the wait for durability
        // times out; health turns bad after STALE_AFTER; once the disk answers, the newest
        // snapshot is written, in order, and health comes back.
        let (write, gate, written) = gated();
        let store = StateStore::with_writer(temp("hung"), write);
        let t0 = now();
        let started = std::time::Instant::now();
        let first = store.submit(state(1), t0);
        tokio::time::sleep(Duration::from_millis(50)).await; // the writer takes it and hangs
        let _ = store.submit(state(2), t0);
        let last = store.submit(state(3), t0);
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "submit waited for the disk"
        );
        assert!(store
            .wait_durable(first, Duration::from_millis(100))
            .await
            .is_err());
        assert!(
            store.healthy(t0 + 1000),
            "a short wait is not yet a problem"
        );
        let late = t0 + STALE_AFTER.as_millis() as u64 + 1000;
        assert!(!store.healthy(late), "a hung write must turn health bad");

        release(&gate);
        store
            .wait_durable(last, Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(
            *written.lock().unwrap(),
            vec![1, 3],
            "coalesced, newest last"
        );
        assert_eq!(store.durable(), last);
        assert!(store.healthy(now()));
    }

    #[tokio::test]
    async fn finishing_an_older_write_does_not_refresh_pending_health() {
        let gates = Arc::new([
            (Mutex::new(false), std::sync::Condvar::new()),
            (Mutex::new(false), std::sync::Condvar::new()),
        ]);
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (entered_tx, entered_rx) = mpsc::channel();
        let (g, c) = (gates.clone(), calls.clone());
        let write: Arc<WriteFn> = Arc::new(move |path, snapshot| {
            let call = c.fetch_add(1, Ordering::SeqCst);
            entered_tx.send(call).unwrap();
            if let Some(gate) = g.get(call) {
                let mut open = gate.0.lock().unwrap();
                while !*open {
                    open = gate.1.wait(open).unwrap();
                }
            }
            save_state(path, snapshot)
        });
        let store = StateStore::with_writer(temp("pending-age"), write);
        // Synthetic old handoff times avoid sleeping through the health threshold.
        let t0 = now().saturating_sub(20_000);
        let first = store.submit(state(1), t0);
        assert_eq!(entered_rx.recv_timeout(Duration::from_secs(2)).unwrap(), 0);
        store.submit(state(2), t0 + 1000);
        let last = store.submit(state(3), t0 + 2000);
        release(&gates[0]);
        assert_eq!(entered_rx.recv_timeout(Duration::from_secs(2)).unwrap(), 1);
        let during_durable = store.durable();
        let age = store.pending_for(now());
        let healthy = store.healthy(now());
        let unknown = store
            .wait_durable(last, Duration::from_millis(30))
            .await
            .is_err();
        release(&gates[1]);
        store
            .wait_durable(last, Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(
            during_durable, first,
            "queued snapshot was advertised durable before its write"
        );
        assert!(
            age >= Duration::from_secs(19),
            "older completion reset the queued snapshot's age: {age:?}"
        );
        assert!(
            !healthy && unknown,
            "unfinished old work acquired a fresh health grace period"
        );
        assert_eq!(read_state(store.path()).unwrap().unwrap(), state(3));
        assert!(store.healthy(now()));
    }

    /// A change left in the table uncopied counts as pending from then, and the copy that
    /// takes it carries that age to the writer, past the completion of an older write (Codex
    /// finding cf6b0e5b on #83: a spaced copy left a change unwritten for 5.2 s, healthy, 0 s
    /// pending).
    #[tokio::test]
    async fn a_change_left_uncopied_is_pending_until_its_copy_is_written() {
        let gates = Arc::new([
            (Mutex::new(false), std::sync::Condvar::new()),
            (Mutex::new(false), std::sync::Condvar::new()),
        ]);
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (entered_tx, entered_rx) = mpsc::channel();
        let (g, c) = (gates.clone(), calls.clone());
        let write: Arc<WriteFn> = Arc::new(move |path, snapshot| {
            let call = c.fetch_add(1, Ordering::SeqCst);
            entered_tx.send(call).unwrap();
            if let Some(gate) = g.get(call) {
                let mut open = gate.0.lock().unwrap();
                while !*open {
                    open = gate.1.wait(open).unwrap();
                }
            }
            save_state(path, snapshot)
        });
        let store = StateStore::with_writer(temp("uncopied-age"), write);
        let t0 = now().saturating_sub(20_000);
        store.left_uncopied(t0);
        store.left_uncopied(t0 + 500);
        assert_eq!(
            store.pending_for(t0 + 1000),
            Duration::from_millis(1000),
            "an uncopied change counts from the first time it was left"
        );
        let first = store.submit(state(1), t0 + 2000);
        assert_eq!(entered_rx.recv_timeout(Duration::from_secs(2)).unwrap(), 0);
        assert_eq!(
            store.pending_for(t0 + 6000),
            Duration::from_millis(6000),
            "the copy carries the age of the change it took"
        );
        store.left_uncopied(t0 + 3000);
        let last = store.submit(state(2), t0 + 4000);
        release(&gates[0]);
        assert_eq!(entered_rx.recv_timeout(Duration::from_secs(2)).unwrap(), 1);
        store
            .wait_durable(first, Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(
            store.pending_for(t0 + 6000),
            Duration::from_millis(3000),
            "the queued copy kept the age of its uncopied change past the older write"
        );
        release(&gates[1]);
        store
            .wait_durable(last, Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(store.pending_for(now()), Duration::ZERO);
        assert!(store.healthy(now()));
    }

    #[tokio::test]
    async fn a_hung_writer_retains_only_the_latest_handoff_and_recovers_it() {
        let gate = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
        let (entered_tx, entered_rx) = mpsc::channel();
        let written = Arc::new(Mutex::new(Vec::new()));
        let (g, w) = (gate.clone(), written.clone());
        let write: Arc<WriteFn> = Arc::new(move |path, snapshot| {
            entered_tx.send(()).unwrap();
            let mut open = g.0.lock().unwrap();
            while !*open {
                open = g.1.wait(open).unwrap();
            }
            w.lock().unwrap().push(snapshot.operator_lifts.len());
            save_state(path, snapshot)
        });
        let store = StateStore::with_writer(temp("bounded-handoff"), write);
        let t0 = now();
        let first = store.submit(state(1), t0);
        entered_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        let started = std::time::Instant::now();
        let mut last = first;
        for n in 2..=400 {
            last = store.submit(state(n), t0 + n as u64);
        }
        let elapsed = started.elapsed();
        {
            let slot = store.shared.latest.lock().unwrap();
            let latest = slot.as_ref().unwrap();
            assert_eq!(latest.generation, last);
            assert_eq!(latest.state, state(400));
            assert_eq!(latest.since_ms, t0 + 2, "replacement renewed pending age");
        }
        let unknown = store
            .wait_durable(last, Duration::from_millis(30))
            .await
            .is_err();
        let before_durable = store.durable();
        release(&gate);
        store
            .wait_durable(last, Duration::from_secs(2))
            .await
            .unwrap();
        assert!(
            elapsed < Duration::from_secs(2),
            "handoff waited for the filesystem"
        );
        assert!(unknown && before_durable == 0);
        assert_eq!(*written.lock().unwrap(), vec![1, 400]);
        assert_eq!(read_state(store.path()).unwrap().unwrap(), state(400));
        assert!(store.healthy(now()));
    }

    #[tokio::test]
    async fn concurrent_submitters_preserve_the_latest_generation_and_snapshot_pair() {
        let gate = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
        let written = Arc::new(Mutex::new(Vec::new()));
        let (entered_tx, entered_rx) = mpsc::channel();
        let (g, w) = (gate.clone(), written.clone());
        let write: Arc<WriteFn> = Arc::new(move |_, snapshot| {
            entered_tx.send(()).unwrap();
            let mut open = g.0.lock().unwrap();
            while !*open {
                open = g.1.wait(open).unwrap();
            }
            w.lock().unwrap().push(snapshot.operator_lifts.len());
            Ok(())
        });
        let store = Arc::new(StateStore::with_writer(temp("concurrent-handoff"), write));
        store.submit(state(1), now());
        entered_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        let barrier = Arc::new(std::sync::Barrier::new(9));
        let mut senders = Vec::new();
        for n in 2..=9 {
            let (s, b) = (store.clone(), barrier.clone());
            senders.push(std::thread::spawn(move || {
                b.wait();
                (s.submit(state(n), now()), n)
            }));
        }
        barrier.wait();
        let expected = senders
            .into_iter()
            .map(|t| t.join().unwrap())
            .max_by_key(|(g, _)| *g)
            .unwrap();
        let recorded = {
            let slot = store.shared.latest.lock().unwrap();
            slot.as_ref()
                .map(|s| (s.generation, s.state.operator_lifts.len()))
        };
        release(&gate);
        store
            .wait_durable(expected.0, Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(recorded, Some(expected));
        assert_eq!(store.submitted(), expected.0);
        assert_eq!(store.durable(), expected.0);
        assert_eq!(written.lock().unwrap().last(), Some(&expected.1));
    }

    #[tokio::test]
    async fn a_failed_write_is_replaced_by_the_newest_queued_snapshot() {
        let gate = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
        let attempts = Arc::new(Mutex::new(Vec::new()));
        let (entered_tx, entered_rx) = mpsc::channel();
        let (g, a) = (gate.clone(), attempts.clone());
        let write: Arc<WriteFn> = Arc::new(move |path, snapshot| {
            let n = snapshot.operator_lifts.len();
            a.lock().unwrap().push(n);
            if n == 1 {
                entered_tx.send(()).unwrap();
                let mut open = g.0.lock().unwrap();
                while !*open {
                    open = g.1.wait(open).unwrap();
                }
                return Err(std::io::Error::other("first write refused"));
            }
            save_state(path, snapshot)
        });
        let store = StateStore::with_writer(temp("replace-failure"), write);
        let first = store.submit(state(1), now());
        entered_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        store.submit(state(2), now());
        let last = store.submit(state(3), now());
        let unknown = store
            .wait_durable(first, Duration::from_millis(30))
            .await
            .is_err();
        release(&gate);
        store
            .wait_durable(last, Duration::from_secs(2))
            .await
            .unwrap();
        assert!(unknown);
        assert_eq!(
            *attempts.lock().unwrap(),
            vec![1, 3],
            "failed predecessor or superseded snapshot was written again"
        );
        assert_eq!(store.durable(), last);
        assert_eq!(read_state(store.path()).unwrap().unwrap(), state(3));
        assert!(store.healthy(now()));
    }

    #[tokio::test]
    async fn a_failing_disk_is_retried_and_reported() {
        let fail = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let f = fail.clone();
        let write: Arc<WriteFn> = Arc::new(move |p: &Path, s: &Persisted| {
            if f.load(Ordering::SeqCst) {
                Err(std::io::Error::other("disk full"))
            } else {
                save_state(p, s)
            }
        });
        let path = temp("failing");
        let store = StateStore::with_writer(path.clone(), write);
        let generation = store.submit(state(2), now());
        let err = store
            .wait_durable(generation, Duration::from_millis(300))
            .await
            .unwrap_err();
        assert!(err.contains("disk full"), "{}", err);
        assert!(!store.healthy(now()));
        fail.store(false, Ordering::SeqCst);
        store
            .wait_durable(generation, Duration::from_secs(3))
            .await
            .unwrap();
        assert!(store.healthy(now()));
        assert_eq!(read_state(&path).unwrap().unwrap(), state(2));
    }

    #[test]
    fn restore_tells_fresh_corrupt_and_unreadable_apart() {
        let path = temp("restore");
        assert_eq!(read_state(&path), Ok(None), "no file: a first start");
        save_state(&path, &state(1)).unwrap();
        assert_eq!(read_state(&path), Ok(Some(state(1))));
        // What the node calls at startup reads the same file (review 2026-10-08: untested).
        assert_eq!(StateStore::new(path.clone()).read(), Ok(Some(state(1))));

        std::fs::write(&path, b"{ not json").unwrap();
        std::fs::write(path.with_extension("json.corrupt"), b"an earlier one").unwrap();
        match read_state(&path) {
            Err(Restore::Failed {
                kept: Some(kept), ..
            }) => {
                assert_eq!(
                    std::fs::read(&kept).unwrap(),
                    b"{ not json",
                    "the bytes are kept"
                );
                assert_eq!(
                    kept,
                    path.with_extension("json.corrupt.1"),
                    "the next free name"
                );
                assert_eq!(
                    std::fs::read(path.with_extension("json.corrupt")).unwrap(),
                    b"an earlier one",
                    "an earlier copy is not overwritten"
                );
            }
            other => panic!("expected a failed restore, got {:?}", other),
        }

        let dir = path.with_extension("dir");
        std::fs::create_dir_all(&dir).unwrap();
        assert!(
            matches!(read_state(&dir), Err(Restore::Failed { kept: None, .. })),
            "an unreadable path is a failure, not a first start"
        );
    }

    #[test]
    fn an_unreadable_state_file_is_kept_aside_and_survives_the_next_save() {
        use std::os::unix::fs::PermissionsExt;
        let path = temp("unreadable");
        save_state(&path, &state(1)).unwrap();
        let original = std::fs::read(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
        assert!(
            std::fs::read(&path).is_err(),
            "the witness needs a non-root user: mode 000 must make the file unreadable"
        );
        let kept = match read_state(&path) {
            Err(Restore::Failed { kept, .. }) => kept,
            other => panic!("expected a failed restore, got {:?}", other),
        };
        assert_eq!(
            kept,
            Some(path.with_extension("json.corrupt")),
            "an unreadable file is kept aside under the first free name"
        );
        save_state(&path, &state(2)).unwrap();
        let kept = path.with_extension("json.corrupt");
        std::fs::set_permissions(&kept, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            std::fs::read(&kept).unwrap(),
            original,
            "the kept bytes survive the next save"
        );
        assert_eq!(read_state(&path), Ok(Some(state(2))));
    }

    #[test]
    fn a_save_replaces_the_state_file_atomically_whatever_its_name() {
        use std::os::unix::fs::MetadataExt;
        let dir = temp("atomic");
        for name in ["state.json", "sokol.tmp"] {
            let path = dir.with_file_name(name);
            save_state(&path, &state(1)).unwrap();
            let before = std::fs::metadata(&path).unwrap().ino();
            save_state(&path, &state(2)).unwrap();
            assert_ne!(
                std::fs::metadata(&path).unwrap().ino(),
                before,
                "{}: a save renames a new file over the state, not rewrites it in place",
                name
            );
            assert_eq!(read_state(&path), Ok(Some(state(2))), "{}", name);
        }
    }

    #[test]
    fn another_schema_is_refused_by_name_and_an_unversioned_file_is_schema_1() {
        let path = temp("schema");
        save_state(&path, &state(2)).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(
            text.contains("\"schema\":1"),
            "the schema is written: {}",
            text
        );

        std::fs::write(&path, text.replace("\"schema\":1", "\"schema\":2")).unwrap();
        match read_state(&path) {
            Err(Restore::Failed { why, kept: Some(_) }) => {
                assert!(
                    why.contains("state schema 2, this build reads 1"),
                    "{}",
                    why
                )
            }
            other => panic!("expected a refused schema, got {:?}", other),
        }

        std::fs::write(&path, text.replace("\"schema\":1,", "")).unwrap();
        assert_eq!(
            read_state(&path).unwrap().unwrap(),
            state(2),
            "a file from before the field reads as schema 1"
        );
    }

    #[test]
    fn a_failed_restore_keeps_the_node_degraded_until_the_loss_is_accepted() {
        let store = StateStore::with_writer(temp("sticky"), Arc::new(save_state));
        assert!(store.healthy(now()));
        store.set_restore(Restore::Failed {
            why: "corrupt".into(),
            kept: None,
        });
        assert!(
            !store.healthy(now()),
            "R27-04: a failed restore looked healthy"
        );
        assert!(store.accept_loss());
        assert!(store.healthy(now()));
        assert!(!store.accept_loss(), "nothing left to accept");
    }
}
