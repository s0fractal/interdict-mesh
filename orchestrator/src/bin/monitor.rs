// Release builds abort on panic (panic = "abort"), so a panic reachable from input (a peer's
// frame, an IPC line, a trap connection, a file) stops the node. Outside tests, code must not
// be able to panic: no unwrap/expect, no unchecked indexing or slicing, no panic!-family macros.
// A provably safe exception is allowed locally, with its reason.
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::string_slice,
        clippy::panic,
        clippy::unreachable,
        clippy::todo,
        clippy::unimplemented
    )
)]
use std::collections::HashMap;
use std::io::{self, Write};
use std::net::Ipv4Addr;
use std::path::Path;
use std::process::Command;
use std::thread;
use std::time::Duration;

use common::audit_log::{verify_chain, AuditReader, ChainVerifyError};
use common::audit_record::{Kind, Record};
use orchestrator::limits::{CORRECTION_HORIZON_MS, FLUSH_WINDOW_MS, MAX_ENDS, MAX_FLUSHES};

const DB_FILE: &str = "/var/lib/interdict/audit.log";

#[derive(Debug, Clone)]
struct AuditEvent {
    seq: u64,
    ip: String,
    tier: String,
    payload_len: String,
    payload_snippet: String,
    #[allow(dead_code)]
    raw: String,
}

type Reader = AuditReader<io::BufReader<std::fs::File>>;

fn read_new_events(reader: &mut Option<Reader>, events: &mut Vec<AuditEvent>) -> io::Result<()> {
    let path = Path::new(DB_FILE);
    if !path.exists() {
        *reader = None;
        events.clear();
        return Ok(());
    }

    // A file smaller than what we already verified was replaced: start over.
    if let Some(r) = reader.as_ref() {
        if std::fs::metadata(path)?.len() < r.offset() {
            *reader = None;
            events.clear();
        }
    }
    let r = match reader {
        Some(r) => r,
        None => reader.insert(AuditReader::open(path)?),
    };

    loop {
        let record = match r.next_record() {
            Ok(Some(record)) => record,
            Ok(None) => break,
            Err(e) => return Err(io::Error::other(e.to_string())),
        };
        let data_len = record.payload.len();
        {
            let log_str = String::from_utf8_lossy(&record.payload)
                .chars()
                .filter(|c| common::text::visible(*c))
                .collect::<String>()
                .trim()
                .to_string();

            let (ip, tier, payload_len, payload_snippet) = display_fields(&log_str, data_len);

            events.push(AuditEvent {
                seq: record.seq,
                ip,
                tier,
                payload_len,
                payload_snippet,
                raw: log_str,
            });
        }
    }

    Ok(())
}

fn get_ebpf_active_blocks() -> Vec<String> {
    let output = Command::new("bpftool")
        .args(["map", "dump", "name", "BLOCKLIST_V4"])
        .output()
        .or_else(|_| {
            Command::new("sudo")
                .args(["bpftool", "map", "dump", "name", "BLOCKLIST_V4"])
                .output()
        });

    let mut banned_ips = Vec::new();
    if let Ok(out) = output {
        if out.status.success() {
            let stdout = String::from_utf8_lossy(&out.stdout);
            for line in stdout.lines() {
                if let Some((_, key_str)) = line.split_once("key:") {
                    let hex_bytes: Vec<u8> = key_str
                        .split_whitespace()
                        .filter_map(|s| u8::from_str_radix(s, 16).ok())
                        .collect();

                    if let Some([a, b, c, d]) = hex_bytes.get(4..8) {
                        let ip = format!("{}.{}.{}.{}", a, b, c, d);
                        banned_ips.push(ip);
                    }
                }
            }
        }
    }
    banned_ips
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

/// `monitor --verify [path]`: checks every retained segment and the active log as one chain.
/// Exit code 0 = verified retained chain, 1 = observed corruption, 2 = unverified (I/O).
/// Record the printed head somewhere the node cannot write
/// to make later rewrites of the whole chain detectable.
fn verify(path: &str) -> ! {
    match verify_chain(Path::new(path)) {
        Ok(s) => {
            println!(
                "OK {}: {} file(s), records {}..{}, head {}",
                path,
                s.segments,
                s.first_seq,
                s.next_seq,
                to_hex(&s.head)
            );
            std::process::exit(0);
        }
        Err(e @ ChainVerifyError::Broken { .. }) => {
            println!("BROKEN {}: {}", path, e);
            std::process::exit(1);
        }
        Err(e) => {
            println!("UNVERIFIED {}: {}", path, e);
            std::process::exit(2);
        }
    }
}

/// `monitor --dump [path]`: every verified record of the active file as
/// `<seq>\t<timestamp_ms>\t<payload>`, for scripts and investigations.
fn dump(path: &str) -> ! {
    let mut reader = match AuditReader::open(Path::new(path)) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("cannot open {}: {}", path, e);
            std::process::exit(1);
        }
    };
    let stdout = io::stdout();
    let mut out = stdout.lock();
    loop {
        match reader.next_record() {
            Ok(Some(r)) => {
                let text: String = String::from_utf8_lossy(&r.payload)
                    .chars()
                    .filter(|c| common::text::visible(*c))
                    .collect();
                let _ = writeln!(out, "{}\t{}\t{}", r.seq, r.timestamp_ms, text);
            }
            Ok(None) => std::process::exit(0),
            Err(e) => {
                eprintln!("{}: {}", path, e);
                std::process::exit(1);
            }
        }
    }
}

/// One `BLOCK_OUTCOME` record: packets dropped (`None`: unknown), seconds in force, cause.
fn parse_outcome(text: &str) -> Option<(Option<u64>, u64, String)> {
    let record = Record::parse(text);
    if record.kind() != Some(Kind::BlockOutcome.tag()) {
        return None;
    }
    let dropped = record.field("Dropped")?.parse().ok();
    let seconds = record.field("Seconds")?.parse().ok()?;
    Some((
        dropped,
        seconds,
        record.text().unwrap_or("unknown").to_string(),
    ))
}

/// Groups causes by what decided them, not by the details that vary between decisions: the
/// text before a parenthesis (CrowdSec appends the remaining duration), at most 80 characters.
fn cause_key(cause: &str) -> String {
    let base = cause.split(" (").next().unwrap_or(cause).trim();
    base.chars().take(80).collect()
}

#[derive(Default, Debug, PartialEq)]
struct CauseStats {
    blocks: u64,
    dropped_nothing: u64,
    unknown: u64,
    packets: u64,
    seconds: Vec<u64>,
}

fn summarize<'a>(records: impl Iterator<Item = &'a str>) -> Vec<(String, CauseStats)> {
    let mut by: std::collections::BTreeMap<String, CauseStats> = Default::default();
    for text in records {
        let Some((dropped, seconds, cause)) = parse_outcome(text) else {
            continue;
        };
        let s = by.entry(cause_key(&cause)).or_default();
        s.blocks += 1;
        match dropped {
            Some(0) => s.dropped_nothing += 1,
            Some(n) => s.packets = s.packets.saturating_add(n),
            None => s.unknown += 1,
        }
        s.seconds.push(seconds);
    }
    let mut out: Vec<(String, CauseStats)> = by.into_iter().collect();
    out.sort_by(|a, b| b.1.blocks.cmp(&a.1.blocks).then(a.0.cmp(&b.0)));
    out
}

/// `monitor --outcomes [path]`: what the node's blocks did, by the decision behind them, over
/// the whole retained audit chain. Evidence for reviewing detectors and TTLs, not a verdict.
/// A log that is not there or whose chain is broken is said, never shown as fewer blocks.
fn outcomes(path: &str) -> ! {
    let records = match chain_records(path) {
        Ok(records) => records,
        Err(why) => {
            eprintln!("no outcomes: {why}");
            std::process::exit(1);
        }
    };
    let rows = summarize(records.iter().map(|(_, text)| text.as_str()));
    println!(
        "{:>7} {:>9} {:>11} {:>9}  cause",
        "blocks", "idle %", "packets", "median s"
    );
    for (cause, s) in rows {
        let mut secs = s.seconds.clone();
        secs.sort_unstable();
        let median = secs.get(secs.len() / 2).copied().unwrap_or(0);
        println!(
            "{:>7} {:>8.0}% {:>11} {:>9}  {}",
            s.blocks,
            100.0 * s.dropped_nothing as f64 / s.blocks.max(1) as f64,
            s.packets,
            median,
            cause
        );
    }
    std::process::exit(0)
}

/// Who asked for a block, from a decision's reason or an outcome's cause: a detector's name
/// (`suricata: …`), `trap`, `telemetry`, `peer <id>`, `operator` or `static`.
fn source_of(text: &str) -> String {
    let text = text.strip_prefix("detector: ").unwrap_or(text);
    if let Some(rest) = text.strip_prefix("peer ") {
        return format!("peer {}", rest.split(':').next().unwrap_or("").trim());
    }
    for (prefix, source) in [
        ("operator", "operator"),
        ("static", "static"),
        ("Decoy TCP trap hit", "trap"),
        ("Unix IPC DROP_IMMEDIATE", "trap"),
        ("eBPF XDP probe drop", "telemetry"),
    ] {
        if text.starts_with(prefix) {
            return source.to_string();
        }
    }
    match text.split_once(": ") {
        Some((name, _))
            if !name.is_empty()
                && name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') =>
        {
            name.to_string()
        }
        _ => "other".to_string(),
    }
}

/// How a block left the kernel map, from the record that preceded its outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ended {
    Expired,
    /// The operator lifted it; the duration (ms, `None`: permanent) of the block it lifted, as
    /// known at the lift: a later decision on the address must not re-date the correction
    /// (review of #86, finding 28661d98a486).
    OperatorLift(Option<u64>),
    SourceRetraction,
    /// Released because its target became protected (BLOCK_RELEASED_PROTECTED).
    Protected,
}

/// Whether an end is an operator correction, for the gate: any operator lift (early or late:
/// the lifted block's duration is not known from the log when several sources claim the
/// target) or a release because the target became protected.
fn corrects(how: Ended) -> bool {
    matches!(how, Ended::OperatorLift(_) | Ended::Protected)
}

/// Per target: how a block ended, when that was written, and when it happened on the node's
/// table clock (`At:`), if the record says.
type Ends = HashMap<String, std::collections::VecDeque<(Ended, u64, Option<u64>)>>;

/// Appends to a queue kept at most `max` long, the oldest dropped first.
/// Whether an item was dropped to make room.
fn push_bounded<T>(queue: &mut std::collections::VecDeque<T>, item: T, max: usize) -> bool {
    let mut dropped = false;
    while queue.len() >= max {
        if queue.pop_front().is_none() {
            break;
        }
        dropped = true;
    }
    queue.push_back(item);
    dropped
}

/// Records how a target's block ended, keeping at most MAX_ENDS per target (the oldest dropped).
/// Keeps a correction for the gate (an operator lift or a protected release), forgetting the
/// target's corrections past CORRECTION_HORIZON_MS; whether one still within it was dropped
/// for room (MAX_ENDS), which leaves the gate unable to judge.
fn note_correction(
    corrections: &mut Ends,
    ip: String,
    how: Ended,
    at: u64,
    event: Option<u64>,
) -> bool {
    let kept = corrections.entry(ip).or_default();
    while kept
        .front()
        .is_some_and(|(_, written, _)| written.saturating_add(CORRECTION_HORIZON_MS) < at)
    {
        kept.pop_front();
    }
    push_bounded(kept, (how, at, event), MAX_ENDS)
}

/// Whether an older end was dropped to make room.
fn push_end(ended: &mut Ends, ip: String, how: Ended, at: u64, event: Option<u64>) -> bool {
    push_bounded(ended.entry(ip).or_default(), (how, at, event), MAX_ENDS)
}

/// Whether a flush releases blocks of this cause: OPERATOR_FLUSH only detector claims (local,
/// trap, telemetry, peers), OPERATOR_FLUSH_ALL also the operator's; never static ones.
fn flush_releases(all: bool, cause: &str) -> bool {
    !cause.starts_with("static") && (all || !cause.starts_with("operator"))
}

/// A new decision on a target this soon after the operator lifted it is a relapse: the human
/// and the detector disagree. Only this node's own decisions count: a peer's MESH_BLOCK record
/// does not name its issuer, so it cannot be matched to the `peer <id>` row.
const RELAPSE_MS: u64 = 10 * 60 * 1000;

/// What a source's blocks became (ROADMAP: regret, measured, not optimized). Regret is a lower
/// bound of harm: a block that hurt someone who never complained leaves no trace here.
#[derive(Default, Debug, PartialEq, Eq)]
struct Regret {
    /// Blocks that left the map (one per BLOCK_OUTCOME).
    blocks: u64,
    /// Dropped nothing: cost a slot and a broadcast, did nothing (idle, not wrong).
    idle: u64,
    unknown: u64,
    packets: u64,
    /// The operator lifted it in the first half of its duration, or a permanent one: a
    /// correction. Later lifts are counted apart: often a cleanup after the attack.
    lifted_early: u64,
    lifted_late: u64,
    /// A new decision of the same source on the same target within RELAPSE_MS of a lift.
    relapses: u64,
    /// Ended within FLUSH_WINDOW_MS after an operator flush that releases blocks of its kind,
    /// with no other end recorded: incident response.
    flushed: u64,
    /// Released because its target became protected.
    protected: u64,
    /// Taken back by its source: a detector's retraction (with CrowdSec also a timed
    /// decision's expiry) or a peer's (MESH_UNBLOCK).
    retracted: u64,
    expired: u64,
    /// Ended otherwise (quorum, envelope, protected set, a newer decision, a restart).
    other: u64,
    /// Disjoint 3-way partition of `blocks` for `common::shadow::evaluate`:
    /// operator-corrected or `Dropped:0`. Corrected, for the gate, means the operator acted on
    /// the block within its lifetime: any lift of its target, a flush of its kind, or a release
    /// of its target as protected (`corrects`), whichever end the columns above attribute.
    shadow_regret: u64,
    /// Uncorrected blocks with `Dropped:unknown`.
    shadow_unknown: u64,
    /// Uncorrected blocks confirmed to have dropped `>= 1` packet.
    shadow_useful: u64,
    /// Outcomes whose entry only observed (`Mode:observe`, ADR-0035): its `Dropped` counts what
    /// it would have dropped. Shown beside the verdict (`--shadow-verdicts`), not part of it.
    observed: u64,
}

#[cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "the report reads regret_counted; pinned witnesses call regret"
    )
)]
fn regret<'a>(records: impl Iterator<Item = (u64, &'a str)>) -> Vec<(String, Regret)> {
    regret_counted(records).0
}

/// `regret`, and how many records the gate cannot judge a source without: corrections the
/// reader's history dropped past its bounds (MAX_ENDS, MAX_FLUSHES), and outcomes without
/// their event times (`Applied`, `Removed`), whose lifetime the write times cannot bound
/// (review of #86, findings 85b9322423f1 and 6b65bcabbe81).
fn regret_counted<'a>(
    records: impl Iterator<Item = (u64, &'a str)>,
) -> (Vec<(String, Regret)>, u64) {
    let mut unjudged = 0u64;
    let mut by: std::collections::BTreeMap<String, Regret> = Default::default();
    // Per target: the last decision's duration (ms; None: permanent) and source, the record
    // that ended its block, and when the operator last lifted it.
    let mut decided: HashMap<String, (Option<u64>, String)> = HashMap::new();
    // Per target, the ends recorded and not yet matched to an outcome, oldest first: a block
    // ends once and its outcome follows, so an outcome takes the earliest end within its own
    // lifetime. One end per target let a later block's end overwrite an earlier correction
    // (review of #86, finding ed2a909e6dd0). At most MAX_ENDS per target, the oldest dropped.
    let mut ended: Ends = HashMap::new();
    // The gate's own history of corrections per target, never consumed by an outcome: the
    // table above takes one end per outcome, and that must not take a correction away from a
    // later outcome it also covers (finding dd896e83dacc).
    let mut corrections: Ends = HashMap::new();
    let mut lifted: HashMap<String, (u64, String)> = HashMap::new();
    // The last flush: when, and whether it was FLUSH_ALL.
    let mut flushed_at: Option<(u64, bool)> = None;
    // Every flush, for the gate: a later flush must not hide an earlier one (finding
    // f56c9d01ffef). At most MAX_FLUSHES.
    let mut flushes: std::collections::VecDeque<(u64, bool, Option<u64>)> =
        std::collections::VecDeque::new();
    for (at, text) in records {
        // One reading of the record (common::audit_record): its fields never come out of the
        // free-text reason, which a detector writes.
        let record = Record::parse(text);
        let ip = record.field("IP").map(str::to_string);
        // When it happened on the node's table clock, where the record says (`At:`).
        let event = record.field("At").and_then(|v| v.parse::<u64>().ok());
        match (record.kind().map(|t| t.kind), ip) {
            (Some(Kind::DynamicBlock | Kind::BlockPending), Some(ip)) => {
                let reason = record.text().unwrap_or("");
                let source = source_of(reason);
                let ttl = record
                    .field("TTL")
                    .and_then(|t| t.strip_suffix('s'))
                    .and_then(|s| s.parse::<u64>().ok())
                    .map(|s| s.saturating_mul(1000));
                if let Some((lift_at, by_source)) = lifted.remove(&ip) {
                    if by_source == source && at.saturating_sub(lift_at) <= RELAPSE_MS {
                        by.entry(source.clone()).or_default().relapses += 1;
                    }
                }
                decided.insert(ip, (ttl, source));
            }
            (Some(Kind::OperatorUnban), Some(ip)) => {
                let ttl = decided.get(&ip).and_then(|(ttl, _)| *ttl);
                push_end(&mut ended, ip.clone(), Ended::OperatorLift(ttl), at, event);
                unjudged += u64::from(note_correction(
                    &mut corrections,
                    ip,
                    Ended::OperatorLift(ttl),
                    at,
                    event,
                ));
            }
            (Some(Kind::DetectorRetract), Some(ip)) if record.field("Result") == Some("lifted") => {
                push_end(&mut ended, ip, Ended::SourceRetraction, at, event);
            }
            // A peer took back its claims on the target (review of #170: ignored before, so a
            // later unrelated flush took the credit).
            (Some(Kind::MeshUnblock), Some(ip)) => {
                push_end(&mut ended, ip, Ended::SourceRetraction, at, event);
            }
            (Some(Kind::BlockExpired), Some(ip)) => {
                push_end(&mut ended, ip, Ended::Expired, at, event);
            }
            (Some(Kind::BlockReleasedProtected), Some(ip)) => {
                push_end(&mut ended, ip.clone(), Ended::Protected, at, event);
                unjudged += u64::from(note_correction(
                    &mut corrections,
                    ip,
                    Ended::Protected,
                    at,
                    event,
                ));
            }
            (Some(kind @ (Kind::OperatorFlush | Kind::OperatorFlushAll)), _) => {
                let all = kind == Kind::OperatorFlushAll;
                // `Released` counts targets the kernel let go of now; the flush lifted the
                // claims either way, and a deletion that failed is retried later, its outcome
                // then a corrected block: the gate keeps every flush (finding a464049e15ec).
                // The table's flush attribution keeps to those that released something.
                if record.field("Released").is_some_and(|n| n != "0") {
                    flushed_at = Some((at, all));
                }
                unjudged += u64::from(push_bounded(&mut flushes, (at, all, event), MAX_FLUSHES));
            }
            (Some(Kind::BlockOutcome), Some(ip)) => {
                let Some((dropped, seconds, cause)) = parse_outcome(text) else {
                    // An outcome that does not read is a block whose effect is unknown, not
                    // one that never happened: the gate counts it as such.
                    let s = by
                        .entry(source_of(record.text().unwrap_or("")))
                        .or_default();
                    s.blocks += 1;
                    s.unknown += 1;
                    s.shadow_unknown += 1;
                    continue;
                };
                let source = source_of(&cause);
                let since = at.saturating_sub(seconds.saturating_mul(1000).saturating_add(1000));
                let s = by.entry(source.clone()).or_default();
                s.blocks += 1;
                if record.field("Mode") == Some("observe") {
                    s.observed += 1;
                }
                match dropped {
                    Some(0) => s.idle += 1,
                    Some(n) => s.packets = s.packets.saturating_add(n),
                    None => s.unknown += 1,
                }
                let mut corrected = false;
                // For the gate a correction is not attributed, it is seen: any operator lift of
                // the target, any flush that releases its kind, or a release because the target
                // became protected, anywhere within this block's lifetime makes the outcome
                // regret, whichever end the table below gives it. Which record ended which
                // block is a guess from the log (findings 28661d98a486, ed2a909e6dd0 and
                // 7148739ee469 on #86 were three forms of it); the gate must not depend on it.
                // A flush names no target: one that releases blocks of this cause, within the
                // block's lifetime, released it (finding 69564aa822c5).
                // The block's lifetime on the node's table clock (`Applied`..`Removed`), the
                // clock of every correction's `At:`. An outcome without it is not judged: the
                // write times lag the events by the tick and the audit queue.
                let life = record
                    .field("Applied")
                    .and_then(|v| v.parse::<u64>().ok())
                    .zip(record.field("Removed").and_then(|v| v.parse::<u64>().ok()));
                if life.is_none() {
                    unjudged += 1;
                }
                let within = |when: Option<u64>| {
                    life.zip(when)
                        .is_some_and(|((applied, removed), e)| e >= applied && e <= removed)
                };
                let flush_seen = flushes
                    .iter()
                    .any(|&(_, all, e)| within(e) && flush_releases(all, &cause));
                // Every correction the node writes carries `At:`. One without it (a writer
                // before 2026-12-01 for protected releases) cannot be dated against this
                // lifetime: the gate does not judge on it (finding 3d29311916e2).
                let correction_seen = flush_seen
                    || corrections.get(&ip).is_some_and(|ends| {
                        ends.iter().any(|(how, _, e)| corrects(*how) && within(*e))
                    });
                let undated_flush = flushes.iter().any(|&(written, all, e)| {
                    e.is_none() && written <= at && flush_releases(all, &cause)
                });
                if undated_flush
                    || corrections.get(&ip).is_some_and(|ends| {
                        ends.iter()
                            .any(|(_, written, e)| e.is_none() && *written <= at)
                    })
                {
                    unjudged += 1;
                }
                let own = ended.get_mut(&ip).and_then(|ends| {
                    // Ends before this block's start belonged to blocks whose outcome is not in
                    // the log: dropped, never given to this one.
                    while ends.front().is_some_and(|(_, when, _)| *when < since) {
                        ends.pop_front();
                    }
                    ends.pop_front()
                });
                match own {
                    Some((Ended::OperatorLift(ttl), when, _)) => {
                        if ttl.is_none_or(|ttl| seconds.saturating_mul(2000) < ttl) {
                            s.lifted_early += 1;
                            corrected = true;
                        } else {
                            s.lifted_late += 1;
                        }
                        lifted.insert(ip, (when, source));
                    }
                    Some((Ended::SourceRetraction, _, _)) => s.retracted += 1,
                    Some((Ended::Expired, _, _)) => s.expired += 1,
                    Some((Ended::Protected, _, _)) => {
                        s.protected += 1;
                        corrected = true;
                    }
                    None if flushed_at.is_some_and(|(f, all)| {
                        f >= since
                            && at.saturating_sub(f) <= FLUSH_WINDOW_MS
                            && flush_releases(all, &cause)
                    }) =>
                    {
                        s.flushed += 1;
                        corrected = true;
                    }
                    None => s.other += 1,
                }
                if corrected || correction_seen || dropped == Some(0) {
                    s.shadow_regret += 1;
                } else if dropped.is_none() {
                    s.shadow_unknown += 1;
                } else {
                    s.shadow_useful += 1;
                }
            }
            _ => {}
        }
    }
    let mut out: Vec<(String, Regret)> = by.into_iter().collect();
    out.sort_by(|a, b| b.1.blocks.cmp(&a.1.blocks).then(a.0.cmp(&b.0)));
    (out, unjudged)
}

/// Every record of the retained audit chain, oldest first, with its timestamp. The whole chain
/// is verified first, as for `--replay`: a missing file, a broken chain or a record that does
/// not read is an error naming the file, never a shorter report. A final record still being
/// written ends the reading, as it ends every reader of a live log.
fn chain_records(path: &str) -> Result<Vec<(u64, String)>, String> {
    chain_with_summary(path).map(|(records, _)| records)
}

/// `chain_records`, with the summary of the chain they were read from: its head and sequence
/// numbers name exactly which records a verdict was computed on (ADR-0036).
fn chain_with_summary(
    path: &str,
) -> Result<(Vec<(u64, String)>, common::audit_log::ChainSummary), String> {
    // Read in the same pass that verifies chains and segment joins (ADR-0026).
    let mut records = Vec::new();
    let summary = common::audit_log::visit_chain(Path::new(path), |r| {
        records.push((
            r.timestamp_ms,
            String::from_utf8_lossy(&r.payload).into_owned(),
        ));
    })
    .map_err(|e| e.to_string())?;
    Ok((records, summary))
}

impl Regret {
    fn shadow_counts(&self) -> common::shadow::ShadowCounts {
        common::shadow::ShadowCounts {
            blocks: self.blocks,
            regret_blocks: self.shadow_regret,
            unknown_blocks: self.shadow_unknown,
            useful_blocks: self.shadow_useful,
        }
    }
}

/// Parse `[path] [--shadow-gate MIN_DECISIONS MIN_USEFUL NUM/DEN]` after `--regret`.
fn parse_regret_args(
    args: &[String],
) -> Result<(String, Option<common::shadow::ShadowPolicy>), String> {
    let mut path: Option<String> = None;
    let mut gate: Option<common::shadow::ShadowPolicy> = None;
    let mut i = 2usize;
    while let Some(arg) = args.get(i) {
        if arg == "--shadow-gate" {
            if gate.is_some() {
                return Err("--shadow-gate given more than once".to_string());
            }
            let min_dec = args
                .get(i + 1)
                .ok_or_else(|| "usage: --shadow-gate MIN_DECISIONS MIN_USEFUL NUM/DEN".to_string())?
                .parse::<u64>()
                .map_err(|_| "MIN_DECISIONS must be an unsigned integer".to_string())?;
            let min_use = args
                .get(i + 2)
                .ok_or_else(|| "usage: --shadow-gate MIN_DECISIONS MIN_USEFUL NUM/DEN".to_string())?
                .parse::<u64>()
                .map_err(|_| "MIN_USEFUL must be an unsigned integer".to_string())?;
            let ratio = args.get(i + 3).ok_or_else(|| {
                "usage: --shadow-gate MIN_DECISIONS MIN_USEFUL NUM/DEN".to_string()
            })?;
            let (num_s, den_s) = ratio
                .split_once('/')
                .ok_or_else(|| "ratio must be NUM/DEN".to_string())?;
            let num = num_s
                .parse::<u64>()
                .map_err(|_| "NUM must be an unsigned integer".to_string())?;
            let den = den_s
                .parse::<u64>()
                .map_err(|_| "DEN must be an unsigned integer".to_string())?;
            let pol = common::shadow::ShadowPolicy {
                min_decisions: min_dec,
                min_useful_blocks: min_use,
                max_regret_num: num,
                max_regret_den: den,
            };
            if !common::shadow::valid_policy(pol) {
                return Err(
                    "invalid shadow policy: require MIN_DECISIONS>=1, MIN_USEFUL>=1, 0<=NUM<=DEN, DEN>=1"
                        .to_string(),
                );
            }
            gate = Some(pol);
            i += 4;
        } else if !arg.starts_with('-') && path.is_none() {
            path = Some(arg.clone());
            i += 1;
        } else {
            return Err(format!("unexpected argument: {arg}"));
        }
    }
    Ok((path.unwrap_or_else(|| DB_FILE.to_string()), gate))
}

/// The shadow gate's verdict for every source when the audit chain declares lost records.
const AUDIT_GAP: &str = "AUDIT_GAP";

/// What keeps the gate from judging any source: records the chain declares lost, and the
/// records `regret_counted` could not judge.
fn gate_gaps(records: &[(u64, String)], unjudged: u64) -> u64 {
    records
        .iter()
        .filter(|(_, t)| {
            matches!(
                Record::parse(t).kind().map(|k| k.kind),
                Some(Kind::AuditLost | Kind::AuditQueueOverflow | Kind::OutcomesLost)
            )
        })
        .count() as u64
        + unjudged
}

/// The gate's verdict on one source: `AUDIT_GAP` while anything keeps it from judging.
fn gate_verdict(pol: common::shadow::ShadowPolicy, r: &Regret, gaps: u64) -> &'static str {
    if gaps > 0 {
        AUDIT_GAP
    } else {
        common::shadow::evaluate(pol, r.shadow_counts()).as_str()
    }
}

/// `monitor --shadow-verdicts [path] --shadow-gate MIN_DECISIONS MIN_USEFUL NUM/DEN`: the gate's
/// verdict for every source as one JSON document, with the chain it was computed on (ADR-0036).
/// For `scripts/shadow-bridge.py`, which files it as signed records; it decides nothing itself.
fn run_shadow_verdicts(args: &[String], out: &mut impl Write, err: &mut impl Write) -> i32 {
    let (path, pol) = match parse_regret_args(args) {
        Ok((path, Some(pol))) => (path, pol),
        Ok((_, None)) => {
            let _ = writeln!(
                err,
                "no shadow verdicts: --shadow-gate MIN_DECISIONS MIN_USEFUL NUM/DEN is required"
            );
            return 2;
        }
        Err(why) => {
            let _ = writeln!(err, "no shadow verdicts: {why}");
            return 2;
        }
    };
    let (records, summary) = match chain_with_summary(&path) {
        Ok(read) => read,
        Err(why) => {
            let _ = writeln!(err, "no shadow verdicts: {why}");
            return 1;
        }
    };
    let (rows, unjudged) = regret_counted(records.iter().map(|(at, t)| (*at, t.as_str())));
    let gaps = gate_gaps(&records, unjudged);
    let sources: Vec<serde_json::Value> = rows
        .iter()
        .map(|(source, r)| {
            let c = r.shadow_counts();
            serde_json::json!({
                "source": source,
                "verdict": gate_verdict(pol, r, gaps),
                "blocks": c.blocks,
                "useful": c.useful_blocks,
                "regret": c.regret_blocks,
                "unknown": c.unknown_blocks,
                "observed": r.observed,
            })
        })
        .collect();
    let doc = serde_json::json!({
        "format": SHADOW_VERDICTS_FORMAT,
        "audit": {
            "head": to_hex(&summary.head),
            "first_seq": summary.first_seq,
            "next_seq": summary.next_seq,
            "segments": summary.segments,
        },
        "policy": {
            "min_decisions": pol.min_decisions,
            "min_useful": pol.min_useful_blocks,
            "max_regret_num": pol.max_regret_num,
            "max_regret_den": pol.max_regret_den,
        },
        "gaps": gaps,
        "sources": sources,
    });
    match writeln!(out, "{doc}") {
        Ok(()) => 0,
        Err(why) => {
            let _ = writeln!(err, "no shadow verdicts: {why}");
            1
        }
    }
}

/// The version of `--shadow-verdicts`' output: a reader refuses any other.
const SHADOW_VERDICTS_FORMAT: &str = "interdict-shadow-verdicts/1";

fn shadow_verdicts(args: &[String]) -> ! {
    let code = run_shadow_verdicts(args, &mut io::stdout(), &mut io::stderr());
    std::process::exit(code)
}

fn run_regret_report(args: &[String], out: &mut impl Write, err: &mut impl Write) -> i32 {
    let (path, gate) = match parse_regret_args(args) {
        Ok(parsed) => parsed,
        Err(why) => {
            let _ = writeln!(err, "no regret report: {why}");
            return 2;
        }
    };
    let records = match chain_records(&path) {
        Ok(records) => records,
        Err(why) => {
            let _ = writeln!(err, "no regret report: {why}");
            return 1;
        }
    };
    let (rows, unjudged) = regret_counted(records.iter().map(|(at, t)| (*at, t.as_str())));
    let _ = writeln!(
        out,
        "{:>7} {:>7} {:>11} {:>8} {:>7} {:>8} {:>8} {:>9} {:>8} {:>9} {:>6}  source",
        "blocks",
        "idle %",
        "packets",
        "lifted",
        "late",
        "relapse",
        "flushed",
        "retracted",
        "expired",
        "protected",
        "other"
    );
    for (source, r) in &rows {
        let _ = writeln!(
            out,
            "{:>7} {:>6.0}% {:>11} {:>8} {:>7} {:>8} {:>8} {:>9} {:>8} {:>9} {:>6}  {}",
            r.blocks,
            100.0 * r.idle as f64 / r.blocks.max(1) as f64,
            r.packets,
            r.lifted_early,
            r.lifted_late,
            r.relapses,
            r.flushed,
            r.retracted,
            r.expired,
            r.protected,
            r.other,
            source
        );
    }
    let _ = writeln!(
        out,
        "lifted: by the operator in the first half of the block's duration (a correction); late:\n\
         after it (often a cleanup). Regret is a lower bound: harm nobody reported is not here."
    );
    if let Some(pol) = gate {
        // Unknown is unknown: a chain that declares lost records may have lost the corrections
        // too, so no source is judged on it (review of #86, finding a09d7730048a).
        let gaps = gate_gaps(&records, unjudged);
        let _ = writeln!(
            out,
            "\nshadow-to-action gate (min_decisions={}, min_useful={}, max_regret={}/{}):",
            pol.min_decisions, pol.min_useful_blocks, pol.max_regret_num, pol.max_regret_den
        );
        let _ = writeln!(
            out,
            "{:>7} {:>8} {:>8} {:>8}  {:<22}  source",
            "blocks", "useful", "regret", "unknown", "verdict"
        );
        for (source, r) in &rows {
            let counts = r.shadow_counts();
            let verdict = gate_verdict(pol, r, gaps);
            let _ = writeln!(
                out,
                "{:>7} {:>8} {:>8} {:>8}  {:<22}  {}",
                counts.blocks,
                counts.useful_blocks,
                counts.regret_blocks,
                counts.unknown_blocks,
                verdict,
                source
            );
        }
        if gaps > 0 {
            let _ = writeln!(
                out,
                "{AUDIT_GAP}: the audit chain declares lost records or outcomes, or holds outcomes the gate cannot date or corrections past its history ({gaps} in all); no source is judged on it."
            );
        }
        let _ = writeln!(
            out,
            "advisory only: promotion from observe to active blocking requires an explicit owner change."
        );
    }
    0
}

/// `monitor --regret [path] [--shadow-gate MIN_DECISIONS MIN_USEFUL NUM/DEN]`: by source, what its
/// blocks became; corrections by the operator and blocks that did nothing, beside the packets they
/// dropped. Measured, not an automatic authority change.
fn regret_report(args: &[String]) -> ! {
    let code = run_regret_report(args, &mut io::stdout(), &mut io::stderr());
    std::process::exit(code)
}

/// What the command line asks for.
#[derive(Debug, PartialEq, Eq)]
enum Mode<'a> {
    Live,
    Verify(&'a str),
    Dump(&'a str),
    Outcomes(&'a str),
    Regret,
    ShadowVerdicts,
}

/// `None`: no mode of the monitor. A mistyped option, or a path alone, opened the live view of
/// this node's own log.
fn mode<'a>(given: &[&'a str]) -> Option<Mode<'a>> {
    Some(match given {
        [] => Mode::Live,
        ["--verify"] => Mode::Verify(DB_FILE),
        ["--verify", path] => Mode::Verify(path),
        ["--dump"] => Mode::Dump(DB_FILE),
        ["--dump", path] => Mode::Dump(path),
        ["--outcomes"] => Mode::Outcomes(DB_FILE),
        ["--outcomes", path] => Mode::Outcomes(path),
        ["--regret", ..] => Mode::Regret,
        ["--shadow-verdicts", ..] => Mode::ShadowVerdicts,
        _ => return None,
    })
}

fn main() -> io::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let given: Vec<&str> = args.iter().skip(1).map(String::as_str).collect();
    match mode(&given) {
        Some(Mode::Live) => {} // below
        Some(Mode::Verify(path)) => verify(path),
        Some(Mode::Dump(path)) => dump(path),
        Some(Mode::Outcomes(path)) => outcomes(path),
        Some(Mode::Regret) => regret_report(&args),
        Some(Mode::ShadowVerdicts) => shadow_verdicts(&args),
        None => {
            eprintln!(
                "usage: monitor [--verify | --dump | --outcomes | --regret | --shadow-verdicts [AUDIT_LOG]]; \
                 without arguments, the live view of {DB_FILE}"
            );
            std::process::exit(2);
        }
    }

    let mut reader: Option<Reader> = None;
    let mut events: Vec<AuditEvent> = Vec::new();
    let mut read_error: Option<String> = None;

    loop {
        read_error = read_new_events(&mut reader, &mut events)
            .err()
            .map(|e| e.to_string())
            .or(read_error);

        let total_attacks = events.len();
        let mut unique_ips = HashMap::new();
        let mut tiers_counter = HashMap::new();

        for ev in &events {
            *unique_ips.entry(ev.ip.clone()).or_insert(0) += 1;
            *tiers_counter.entry(ev.tier.clone()).or_insert(0) += 1;
        }

        let ebpf_blocks = get_ebpf_active_blocks();

        print!("\x1B[H\x1B[2J");
        io::stdout().flush()?;

        println!("==================================================================");
        println!("     INTERDICT-MESH: RUST NATIVE SECURITY & EBPF TELEMETRY       ");
        println!("==================================================================");

        if let Some(err) = &read_error {
            println!("[!] AUDIT LOG VERIFICATION FAILED: {}", err);
        }
        println!("[*] Total Intercepted Attacks (audit) : {}", total_attacks);
        println!(
            "[*] Unique Attacker IPs Logged         : {}",
            unique_ips.len()
        );
        println!(
            "[*] Active eBPF XDP Kernel Drops (IPs) : {}",
            ebpf_blocks.len()
        );

        println!("\n--- Active eBPF Kernel Blocklist (BLOCKLIST_V4) ---");
        if ebpf_blocks.is_empty() {
            println!("    (No active IP blocks in kernel XDP map yet)");
        } else {
            for ip in &ebpf_blocks {
                println!("    [XDP_DROP] Blocked IP -> {}", ip);
            }
        }

        println!("\n--- Trident Tier Distribution ---");
        for (tier, count) in &tiers_counter {
            println!("    {:<25} : {}", tier, count);
        }

        println!("\n--- Live Captured Attack Payloads (audit log) ---");
        println!(
            "{:<6} | {:<15} | {:<18} | {:<6} | {:<20}",
            "SEQ", "IP ADDRESS", "TIER", "LEN", "PAYLOAD SNIPPET"
        );
        println!("{}", "-".repeat(78));

        let start = events.len().saturating_sub(8);

        for ev in events.iter().skip(start) {
            println!(
                "{:<6} | {:<15} | {:<18.18} | {:<6} | {:<20.20}",
                ev.seq, ev.ip, ev.tier, ev.payload_len, ev.payload_snippet
            );
        }

        println!("\n[Press Ctrl+C to exit]");
        thread::sleep(Duration::from_secs(2));
    }
}

/// What the TUI shows for one audit record: IP, tier, length and snippet. They come from the
/// header before a terminal `|VEC=` only, and the first match wins: the vector is what a client
/// (a trap's attacker) controls, as for the operator (OPERATOR-T1). Earlier the last `TIER=` or
/// `IP=` anywhere won, so typed `|TIER=…|IP=…` chose what this view showed.
fn display_fields(log_str: &str, data_len: usize) -> (String, String, String, String) {
    let header = log_str.split_once("|VEC=").map_or(log_str, |(h, _)| h);
    let parts: Vec<&str> = header.split('|').collect();
    let field = |keys: &[&str]| {
        parts
            .iter()
            .find_map(|p| keys.iter().find_map(|k| p.trim().strip_prefix(k)))
            .map(str::to_string)
    };
    let tier = field(&["TIER="]).unwrap_or_else(|| {
        parts
            .first()
            .map_or("Event".to_string(), |first| first.trim().to_string())
    });
    let ip = field(&["IP=", "IP:"]).or_else(|| {
        header
            .split(|c: char| {
                c.is_whitespace() || c == '|' || c == '=' || c == ',' || c == '"' || c == '\''
            })
            .map(|token| token.trim_matches(|c: char| !c.is_ascii_digit() && c != '.'))
            .find_map(|candidate| candidate.parse::<Ipv4Addr>().ok())
            .map(|ip| ip.to_string())
    });
    let payload_len = field(&["LEN="]).unwrap_or_else(|| data_len.to_string());
    let snippet = field(&["DATA="]).unwrap_or_else(|| log_str.chars().take(30).collect());
    (
        ip.unwrap_or_else(|| "Unknown".to_string()),
        tier,
        payload_len,
        snippet,
    )
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_clients_vector_cannot_choose_the_shown_tier_or_ip() {
        let line = "CLIENT_LOG|EMBEDDED_JAIL_INPUT|IP=203.0.113.9|BYTES=37|VEC=SNIPPET=|TIER=Tier1BotTarpit|IP=198.51.100.66";
        let (ip, tier, _, _) = display_fields(line, line.len());
        assert_eq!(ip, "203.0.113.9", "an IP typed into the vector was shown");
        assert_eq!(tier, "CLIENT_LOG", "a tier typed into the vector was shown");
        let (ip, tier, _, _) = display_fields(
            "TRIDENT_HIT|TIER=Tier2PayloadCapture|IP=203.0.113.9|TIER=Tier1BotTarpit",
            10,
        );
        assert_eq!(
            (ip.as_str(), tier.as_str()),
            ("203.0.113.9", "Tier2PayloadCapture"),
            "first match wins"
        );
        let (ip, _, _, _) = display_fields("NODE_START|VEC=from 198.51.100.66", 10);
        assert_eq!(
            ip, "Unknown",
            "an IP-looking token in the vector was taken as the IP"
        );
        // Without a split at these, "203.0.113.5,7" or '"203.0.113.5"7' would not parse.
        for header in [
            "NODE_START 203.0.113.5,7",
            "NODE_START \"203.0.113.5\"7",
            "NODE_START '203.0.113.5'7",
            "NODE_START|203.0.113.5|7",
            "NODE_START from=203.0.113.5=7",
            "NODE_START src203.0.113.5",
        ] {
            assert_eq!(display_fields(header, 10).0, "203.0.113.5", "{header}");
        }
    }
    use super::*;

    /// A correction is judged against the block the operator lifted, not against a later
    /// decision on the same address (review of #86, finding 28661d98a486, case F1).
    #[test]
    fn a_later_block_does_not_turn_an_earlier_correction_into_useful_evidence() {
        let initial = (0, "DYNAMIC_BLOCK_V4|IP:198.51.100.1|TTL:600s|Reason:suricata: scan|Enforced|Claim:new|At:0|Event:suricata/1");
        let lift = (
            100_000,
            "OPERATOR_UNBAN_V4|IP:198.51.100.1|Claims:1|At:100000",
        );
        let next = (100_100, "DYNAMIC_BLOCK_V4|IP:198.51.100.1|TTL:1s|Reason:crowdsec: scan|Enforced|Claim:new|At:100100|Event:crowdsec/1");
        let outcome = (
            101_000,
            "BLOCK_OUTCOME|IP:198.51.100.1|Dropped:10|Seconds:100|Applied:0|Removed:100000|Cause:detector: suricata: scan",
        );
        let policy = common::shadow::ShadowPolicy {
            min_decisions: 1,
            min_useful_blocks: 1,
            max_regret_num: 0,
            max_regret_den: 1,
        };
        for records in [
            vec![initial, lift, outcome],
            vec![initial, lift, next, outcome],
        ] {
            let rows = regret(records.into_iter());
            let counts = rows
                .iter()
                .find(|(s, _)| s == "suricata")
                .unwrap()
                .1
                .shadow_counts();
            assert_eq!(counts.regret_blocks, 1, "{counts:?}");
            assert_ne!(
                common::shadow::evaluate(policy, counts),
                common::shadow::ShadowVerdict::Eligible
            );
        }
    }

    /// Each block's outcome takes its own end: the next block's expiry does not overwrite an
    /// earlier operator correction (review of #86, finding ed2a909e6dd0, case F3).
    #[test]
    fn a_later_end_does_not_erase_an_earlier_correction() {
        let initial = (0, "DYNAMIC_BLOCK_V4|IP:198.51.100.1|TTL:600s|Reason:suricata: scan|Enforced|Claim:new|At:0|Event:suricata/1");
        let lift = (
            100_000,
            "OPERATOR_UNBAN_V4|IP:198.51.100.1|Claims:1|At:100000",
        );
        let next = (100_100, "DYNAMIC_BLOCK_V4|IP:198.51.100.1|TTL:1s|Reason:crowdsec: scan|Enforced|Claim:new|At:100100|Event:crowdsec/1");
        let expires = (101_100, "BLOCK_EXPIRED_V4|IP:198.51.100.1");
        let corrected = (
            101_100,
            "BLOCK_OUTCOME|IP:198.51.100.1|Dropped:10|Seconds:100|Applied:0|Removed:100000|Cause:detector: suricata: scan",
        );
        let later = (
            101_100,
            "BLOCK_OUTCOME|IP:198.51.100.1|Dropped:5|Seconds:1|Cause:detector: crowdsec: scan",
        );
        let rows = regret(vec![initial, lift, next, expires, corrected, later].into_iter());
        let row = |name: &str| &rows.iter().find(|(s, _)| s == name).unwrap().1;
        assert_eq!(
            (row("suricata").lifted_early, row("suricata").expired),
            (1, 0)
        );
        assert_eq!(
            (row("crowdsec").expired, row("crowdsec").lifted_early),
            (1, 0)
        );
    }

    /// A retraction of the local claim that leaves a peer's block in force does not hide a
    /// later operator correction from the gate (review of #86, finding 7148739ee469, case F4).
    #[test]
    fn a_partial_retraction_does_not_hide_a_later_correction_from_the_gate() {
        let initial = (0, "DYNAMIC_BLOCK_V4|IP:198.51.100.1|TTL:600s|Reason:suricata: scan|Enforced|Claim:new|At:0|Event:suricata/1");
        let peer = (
            1_000,
            "MESH_BLOCK_V4|IP:198.51.100.1|TTL:600s|Reason:sync from node 2",
        );
        let retract = (
            50_000,
            "DETECTOR_RETRACT|IP:198.51.100.1|Result:lifted|Claims:1|At:50000|Event:suricata/1",
        );
        let lift = (
            100_000,
            "OPERATOR_UNBAN_V4|IP:198.51.100.1|Claims:1|At:100000",
        );
        let late_lift = (
            400_000,
            "OPERATOR_UNBAN_V4|IP:198.51.100.1|Claims:1|At:400000",
        );
        let outcome = (
            100_500,
            "BLOCK_OUTCOME|IP:198.51.100.1|Dropped:10|Seconds:100|Applied:0|Removed:100000|Cause:detector: suricata: scan",
        );
        let late_outcome = (
            400_500,
            "BLOCK_OUTCOME|IP:198.51.100.1|Dropped:10|Seconds:400|Applied:0|Removed:400000|Cause:detector: suricata: scan",
        );
        let counts = |v: Vec<(u64, &str)>| {
            regret(v.into_iter())
                .into_iter()
                .find(|(s, _)| s == "suricata")
                .unwrap()
                .1
                .shadow_counts()
        };
        assert_eq!(
            counts(vec![initial, peer, lift, outcome]).regret_blocks,
            1,
            "control"
        );
        assert_eq!(
            counts(vec![initial, peer, retract, lift, outcome]).regret_blocks,
            1
        );
        // For the gate a late lift is a correction too: the lifted block's duration is not
        // known from the log when several sources claim the target (finding 922c249a6b31).
        let late = counts(vec![initial, peer, retract, late_lift, late_outcome]);
        assert_eq!((late.regret_blocks, late.useful_blocks), (1, 0));
        assert!(corrects(Ended::Protected));
        assert!(corrects(Ended::OperatorLift(None)) && corrects(Ended::OperatorLift(Some(1))));
        assert!(!corrects(Ended::Expired) && !corrects(Ended::SourceRetraction));
    }

    /// A retraction of the local claim does not hide a later operator flush from the gate
    /// (review of #86, finding 69564aa822c5, case F5); a flush of the operator's blocks only
    /// does not correct a detector's.
    #[test]
    fn a_partial_retraction_does_not_hide_a_later_flush_from_the_gate() {
        let initial = (0, "DYNAMIC_BLOCK_V4|IP:198.51.100.1|TTL:600s|Reason:suricata: scan|Enforced|Claim:new|At:0|Event:suricata/1");
        let peer = (
            1_000,
            "MESH_BLOCK_V4|IP:198.51.100.1|TTL:600s|Reason:sync from node 2",
        );
        let retract = (
            50_000,
            "DETECTOR_RETRACT|IP:198.51.100.1|Result:lifted|Claims:1|At:50000|Event:suricata/1",
        );
        let outcome = (
            100_500,
            "BLOCK_OUTCOME|IP:198.51.100.1|Dropped:10|Seconds:100|Applied:0|Removed:100000|Cause:detector: suricata: scan",
        );
        let counts = |v: Vec<(u64, &str)>| {
            regret(v.into_iter())
                .into_iter()
                .find(|(s, _)| s == "suricata")
                .unwrap()
                .1
                .shadow_counts()
        };
        for flush in [
            "OPERATOR_FLUSH|Released:1|At:100000",
            "OPERATOR_FLUSH_ALL|Released:1|At:100000",
        ] {
            let flush = (100_000, flush);
            assert_eq!(
                counts(vec![initial, peer, flush, outcome]).regret_blocks,
                1,
                "control"
            );
            assert_eq!(
                counts(vec![initial, peer, retract, flush, outcome]).regret_blocks,
                1
            );
        }
        // A flush after the outcome is not within the block's lifetime.
        let after = (100_600, "OPERATOR_FLUSH|Released:1|At:100600");
        assert_eq!(
            counts(vec![initial, peer, retract, outcome, after]).regret_blocks,
            0
        );
        // An operator block's outcome is not released by OPERATOR_FLUSH (detector claims only).
        let op = regret(
            vec![
                (100_000, "OPERATOR_FLUSH|Released:1|At:100000"),
                (
                    100_500,
                    "BLOCK_OUTCOME|IP:198.51.100.3|Dropped:10|Seconds:100|Applied:0|Removed:100000|Cause:operator: ban",
                ),
            ]
            .into_iter(),
        );
        assert_eq!(op[0].1.shadow_counts().regret_blocks, 0);
    }

    /// Another source's shorter claim on the target does not hide an operator lift
    /// (finding 922c249a6b31, case F7); a later flush does not hide an earlier FLUSH_ALL of an
    /// operator block (finding f56c9d01ffef, case F6); flushes are kept up to MAX_FLUSHES.
    #[test]
    fn neither_a_shorter_claim_nor_a_later_flush_hides_a_correction_from_the_gate() {
        let suricata = |v: Vec<(u64, &str)>| {
            regret(v.into_iter())
                .into_iter()
                .find(|(s, _)| s == "suricata")
                .unwrap()
                .1
                .shadow_counts()
        };
        let initial = (0, "DYNAMIC_BLOCK_V4|IP:198.51.100.1|TTL:600s|Reason:suricata: scan|Enforced|Claim:new|At:0|Event:suricata/1");
        let later = (90_000, "DYNAMIC_BLOCK_V4|IP:198.51.100.1|TTL:1s|Reason:crowdsec: scan|Enforced|Claim:new|At:90000|Event:crowdsec/1");
        let lift = (
            100_000,
            "OPERATOR_UNBAN_V4|IP:198.51.100.1|Claims:1|At:100000",
        );
        let outcome = (
            100_500,
            "BLOCK_OUTCOME|IP:198.51.100.1|Dropped:10|Seconds:100|Applied:0|Removed:100000|Cause:detector: suricata: scan",
        );
        assert_eq!(
            suricata(vec![initial, later, lift, outcome]).regret_blocks,
            1
        );
        let all = (100_000, "OPERATOR_FLUSH_ALL|Released:1|At:100000");
        let dynamic = (100_100, "DYNAMIC_BLOCK_V4|IP:198.51.100.2|TTL:600s|Reason:suricata: scan|Enforced|Claim:new|At:100100|Event:suricata/2");
        let normal = (100_200, "OPERATOR_FLUSH|Released:1|At:100200");
        let op_outcome = (
            100_500,
            "BLOCK_OUTCOME|IP:198.51.100.1|Dropped:10|Seconds:100|Applied:0|Removed:100000|Cause:operator: operator",
        );
        let op = regret(vec![all, dynamic, normal, op_outcome].into_iter());
        let op = &op.iter().find(|(s, _)| s == "operator").unwrap().1;
        assert_eq!(op.shadow_counts().regret_blocks, 1);
        let mut queue = std::collections::VecDeque::new();
        for i in 0..=MAX_FLUSHES {
            push_bounded(&mut queue, i, MAX_FLUSHES);
        }
        assert_eq!((queue.len(), queue.front()), (MAX_FLUSHES, Some(&1)));
        push_bounded(&mut queue, 0, 0);
        assert_eq!(queue.len(), 1, "a zero bound keeps the newest only");
    }

    /// An outcome that does not read counts as a block of unknown effect; a Seconds field at
    /// its widest neither wraps the lifetime window nor panics.
    #[test]
    fn a_malformed_or_extreme_outcome_is_counted_and_bounded() {
        let rows = regret(
            vec![(
                1_000,
                "BLOCK_OUTCOME|IP:198.51.100.1|Dropped:3|Seconds:soon|Cause:detector: suricata: scan",
            )]
            .into_iter(),
        );
        let c = rows[0].1.shadow_counts();
        assert_eq!(
            (rows[0].0.as_str(), c.blocks, c.unknown_blocks),
            ("suricata", 1, 1)
        );
        assert_eq!((rows[0].1.blocks, rows[0].1.unknown), (1, 1));
        let rows = regret(
            vec![
                (100_000, "OPERATOR_UNBAN_V4|IP:198.51.100.1|Claims:1|At:100000"),
                (
                    100_500,
                    "BLOCK_OUTCOME|IP:198.51.100.1|Dropped:10|Seconds:18446744073709552|Cause:detector: suricata: scan",
                ),
            ]
            .into_iter(),
        );
        assert_eq!(
            rows[0].1.shadow_counts().regret_blocks,
            1,
            "the lift is in the window"
        );
    }

    #[test]
    fn the_command_line_names_one_mode_or_none() {
        for (given, want) in [
            (&[][..], Some(Mode::Live)),
            (&["--verify"], Some(Mode::Verify(DB_FILE))),
            (&["--verify", "a.log"], Some(Mode::Verify("a.log"))),
            (&["--dump"], Some(Mode::Dump(DB_FILE))),
            (&["--dump", "a.log"], Some(Mode::Dump("a.log"))),
            (&["--outcomes"], Some(Mode::Outcomes(DB_FILE))),
            (&["--outcomes", "a.log"], Some(Mode::Outcomes("a.log"))),
            (&["--regret"], Some(Mode::Regret)),
            (&["--regret", "a.log", "--shadow-gate"], Some(Mode::Regret)),
            (&["--shadow-verdicts", "a.log"], Some(Mode::ShadowVerdicts)),
            (&["--verfiy"], None),
            (&["a.log"], None),
            (&["--dump", "a.log", "b.log"], None),
        ] {
            assert_eq!(mode(given), want, "{given:?}");
        }
    }

    /// Every kind of record with numbers at their bounds, in any order: the reports are made, and
    /// a sum that no counter can hold is the widest one, not a small one.
    #[test]
    fn a_log_of_extreme_numbers_is_reported_without_a_wrap() {
        const NUMBERS: [&str; 12] = [
            "0",
            "1",
            "600",
            "9223372036854775807",
            "9223372036854775808",
            "18446744073709551615",
            "18446744073709551616",
            "18446744073709552",
            "-1",
            "",
            "unknown",
            "1e9",
        ];
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut pick = |n: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 16) as usize % n
        };
        for _ in 0..2_000 {
            let mut records = Vec::new();
            for _ in 0..12 {
                let kind = Kind::ALL[pick(Kind::ALL.len())];
                let family = if kind.by_family() { "_V4" } else { "" };
                let mut text = format!("{}{family}", kind.name());
                if pick(3) == 0 {
                    text = "BLOCK_OUTCOME".into();
                }
                text += &format!("|IP:198.51.100.{}", pick(2));
                for field in [
                    "Dropped", "Seconds", "Applied", "Removed", "At", "TTL", "Claims",
                ] {
                    if pick(5) > 0 {
                        text += &format!("|{field}:{}", NUMBERS[pick(NUMBERS.len())]);
                    }
                }
                text += "|Cause:detector: suricata: scan";
                records.push((NUMBERS[pick(6)].parse().unwrap(), text));
            }
            summarize(records.iter().map(|(_, r)| r.as_str()));
            for (_, row) in regret(records.iter().map(|(at, r)| (*at, r.as_str()))) {
                row.shadow_counts();
            }
        }
        let widest = "BLOCK_OUTCOME|IP:198.51.100.1|Dropped:18446744073709551615|Seconds:1|Cause:detector: suricata: scan";
        assert_eq!(summarize([widest; 2].into_iter())[0].1.packets, u64::MAX);
        let rows = regret([(1_000, widest), (2_000, widest)].into_iter());
        assert_eq!(rows[0].1.packets, u64::MAX);
    }

    /// The gate dates a correction by the event (`At:`) against the block's lifetime on the
    /// same clock (`Applied`..`Removed`), so an outcome written late is still matched; an
    /// outcome without those times, or a correction pushed out of the reader's history, leaves
    /// the gate unable to judge (review of #86, findings 6b65bcabbe81, 85b9322423f1).
    #[test]
    fn the_gate_dates_corrections_by_event_and_refuses_what_it_cannot_date() {
        let block = (100_000, "DYNAMIC_BLOCK_V4|IP:198.51.100.1|TTL:600s|Reason:suricata: scan|Enforced|Claim:new|At:100000|Event:suricata/1");
        let lift = (
            100_100,
            "OPERATOR_UNBAN_V4|IP:198.51.100.1|Claims:1|At:100100",
        );
        // Written 5 s after the removal: the write time no longer bounds the lifetime.
        let late = (105_100, "BLOCK_OUTCOME|IP:198.51.100.1|Dropped:1|Seconds:0|Applied:100000|Removed:100100|Cause:detector: suricata: scan");
        let (rows, unjudged) = regret_counted(vec![block, lift, late].into_iter());
        assert_eq!((rows[0].1.shadow_counts().regret_blocks, unjudged), (1, 0));
        // The same lift outside the block's lifetime is not its correction.
        let other = (105_100, "BLOCK_OUTCOME|IP:198.51.100.1|Dropped:1|Seconds:0|Applied:100200|Removed:100300|Cause:detector: suricata: scan");
        let (rows, _) = regret_counted(vec![block, lift, other].into_iter());
        assert_eq!(rows[0].1.shadow_counts().regret_blocks, 0);
        let undated = (
            105_100,
            "BLOCK_OUTCOME|IP:198.51.100.1|Dropped:1|Seconds:0|Cause:detector: suricata: scan",
        );
        assert_eq!(regret_counted(vec![block, lift, undated].into_iter()).1, 1);
        // MAX_ENDS + 1 lifts on one target before their outcomes: one is pushed out.
        let lifts: Vec<String> = (0..=MAX_ENDS as u64)
            .map(|i| format!("OPERATOR_UNBAN_V4|IP:198.51.100.1|Claims:1|At:{i}"))
            .collect();
        let records: Vec<(u64, &str)> = lifts.iter().map(|l| (1, l.as_str())).collect();
        assert_eq!(regret_counted(records.into_iter()).1, 1);
        // Only the gate's corrections count: an end the table alone keeps is no evidence.
        for (end, gap) in [
            (
                "DETECTOR_RETRACT|IP:198.51.100.1|Result:lifted|Claims:1|At:1|Event:s/1",
                0,
            ),
            ("MESH_UNBLOCK|IP:198.51.100.1|Issuer:2", 0),
            ("BLOCK_EXPIRED_V4|IP:198.51.100.1", 0),
            ("BLOCK_RELEASED_PROTECTED|IP:198.51.100.1", 1),
        ] {
            let records = vec![(1, end); MAX_ENDS + 1];
            assert_eq!(regret_counted(records.into_iter()).1, gap, "{end}");
        }
        // Corrections older than CORRECTION_HORIZON_MS are forgotten, not a gap.
        let mut spread: Vec<(u64, String)> = (0..=MAX_ENDS as u64)
            .map(|i| {
                (
                    i * CORRECTION_HORIZON_MS,
                    format!("OPERATOR_UNBAN_V4|IP:198.51.100.1|Claims:1|At:{i}"),
                )
            })
            .collect();
        spread.push((
            MAX_ENDS as u64 * CORRECTION_HORIZON_MS,
            "BLOCK_EXPIRED_V4|IP:198.51.100.9".into(),
        ));
        let records: Vec<(u64, &str)> = spread.iter().map(|(at, r)| (*at, r.as_str())).collect();
        assert_eq!(regret_counted(records.into_iter()).1, 0);
        let mut ended = Ends::new();
        assert!(!note_correction(
            &mut ended,
            "a".into(),
            Ended::Protected,
            0,
            None
        ));
        let kept = CORRECTION_HORIZON_MS;
        assert!(!note_correction(
            &mut ended,
            "a".into(),
            Ended::Protected,
            kept,
            None
        ));
        assert_eq!(
            ended["a"].len(),
            2,
            "at exactly the horizon a correction stays"
        );
        assert!(!note_correction(
            &mut ended,
            "a".into(),
            Ended::Protected,
            kept + 1,
            None
        ));
        assert_eq!(ended["a"].len(), 2, "past it the oldest goes");
        // A protected release is dated by its `At:` like every correction, also when it is
        // written late and when an earlier end in the window is the one attributed (finding
        // 3d29311916e2, case F11); one without `At:` cannot be dated: the gate does not judge.
        let expired = (100_050, "BLOCK_EXPIRED_V4|IP:198.51.100.1");
        let protected = (
            100_090,
            "BLOCK_RELEASED_PROTECTED|IP:198.51.100.1|At:100090",
        );
        let dated = (100_100, "BLOCK_OUTCOME|IP:198.51.100.1|Dropped:1|Seconds:0|Applied:100000|Removed:100100|Cause:detector: suricata: scan");
        let late = (102_200, dated.1);
        for outcome in [dated, late] {
            let (rows, unjudged) =
                regret_counted(vec![block, expired, protected, outcome].into_iter());
            assert_eq!((rows[0].1.shadow_counts().regret_blocks, unjudged), (1, 0));
        }
        let before = (98_000, "BLOCK_RELEASED_PROTECTED|IP:198.51.100.1|At:98000");
        let (rows, _) = regret_counted(vec![before, block, expired, dated].into_iter());
        assert_eq!(
            rows[0].1.shadow_counts().regret_blocks,
            0,
            "before the lifetime"
        );
        let after = (
            101_200,
            "BLOCK_RELEASED_PROTECTED|IP:198.51.100.1|At:101200",
        );
        let later = (101_300, "BLOCK_OUTCOME|IP:198.51.100.2|Dropped:1|Seconds:0|Applied:1|Removed:2|Cause:detector: x: y");
        let (rows, _) = regret_counted(vec![block, expired, dated, after, later].into_iter());
        assert_eq!(row(&rows, "suricata").shadow_counts().regret_blocks, 0);
        let undated = (100_090, "BLOCK_RELEASED_PROTECTED|IP:198.51.100.1");
        assert_eq!(regret_counted(vec![block, undated, late].into_iter()).1, 1);
        let unrelated = (100_090, "BLOCK_RELEASED_PROTECTED|IP:198.51.100.7");
        assert_eq!(
            regret_counted(vec![block, unrelated, late].into_iter()).1,
            0
        );
        let undated_flush = (100_090, "OPERATOR_FLUSH|Released:1");
        assert_eq!(
            regret_counted(vec![block, undated_flush, late].into_iter()).1,
            1
        );
        let op_late = (102_200, "BLOCK_OUTCOME|IP:198.51.100.5|Dropped:1|Seconds:0|Applied:100000|Removed:100100|Cause:operator: ban");
        assert_eq!(
            regret_counted(vec![undated_flush, op_late].into_iter()).1,
            0,
            "releases no operator block"
        );
        let flush_after = (102_300, "OPERATOR_FLUSH|Released:1");
        assert_eq!(
            regret_counted(vec![block, late, flush_after].into_iter()).1,
            0
        );
        let written_after = (102_300, "BLOCK_RELEASED_PROTECTED|IP:198.51.100.1");
        assert_eq!(
            regret_counted(vec![block, late, written_after].into_iter()).1,
            0
        );
        let flushes: Vec<String> = (0..=MAX_FLUSHES as u64)
            .map(|i| format!("OPERATOR_FLUSH|Released:1|At:{i}"))
            .collect();
        let records: Vec<(u64, &str)> = flushes.iter().map(|l| (1, l.as_str())).collect();
        assert_eq!(regret_counted(records.into_iter()).1, 1);
    }

    /// An earlier outcome written late does not take a later block's correction away from
    /// the gate (review of #86, finding dd896e83dacc, case F10).
    #[test]
    fn an_earlier_outcome_does_not_take_a_later_correction_from_the_gate() {
        let records = [
            "DYNAMIC_BLOCK_V4|IP:198.51.100.1|TTL:600s|Reason:crowdsec: scan|Enforced|Claim:new|At:100000|Event:crowdsec/1",
            "DETECTOR_RETRACT|IP:198.51.100.1|Result:lifted|Claims:1|At:100100|Event:crowdsec/1",
            "DYNAMIC_BLOCK_V4|IP:198.51.100.1|TTL:600s|Reason:suricata: scan|Enforced|Claim:new|At:100200|Event:suricata/1",
            "OPERATOR_UNBAN_V4|IP:198.51.100.1|Claims:1|At:100300",
            "BLOCK_OUTCOME|IP:198.51.100.1|Dropped:1|Seconds:0|Applied:100000|Removed:100100|Cause:detector: crowdsec: scan",
            "BLOCK_OUTCOME|IP:198.51.100.1|Dropped:1|Seconds:0|Applied:100200|Removed:100300|Cause:detector: suricata: scan",
        ];
        // Written in order, then with both outcomes 2.1 s late (the second's window by write
        // time would no longer reach the lift).
        for late in [0, 2_100] {
            let timed: Vec<(u64, &str)> = records
                .iter()
                .enumerate()
                .map(|(i, r)| (100_000 + i as u64 * 100 + if i >= 4 { late } else { 0 }, *r))
                .collect();
            let (rows, unjudged) = regret_counted(timed.into_iter());
            assert_eq!(unjudged, 0);
            assert_eq!(
                row(&rows, "suricata").shadow_counts().regret_blocks,
                1,
                "late {late}"
            );
            assert_eq!(
                row(&rows, "crowdsec").shadow_counts().regret_blocks,
                0,
                "late {late}"
            );
        }
    }

    /// A flush that released no kernel entry yet (`Released:0`: a deletion to be retried)
    /// still lifted the claims: the outcome that follows the retry is a correction for the gate
    /// (review of #86, finding a464049e15ec, case F12).
    #[test]
    fn a_flush_with_a_pending_deletion_is_a_correction_for_the_gate() {
        let block = (100_000, "DYNAMIC_BLOCK_V4|IP:198.51.100.1|TTL:600s|Reason:suricata: scan|Enforced|Claim:new|At:100000|Event:suricata/1");
        let outcome = (105_000, "BLOCK_OUTCOME|IP:198.51.100.1|Dropped:4|Seconds:5|Applied:100000|Removed:105000|Cause:detector: suricata: scan");
        for flush in [
            "OPERATOR_FLUSH|Released:0|At:101000",
            "OPERATOR_FLUSH_ALL|Released:0|At:101000",
        ] {
            let (rows, unjudged) =
                regret_counted(vec![block, (101_000, flush), outcome].into_iter());
            let s = &rows[0].1;
            assert_eq!(
                (s.shadow_counts().regret_blocks, unjudged),
                (1, 0),
                "{flush}"
            );
            assert_eq!(
                s.flushed, 0,
                "the table attributes only flushes that released: {flush}"
            );
        }
    }

    /// A protected release whose kernel deletion is pending is still a correction: the
    /// outcome after the retry is regret (review of #86, finding 38a8356ac659, case F13).
    #[test]
    fn a_protected_release_with_a_pending_deletion_is_a_correction() {
        let block = (100_000, "DYNAMIC_BLOCK_V4|IP:198.51.100.1|TTL:600s|Reason:suricata: scan|Enforced|Claim:new|At:100000|Event:suricata/1");
        let release = (
            101_000,
            "BLOCK_RELEASED_PROTECTED|IP:198.51.100.1|At:101000|Kernel:pending",
        );
        let retried = (104_000, "BLOCK_OUTCOME|IP:198.51.100.1|Dropped:4|Seconds:4|Applied:100000|Removed:104000|Cause:detector: suricata: scan");
        let (rows, unjudged) = regret_counted(vec![block, release, retried].into_iter());
        assert_eq!((rows[0].1.shadow_counts().regret_blocks, unjudged), (1, 0));
    }

    /// At most MAX_ENDS ends wait per target; the oldest go first, and an end older than the
    /// block it would close is never given to it.
    #[test]
    fn ends_waiting_for_their_outcome_are_bounded_and_dated() {
        let mut ended = Ends::new();
        for i in 0..=MAX_ENDS as u64 {
            assert_eq!(
                push_end(&mut ended, "a".into(), Ended::Expired, i, None),
                i == MAX_ENDS as u64
            );
        }
        let ends = &ended["a"];
        assert_eq!(ends.len(), MAX_ENDS);
        assert_eq!(ends.front().map(|(_, at, _)| *at), Some(1));
        // An old lift, then a new block that expires: the outcome of the new block (from 50 s)
        // takes its own expiry, not the lift.
        let rows = regret(
            vec![
                (1_000, "OPERATOR_UNBAN_V4|IP:198.51.100.1|Claims:1|At:1000"),
                (100_000, "BLOCK_EXPIRED_V4|IP:198.51.100.1"),
                (100_000, "BLOCK_OUTCOME|IP:198.51.100.1|Dropped:5|Seconds:50|Cause:detector: suricata: scan"),
            ]
            .into_iter(),
        );
        assert_eq!((rows[0].1.expired, rows[0].1.lifted_early), (1, 0));
        // An end exactly at the block's start (the outcome's 1 s slack included) is its own.
        let rows = regret(
            vec![
                (49_000, "BLOCK_EXPIRED_V4|IP:198.51.100.1"),
                (100_000, "BLOCK_OUTCOME|IP:198.51.100.1|Dropped:5|Seconds:50|Cause:detector: suricata: scan"),
            ]
            .into_iter(),
        );
        assert_eq!(rows[0].1.expired, 1);
    }

    /// A chain that declares lost records judges no source (finding a09d7730048a, case F2).
    #[test]
    fn a_chain_with_lost_records_promotes_no_source() {
        let initial = "DYNAMIC_BLOCK_V4|IP:198.51.100.1|TTL:600s|Reason:suricata: scan|Enforced|Claim:new|At:0|Event:suricata/1";
        let corrected =
            "BLOCK_OUTCOME|IP:198.51.100.1|Dropped:10|Seconds:100|Applied:0|Removed:100000|Cause:detector: suricata: scan";
        let useful =
            "BLOCK_OUTCOME|IP:198.51.100.2|Dropped:10|Seconds:600|Applied:0|Removed:600000|Cause:detector: suricata: scan";
        let path =
            std::env::temp_dir().join(format!("monitor-shadow-gap-{}.log", std::process::id()));
        let report = |records: &[&str]| {
            let _ = std::fs::remove_file(&path);
            let mut log = common::audit_log::AuditLog::open(&path).unwrap();
            for record in records {
                log.append(record.as_bytes()).unwrap();
            }
            log.sync().unwrap();
            drop(log);
            let args = [
                "monitor",
                "--regret",
                path.to_str().unwrap(),
                "--shadow-gate",
                "2",
                "1",
                "0/1",
            ]
            .map(str::to_string);
            let (mut out, mut err) = (Vec::new(), Vec::new());
            assert_eq!(run_regret_report(&args, &mut out, &mut err), 0);
            assert!(err.is_empty());
            String::from_utf8(out).unwrap()
        };
        let undated =
            "BLOCK_OUTCOME|IP:198.51.100.2|Dropped:10|Seconds:600|Cause:detector: suricata: scan";
        let gap = report(&[useful, undated]);
        assert!(
            !gap.contains("ELIGIBLE") && gap.contains("(1 in all)"),
            "{gap}"
        );
        let clean = report(&[useful, useful]);
        assert!(clean.contains("ELIGIBLE"), "positive control: {clean}");
        assert!(
            !clean.contains("AUDIT_GAP"),
            "a chain without loss markers: {clean}"
        );
        for marker in [
            "AUDIT_LOST|Records:1",
            "AUDIT_QUEUE_OVERFLOW|Dropped:1",
            "OUTCOMES_LOST|Dropped:1",
        ] {
            let degraded = report(&[initial, marker, corrected, useful]);
            assert!(!degraded.contains("ELIGIBLE"), "{degraded}");
            assert!(
                degraded.contains("AUDIT_GAP: the audit chain declares lost records")
                    && degraded.contains("(1 in all)"),
                "{degraded}"
            );
        }
        let _ = std::fs::remove_file(path);
    }

    const S: u64 = 1000;

    fn decision(ip: &str, ttl: &str, reason: &str) -> String {
        format!(
            "DYNAMIC_BLOCK_V4|IP:{ip}|TTL:{ttl}|Reason:{reason}|Enforced|Claim:new|At:0|Event:-"
        )
    }

    /// An outcome with its event times, removed at `removed` (table ms) after `seconds`.
    fn dated(removed: u64, ip: &str, dropped: &str, seconds: u64, cause: &str) -> String {
        let applied = removed.saturating_sub(seconds * 1000);
        format!("BLOCK_OUTCOME|IP:{ip}|Dropped:{dropped}|Seconds:{seconds}|Applied:{applied}|Removed:{removed}|Cause:{cause}")
    }

    fn outcome(ip: &str, dropped: &str, seconds: u64, cause: &str) -> String {
        format!("BLOCK_OUTCOME|IP:{ip}|Dropped:{dropped}|Seconds:{seconds}|Cause:{cause}")
    }

    fn row(rows: &[(String, Regret)], source: &str) -> Regret {
        let r = rows.iter().find(|(s, _)| s == source);
        let r = r.unwrap_or_else(|| panic!("no row for {source}: {rows:?}"));
        Regret { ..r.1 }
    }

    /// Each way a block ends is told apart, per source, from the records the node writes.
    #[test]
    fn regret_tells_how_each_block_ended_and_who_asked_for_it() {
        let records: Vec<(u64, String)> = vec![
            // suricata: lifted after 10 s of a 600 s block (a correction), then decided again
            // 2 minutes later (a relapse).
            (0, decision("198.51.100.1", "600s", "suricata: sid:1 scan")),
            (
                10 * S,
                "OPERATOR_UNBAN_V4|IP:198.51.100.1|Claims:1|At:10000".into(),
            ),
            (
                11 * S,
                outcome("198.51.100.1", "0", 10, "detector: suricata: sid:1 scan"),
            ),
            (
                131 * S,
                decision("198.51.100.1", "600s", "suricata: sid:1 scan"),
            ),
            // suricata: lifted after 500 s of 600 s (late, often a cleanup), with packets.
            (0, decision("198.51.100.2", "600s", "suricata: sid:2 brute")),
            (
                500 * S,
                "OPERATOR_UNBAN_V4|IP:198.51.100.2|Claims:1|At:500000".into(),
            ),
            (
                501 * S,
                outcome("198.51.100.2", "40", 500, "detector: suricata: sid:2 brute"),
            ),
            // crowdsec: taken back by its source; expired; flushed by the operator.
            (
                0,
                decision(
                    "198.51.100.3",
                    "3600s",
                    "crowdsec: ssh-bf (origin crowdsec)",
                ),
            ),
            (
                30 * S,
                "DETECTOR_RETRACT|IP:198.51.100.3|Result:lifted|Claims:1|At:30000|Event:crowdsec/7"
                    .into(),
            ),
            (
                31 * S,
                outcome(
                    "198.51.100.3",
                    "0",
                    30,
                    "detector: crowdsec: ssh-bf (origin crowdsec)",
                ),
            ),
            (
                0,
                decision("198.51.100.4", "60s", "crowdsec: ssh-bf (origin crowdsec)"),
            ),
            (60 * S, "BLOCK_EXPIRED_V4|IP:198.51.100.4".into()),
            (
                60 * S,
                outcome(
                    "198.51.100.4",
                    "unknown",
                    60,
                    "detector: crowdsec: ssh-bf (origin crowdsec)",
                ),
            ),
            (
                0,
                decision("198.51.100.5", "3600s", "crowdsec: http-probing"),
            ),
            (70 * S, "OPERATOR_FLUSH|Released:1|At:70000".into()),
            (
                71 * S,
                outcome("198.51.100.5", "3", 70, "detector: crowdsec: http-probing"),
            ),
            // trap, telemetry and a peer: sources named without a "<name>: " prefix.
            (
                80 * S,
                outcome(
                    "198.51.100.6",
                    "1",
                    5,
                    "detector: Decoy TCP trap hit on port 2222",
                ),
            ),
            (
                80 * S,
                outcome(
                    "198.51.100.7",
                    "0",
                    5,
                    "detector: eBPF XDP probe drop (score: 0.91)",
                ),
            ),
            (
                80 * S,
                outcome("198.51.100.8", "0", 5, "peer 3: suricata: sid:9 x"),
            ),
            // A permanent decision lifted at any time is a correction.
            (
                0,
                decision("198.51.100.9", "permanent", "suricata: sid:3 c2"),
            ),
            (
                900 * S,
                "OPERATOR_UNBAN_V4|IP:198.51.100.9|Claims:1|At:900000".into(),
            ),
            (
                901 * S,
                outcome("198.51.100.9", "7", 900, "detector: suricata: sid:3 c2"),
            ),
            // An end record from before the block was applied is not its end.
            (0, "BLOCK_EXPIRED_V4|IP:198.51.100.10".into()),
            (
                5000 * S,
                outcome("198.51.100.10", "0", 10, "detector: suricata: sid:4 y"),
            ),
        ];
        let rows = regret(records.iter().map(|(at, t)| (*at, t.as_str())));
        let suricata = row(&rows, "suricata");
        assert_eq!(
            (
                suricata.blocks,
                suricata.lifted_early,
                suricata.lifted_late,
                suricata.relapses
            ),
            (4, 2, 1, 1)
        );
        assert_eq!(
            (suricata.idle, suricata.packets, suricata.other),
            (2, 47, 1)
        );
        let crowdsec = row(&rows, "crowdsec");
        assert_eq!(
            (
                crowdsec.blocks,
                crowdsec.retracted,
                crowdsec.expired,
                crowdsec.flushed
            ),
            (3, 1, 1, 1)
        );
        assert_eq!(
            (crowdsec.idle, crowdsec.unknown, crowdsec.packets),
            (1, 1, 3)
        );
        assert_eq!(row(&rows, "trap").packets, 1);
        assert_eq!(row(&rows, "telemetry").idle, 1);
        assert_eq!(row(&rows, "peer 3").blocks, 1);
        assert_eq!(rows.iter().map(|r| r.1.blocks).sum::<u64>(), 10);
    }

    #[test]
    fn source_names_are_detector_names_or_other() {
        assert_eq!(source_of("detector: my-ids_2: x"), "my-ids_2");
        assert_eq!(
            source_of("detector: my ids: x"),
            "other",
            "a space is not in a name"
        );
        assert_eq!(source_of("detector: : x"), "other", "an empty name");
        assert_eq!(source_of("detector: no prefix at all"), "other");
        assert_eq!(source_of("operator: ban"), "operator");
        assert_eq!(source_of("static: --block"), "static");
    }

    /// The edges: an end record within the one second the outcome's whole seconds can hide;
    /// a lift at exactly half the duration is late, one second earlier is early; a detector
    /// retraction that left the block held is not its end.
    #[test]
    fn regret_edges() {
        let records: Vec<(u64, String)> = vec![
            (
                500,
                "DETECTOR_RETRACT|IP:198.51.100.1|Result:lifted|Claims:1|At:500|Event:ids/1".into(),
            ),
            (10_900, outcome("198.51.100.1", "0", 10, "detector: ids: x")),
            (0, decision("198.51.100.2", "600s", "ids: x")),
            (
                300 * S,
                "OPERATOR_UNBAN_V4|IP:198.51.100.2|Claims:1|At:300000".into(),
            ),
            (
                300 * S,
                outcome("198.51.100.2", "0", 300, "detector: ids: x"),
            ),
            (0, decision("198.51.100.3", "600s", "ids: x")),
            (
                299 * S,
                "OPERATOR_UNBAN_V4|IP:198.51.100.3|Claims:1|At:299000".into(),
            ),
            (
                299 * S,
                outcome("198.51.100.3", "0", 299, "detector: ids: x"),
            ),
            (
                0,
                "DETECTOR_RETRACT|IP:198.51.100.4|Result:still_held|Claims:0|At:0|Event:ids/2"
                    .into(),
            ),
            (60 * S, outcome("198.51.100.4", "0", 60, "detector: ids: x")),
            // A flush that released nothing ended no block.
            (70 * S, "OPERATOR_FLUSH|Released:0|At:70000".into()),
            (71 * S, outcome("198.51.100.5", "0", 5, "detector: ids: x")),
        ];
        let rows = regret(records.iter().map(|(at, t)| (*at, t.as_str())));
        let r = row(&rows, "ids");
        assert_eq!(
            (r.retracted, r.lifted_late, r.lifted_early, r.other),
            (1, 1, 1, 2)
        );
        assert_eq!(r.flushed, 0);
    }

    /// The report reads the real chain, rotated segments included, oldest first.
    #[test]
    fn the_report_reads_every_record_of_the_chain() {
        let dir = std::env::temp_dir().join(format!("sokol-regret-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("audit.log");
        let mut log = common::audit_log::AuditLog::open(&path).unwrap();
        log.append(b"first").unwrap();
        log.append(b"second").unwrap();
        log.sync().unwrap();
        let records = chain_records(path.to_str().unwrap()).unwrap();
        assert_eq!(
            records.iter().map(|(_, t)| t.as_str()).collect::<Vec<_>>(),
            vec!["first", "second"]
        );
        assert!(
            records.iter().all(|(at, _)| *at > 0),
            "records carry their time"
        );
        // A final record still being written is not an error: the prefix is read.
        let mut bytes = std::fs::read(&path).unwrap();
        let whole = bytes.clone();
        bytes.extend_from_slice(b"SAL2 half");
        std::fs::write(&path, &bytes).unwrap();
        assert_eq!(chain_records(path.to_str().unwrap()).unwrap().len(), 2);
        // A changed byte in the second record, after a valid first one: an error, not a
        // shorter report (review of #170).
        let mut broken = whole.clone();
        let second_payload = 24 + 5 + 32 + 24;
        broken[second_payload] ^= 1;
        std::fs::write(&path, &broken).unwrap();
        let err = chain_records(path.to_str().unwrap()).unwrap_err();
        assert!(err.contains("audit.log"), "{}", err);
        // A path that does not exist: an error too, not an empty report.
        assert!(chain_records(dir.join("absent.log").to_str().unwrap()).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// Every record that names a block's end takes precedence over a flush in between: the
    /// end, the flush of another target, then the outcome (outcomes wait for the next tick).
    #[test]
    fn a_named_end_is_never_taken_for_a_flush_in_between() {
        let ends = [
            (
                "OPERATOR_UNBAN_V4|IP:198.51.100.2|Claims:1|At:9000",
                "ids",
                "lifted",
            ),
            (
                "DETECTOR_RETRACT|IP:198.51.100.2|Result:lifted|Claims:1|At:9000|Event:ids/1",
                "ids",
                "retracted",
            ),
            (
                "MESH_UNBLOCK|IP:198.51.100.2|Issuer:2",
                "peer 2",
                "retracted",
            ),
            ("BLOCK_EXPIRED_V4|IP:198.51.100.2", "ids", "expired"),
            (
                "BLOCK_RELEASED_PROTECTED|IP:198.51.100.2",
                "ids",
                "protected",
            ),
        ];
        for (end, source, column) in ends {
            let cause = if source == "peer 2" {
                "peer 2: ids: scan"
            } else {
                "detector: ids: scan"
            };
            let records = [
                (9 * S, end.to_string()),
                (10 * S, "OPERATOR_FLUSH|Released:1|At:10000".to_string()),
                (11 * S, outcome("198.51.100.2", "0", 9, cause)),
                (
                    11 * S,
                    outcome("198.51.100.1", "0", 10, "detector: other-ids: scan"),
                ),
            ];
            let rows = regret(records.iter().map(|(at, t)| (*at, t.as_str())));
            let r = row(&rows, source);
            let counted = match column {
                "lifted" => r.lifted_early + r.lifted_late,
                "retracted" => r.retracted,
                "expired" => r.expired,
                _ => r.protected,
            };
            assert_eq!((r.flushed, counted), (0, 1), "{}", end);
            assert_eq!(
                row(&rows, "other-ids").flushed,
                1,
                "the flushed target still is"
            );
        }
    }

    /// A flush names no targets: an outcome is the flush's only within FLUSH_WINDOW_MS, with
    /// no other end recorded, and only for blocks of the kinds that flush releases. The
    /// review's case: an operator block released by the protected set after an unrelated
    /// flush is `protected`, not `flushed`.
    #[test]
    fn a_flush_is_counted_only_for_what_it_can_have_released() {
        let records: Vec<(u64, String)> = vec![
            (10 * S, "OPERATOR_FLUSH|Released:1|At:10000".into()),
            (11 * S, outcome("198.51.100.1", "0", 11, "detector: ids: a")),
            (12 * S, outcome("198.51.100.2", "0", 12, "operator: ban")),
            (20 * S, outcome("198.51.100.3", "0", 20, "detector: ids: c")),
            (100 * S, "BLOCK_RELEASED_PROTECTED|IP:198.51.100.4".into()),
            (101 * S, outcome("198.51.100.4", "0", 100, "operator: ban")),
            (200 * S, "OPERATOR_FLUSH_ALL|Released:2|At:200000".into()),
            (201 * S, outcome("198.51.100.5", "0", 10, "operator: ban")),
            (201 * S, outcome("198.51.100.6", "0", 10, "static: --block")),
        ];
        let rows = regret(records.iter().map(|(at, t)| (*at, t.as_str())));
        let ids = row(&rows, "ids");
        assert_eq!(
            (ids.flushed, ids.other),
            (1, 1),
            "in the window, then after it"
        );
        let operator = row(&rows, "operator");
        assert_eq!(
            (operator.flushed, operator.protected, operator.other),
            (1, 1, 1),
            "FLUSH keeps operator blocks, FLUSH_ALL does not"
        );
        assert_eq!(
            row(&rows, "static").other,
            1,
            "no flush releases a static block"
        );
        // Each flush on its own: FLUSH keeps operator blocks, FLUSH_ALL releases them.
        for (flush, flushed) in [("OPERATOR_FLUSH", 0), ("OPERATOR_FLUSH_ALL", 1)] {
            let alone = [
                (10 * S, format!("{flush}|Released:1|At:10000")),
                (11 * S, outcome("198.51.100.7", "0", 11, "operator: ban")),
            ];
            let rows = regret(alone.iter().map(|(at, t)| (*at, t.as_str())));
            assert_eq!(row(&rows, "operator").flushed, flushed, "{}", flush);
        }
    }

    #[test]
    fn a_relapse_is_the_same_source_soon_after_a_lift() {
        let lift = |ip: &str| -> Vec<(u64, String)> {
            vec![
                (0, decision(ip, "600s", "suricata: sid:1 scan")),
                (
                    10 * S,
                    format!("OPERATOR_UNBAN_V4|IP:{ip}|Claims:1|At:10000"),
                ),
                (
                    11 * S,
                    outcome(ip, "0", 10, "detector: suricata: sid:1 scan"),
                ),
            ]
        };
        let mut records = lift("198.51.100.1");
        records.push((
            11 * S + RELAPSE_MS,
            decision("198.51.100.1", "600s", "suricata: sid:1 scan"),
        ));
        records.extend(lift("198.51.100.2"));
        records.push((20 * S, decision("198.51.100.2", "600s", "crowdsec: ssh-bf")));
        let rows = regret(records.iter().map(|(at, t)| (*at, t.as_str())));
        assert_eq!(
            row(&rows, "suricata").relapses,
            0,
            "too late, and another source"
        );
    }

    #[test]
    fn outcomes_are_grouped_by_the_decision_behind_them() {
        let records = [
            "BLOCK_OUTCOME|IP:198.51.100.1|Dropped:0|Seconds:900|Cause:detector: crowdsec: ssh-bf (origin crowdsec, crowdsec duration 3h59m)",
            "BLOCK_OUTCOME|IP:198.51.100.2|Dropped:40|Seconds:600|Cause:detector: crowdsec: ssh-bf (origin crowdsec, crowdsec duration 1h2m)",
            "BLOCK_OUTCOME|IP:198.51.100.3|Dropped:unknown|Seconds:30|Cause:operator: ban",
            "BLOCK_OUTCOME|IP:198.51.100.4|Dropped:5|Seconds:10",
            "BLOCK_EXPIRED_V4|IP:198.51.100.9",
        ];
        let rows = summarize(records.iter().copied());
        assert_eq!(
            rows[0].0, "detector: crowdsec: ssh-bf",
            "durations do not split a cause"
        );
        assert_eq!(
            (
                rows[0].1.blocks,
                rows[0].1.dropped_nothing,
                rows[0].1.packets
            ),
            (2, 1, 40)
        );
        let operator = rows.iter().find(|r| r.0 == "operator: ban").unwrap();
        assert_eq!(operator.1.unknown, 1);
        assert!(
            rows.iter().any(|r| r.0 == "unknown"),
            "a record without a cause still counts"
        );
        assert_eq!(rows.iter().map(|r| r.1.blocks).sum::<u64>(), 4);
    }

    #[test]
    fn shadow_gate_partitions_outcomes_without_double_counting_and_judges_sources() {
        let records = [
            // 1. Idle AND lifted early: must count once in shadow_regret, keeping partition exact.
            (0, decision("198.51.100.1", "600s", "suricata: sid:1")),
            (
                10 * S,
                "OPERATOR_UNBAN_V4|IP:198.51.100.1|Claims:1|At:10000".to_string(),
            ),
            (
                11 * S,
                dated(11 * S, "198.51.100.1", "0", 10, "detector: suricata: sid:1"),
            ),
            // 2. Lifted early WITH drops: still shadow_regret (operator correction).
            (12 * S, decision("198.51.100.2", "600s", "suricata: sid:1")),
            (
                15 * S,
                "OPERATOR_UNBAN_V4|IP:198.51.100.2|Claims:1|At:15000".to_string(),
            ),
            (
                16 * S,
                dated(16 * S, "198.51.100.2", "10", 4, "detector: suricata: sid:1"),
            ),
            // 3. Released protected WITH drops: shadow_regret.
            (17 * S, decision("198.51.100.3", "600s", "suricata: sid:1")),
            (
                18 * S,
                "BLOCK_RELEASED_PROTECTED|IP:198.51.100.3|At:18000".to_string(),
            ),
            (
                19 * S,
                dated(19 * S, "198.51.100.3", "8", 2, "detector: suricata: sid:1"),
            ),
            // 4. Idle WITHOUT correction: shadow_regret.
            (
                20 * S,
                dated(20 * S, "198.51.100.5", "0", 60, "detector: suricata: sid:1"),
            ),
            // 5. Confirmed useful drops without correction -> shadow_useful.
            (
                21 * S,
                dated(
                    21 * S,
                    "198.51.100.6",
                    "25",
                    60,
                    "detector: suricata: sid:1",
                ),
            ),
            (
                22 * S,
                dated(
                    22 * S,
                    "198.51.100.7",
                    "12",
                    60,
                    "detector: suricata: sid:1",
                ),
            ),
            // 6. Uncorrected unknown drops -> shadow_unknown.
            (
                23 * S,
                dated(
                    23 * S,
                    "198.51.100.8",
                    "unknown",
                    60,
                    "detector: suricata: sid:1",
                ),
            ),
            // 7. Flushed WITH drops (placed last so real-time AuditLog append doesn't flush 5..8): shadow_regret.
            (30 * S, decision("198.51.100.4", "600s", "suricata: sid:1")),
            (31 * S, "OPERATOR_FLUSH|Released:1|At:31000".to_string()),
            (
                32 * S,
                dated(32 * S, "198.51.100.4", "9", 2, "detector: suricata: sid:1"),
            ),
        ];
        let rows = regret(records.iter().map(|(at, t)| (*at, t.as_str())));
        let c = row(&rows, "suricata").shadow_counts();
        assert_eq!(
            (c.blocks, c.regret_blocks, c.unknown_blocks, c.useful_blocks),
            (8, 5, 1, 2)
        );
        assert!(common::shadow::valid_counts(c));
        let strict = common::shadow::ShadowPolicy {
            min_decisions: 8,
            min_useful_blocks: 2,
            max_regret_num: 5,
            max_regret_den: 8,
        };
        assert_eq!(
            common::shadow::evaluate(strict, c),
            common::shadow::ShadowVerdict::RegretExceeded,
            "5 regret + 1 unknown = 6/8 > 5/8"
        );
        let six_eighths = common::shadow::ShadowPolicy {
            max_regret_num: 6,
            ..strict
        };
        assert_eq!(
            common::shadow::evaluate(six_eighths, c),
            common::shadow::ShadowVerdict::Eligible
        );

        // CLI parser validates flags, defaults, and rejects malformed ratios/policies.
        let s = |v: &[&str]| -> Vec<String> { v.iter().map(|x| (*x).to_string()).collect() };
        assert_eq!(
            parse_regret_args(&s(&["monitor", "--regret"])).unwrap(),
            (DB_FILE.to_string(), None)
        );
        assert_eq!(
            parse_regret_args(&s(&[
                "monitor",
                "--regret",
                "--shadow-gate",
                "10",
                "2",
                "1/5",
                "/tmp/a.log"
            ]))
            .unwrap(),
            (
                "/tmp/a.log".to_string(),
                Some(common::shadow::ShadowPolicy {
                    min_decisions: 10,
                    min_useful_blocks: 2,
                    max_regret_num: 1,
                    max_regret_den: 5,
                })
            )
        );
        for bad in [
            &["monitor", "--regret", "--unknown"][..],
            &["monitor", "--regret", "/a", "/b"],
            &["monitor", "--regret", "--shadow-gate"],
            &["monitor", "--regret", "--shadow-gate", "10"],
            &["monitor", "--regret", "--shadow-gate", "10", "2"],
            &["monitor", "--regret", "--shadow-gate", "x", "2", "1/5"],
            &["monitor", "--regret", "--shadow-gate", "10", "x", "1/5"],
            &["monitor", "--regret", "--shadow-gate", "10", "2", "15"],
            &["monitor", "--regret", "--shadow-gate", "10", "2", "x/5"],
            &["monitor", "--regret", "--shadow-gate", "10", "2", "1/x"],
            &["monitor", "--regret", "--shadow-gate", "0", "2", "1/5"],
            &[
                "monitor",
                "--regret",
                "--shadow-gate",
                "10",
                "2",
                "1/5",
                "--shadow-gate",
                "10",
                "2",
                "1/5",
            ],
        ] {
            assert!(parse_regret_args(&s(bad)).is_err(), "accepted {bad:?}");
        }

        // End-to-end report runner exercises exit codes and rendered shadow-gate table.
        let dir =
            std::env::temp_dir().join(format!("sokol-regret-gate-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let log_path = dir.join("audit.log");
        let log_str = log_path.to_str().unwrap();

        let (mut out, mut err) = (Vec::new(), Vec::new());
        assert_eq!(
            run_regret_report(
                &s(&["monitor", "--regret", "--unknown"]),
                &mut out,
                &mut err
            ),
            2
        );
        assert!(String::from_utf8(err).unwrap().contains("no regret report"));

        let (mut out, mut err) = (Vec::new(), Vec::new());
        assert_eq!(
            run_regret_report(&s(&["monitor", "--regret", log_str]), &mut out, &mut err),
            1
        );
        assert!(String::from_utf8(err).unwrap().contains("no regret report"));

        let mut audit = common::audit_log::AuditLog::open(&log_path).unwrap();
        for (_, rec) in &records {
            audit.append(rec.as_bytes()).unwrap();
        }
        audit.sync().unwrap();
        drop(audit);

        let (mut out_plain, mut err_plain) = (Vec::new(), Vec::new());
        assert_eq!(
            run_regret_report(
                &s(&["monitor", "--regret", log_str]),
                &mut out_plain,
                &mut err_plain
            ),
            0
        );
        let plain = String::from_utf8(out_plain).unwrap();
        assert!(err_plain.is_empty());
        assert!(plain.contains("suricata") && !plain.contains("shadow-to-action gate"));

        let (mut out_gate, mut err_gate) = (Vec::new(), Vec::new());
        assert_eq!(
            run_regret_report(
                &s(&[
                    "monitor",
                    "--regret",
                    log_str,
                    "--shadow-gate",
                    "8",
                    "2",
                    "6/8"
                ]),
                &mut out_gate,
                &mut err_gate
            ),
            0
        );
        let gated = String::from_utf8(out_gate).unwrap();
        assert!(err_gate.is_empty());
        assert!(gated
            .contains("shadow-to-action gate (min_decisions=8, min_useful=2, max_regret=6/8):"));
        assert!(gated.contains("ELIGIBLE") && gated.contains("advisory only:"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// `--shadow-verdicts` (ADR-0036): the gate's verdict per source as JSON, bound to the chain.
#[cfg(test)]
mod shadow_verdict_tests {
    use super::*;

    fn sv_args(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    /// A fresh audit chain holding `records`, in a directory of its own.
    fn sv_chain(name: &str, records: &[&str]) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("sv-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("audit.log");
        let mut log = common::audit_log::AuditLog::open(&path).unwrap();
        for r in records {
            log.append(r.as_bytes()).unwrap();
        }
        log.sync().unwrap();
        path
    }

    fn sv_run(args: &[&str]) -> (i32, serde_json::Value, String) {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = run_shadow_verdicts(&sv_args(args), &mut out, &mut err);
        let doc = serde_json::from_slice(&out).unwrap_or(serde_json::Value::Null);
        (code, doc, String::from_utf8(err).unwrap())
    }

    fn sv_source<'a>(doc: &'a serde_json::Value, name: &str) -> &'a serde_json::Value {
        doc["sources"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["source"] == name)
            .unwrap_or_else(|| panic!("no {name} in {doc}"))
    }

    const SV_USEFUL: [&str; 2] = [
        "DYNAMIC_BLOCK_V4|IP:198.51.100.1|TTL:600s|Reason:suricata: scan|Enforced|Claim:new|At:100000|Event:suricata/1",
        "BLOCK_OUTCOME|IP:198.51.100.1|Dropped:4|Seconds:5|Applied:100000|Removed:105000|Mode:observe|Cause:detector: suricata: scan",
    ];
    const SV_IDLE: [&str; 2] = [
        "DYNAMIC_BLOCK_V4|IP:198.51.100.2|TTL:600s|Reason:crowdsec: ban|Enforced|Claim:new|At:100000|Event:crowdsec/1",
        "BLOCK_OUTCOME|IP:198.51.100.2|Dropped:0|Seconds:5|Applied:100000|Removed:105000|Mode:drop|Cause:detector: crowdsec: ban",
    ];

    #[test]
    fn shadow_verdicts_name_each_sources_verdict_counts_and_the_chain_they_read() {
        let mut records: Vec<&str> = SV_USEFUL.to_vec();
        records.extend(SV_IDLE);
        let path = sv_chain("each", &records);
        let p = path.to_str().unwrap();
        let (code, doc, err) = sv_run(&[
            "monitor",
            "--shadow-verdicts",
            p,
            "--shadow-gate",
            "1",
            "1",
            "0/1",
        ]);
        assert_eq!((code, err.as_str()), (0, ""));
        assert_eq!(doc["format"], SHADOW_VERDICTS_FORMAT);
        let summary = common::audit_log::verify_chain(&path).unwrap();
        assert_eq!(doc["audit"]["head"], to_hex(&summary.head));
        assert_eq!(doc["audit"]["next_seq"], summary.next_seq);
        assert_eq!(doc["audit"]["first_seq"], summary.first_seq);
        assert_eq!(doc["audit"]["segments"], 1);
        assert_eq!(
            doc["policy"],
            serde_json::json!({"min_decisions": 1, "min_useful": 1, "max_regret_num": 0, "max_regret_den": 1})
        );
        assert_eq!(doc["gaps"], 0);
        let suricata = sv_source(&doc, "suricata");
        assert_eq!(
            (
                &suricata["verdict"],
                &suricata["blocks"],
                &suricata["useful"],
                &suricata["regret"],
                &suricata["unknown"]
            ),
            (
                &serde_json::json!("ELIGIBLE"),
                &serde_json::json!(1),
                &serde_json::json!(1),
                &serde_json::json!(0),
                &serde_json::json!(0)
            )
        );
        let crowdsec = sv_source(&doc, "crowdsec");
        assert_eq!(crowdsec["verdict"], "INSUFFICIENT_UTILITY");
        assert_eq!(
            (&crowdsec["regret"], &crowdsec["useful"]),
            (&serde_json::json!(1), &serde_json::json!(0))
        );
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn an_outcome_whose_entry_only_observed_is_counted_as_observed() {
        let records = [
            SV_USEFUL[0],
            SV_USEFUL[1],
            "DYNAMIC_BLOCK_V4|IP:198.51.100.3|TTL:600s|Reason:suricata: scan|Enforced|Claim:new|At:100000|Event:suricata/2",
            "BLOCK_OUTCOME|IP:198.51.100.3|Dropped:2|Seconds:5|Applied:100000|Removed:105000|Mode:mixed|Cause:detector: suricata: scan",
            "DYNAMIC_BLOCK_V4|IP:198.51.100.4|TTL:600s|Reason:suricata: scan|Enforced|Claim:new|At:100000|Event:suricata/3",
            "BLOCK_OUTCOME|IP:198.51.100.4|Dropped:2|Seconds:5|Applied:100000|Removed:105000|Cause:detector: suricata: scan",
        ];
        let path = sv_chain("observed", &records);
        let (code, doc, _) = sv_run(&[
            "monitor",
            "--shadow-verdicts",
            path.to_str().unwrap(),
            "--shadow-gate",
            "1",
            "1",
            "0/1",
        ]);
        assert_eq!(code, 0);
        let suricata = sv_source(&doc, "suricata");
        assert_eq!(
            (&suricata["blocks"], &suricata["observed"]),
            (&serde_json::json!(3), &serde_json::json!(1))
        );
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn a_chain_that_declares_lost_records_judges_no_source_in_shadow_verdicts() {
        let mut records: Vec<&str> = SV_USEFUL.to_vec();
        records.push("AUDIT_LOST|Records:3");
        let path = sv_chain("gap", &records);
        let (code, doc, _) = sv_run(&[
            "monitor",
            "--shadow-verdicts",
            path.to_str().unwrap(),
            "--shadow-gate",
            "1",
            "1",
            "0/1",
        ]);
        assert_eq!(code, 0);
        assert_eq!(doc["gaps"], 1);
        assert_eq!(sv_source(&doc, "suricata")["verdict"], AUDIT_GAP);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn shadow_verdicts_need_a_gate_and_a_chain_that_verifies() {
        let path = sv_chain("refuse", &SV_USEFUL);
        let p = path.to_str().unwrap();
        let (code, doc, err) = sv_run(&["monitor", "--shadow-verdicts", p]);
        assert_eq!((code, doc), (2, serde_json::Value::Null));
        assert!(err.contains("--shadow-gate"), "{err}");
        let (code, _, err) = sv_run(&[
            "monitor",
            "--shadow-verdicts",
            p,
            "--shadow-gate",
            "0",
            "1",
            "0/1",
        ]);
        assert_eq!(code, 2, "{err}");
        let absent = path.parent().unwrap().join("absent.log");
        let (code, doc, err) = sv_run(&[
            "monitor",
            "--shadow-verdicts",
            absent.to_str().unwrap(),
            "--shadow-gate",
            "1",
            "1",
            "0/1",
        ]);
        assert_eq!((code, doc), (1, serde_json::Value::Null));
        assert!(err.starts_with("no shadow verdicts:"), "{err}");
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }
}
