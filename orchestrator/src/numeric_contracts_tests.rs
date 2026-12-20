//! Numeric contracts (roadmap goal G5): docs/numeric-contracts.json says what each critical bound
//! means; the value comes from the constant itself, named here so the compiler checks it exists,
//! or, for a command-line flag, from the node's own arguments parsed with no flag given, and for a
//! setting of the peers file from what a peer gets when its entry leaves the field out.
//! The test holds the file's ids to this list both ways and renders docs/NUMERIC-CONTRACTS.md,
//! compared byte for byte (`NUMERIC_CONTRACTS_WRITE=1 cargo test -p orchestrator numeric_contracts`
//! rewrites it). No value is written twice: a number that has no name this list can reach is quoted from the code. The table ends
//! with the numbers that have no contract, from docs/numeric-contract-exemptions.json, whose `value`
//! scripts/check-numeric-contracts.py holds to the code.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::time::Duration;

use crate::mesh_sync::{AlertLevel, MeshCommand};
use crate::p2p::EnvelopeSpec;

enum Value {
    Int(u128),
    Float(f64),
    Dur(Duration),
    /// An operator gives it each time.
    Given,
}

impl From<usize> for Value {
    fn from(v: usize) -> Self {
        Value::Int(v as u128)
    }
}
impl From<u8> for Value {
    fn from(v: u8) -> Self {
        Value::Int(u128::from(v))
    }
}
impl From<u64> for Value {
    fn from(v: u64) -> Self {
        Value::Int(u128::from(v))
    }
}
impl From<u32> for Value {
    fn from(v: u32) -> Self {
        Value::Int(u128::from(v))
    }
}
impl From<i64> for Value {
    fn from(v: i64) -> Self {
        u128::try_from(v).map_or(Value::Float(v as f64), Value::Int)
    }
}
impl From<f64> for Value {
    fn from(v: f64) -> Self {
        Value::Float(v)
    }
}
impl From<Duration> for Value {
    fn from(v: Duration) -> Self {
        Value::Dur(v)
    }
}

/// Digits grouped by thousands, so 65536 and 655360 cannot be misread.
fn grouped(n: u128) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(' ');
        }
        out.push(c);
    }
    out
}

/// The value in the contract's unit, or why it cannot be shown in it.
fn render_value(v: &Value, unit: &str) -> Result<String, String> {
    let n = match v {
        Value::Given => return Ok("given, no default".into()),
        Value::Int(n) => *n,
        // A share is the one unit with a fraction: shown as the shortest text that reads back equal.
        Value::Float(f) if unit == "share" && (0.0..=1.0).contains(f) => return Ok(f.to_string()),
        Value::Float(f) => {
            if !(f.is_finite() && *f >= 0.0 && f.fract() == 0.0 && *f < 1e18) {
                return Err(format!("{f} is not a whole non-negative number"));
            }
            *f as u128
        }
        Value::Dur(d) => match unit {
            "s" if d.subsec_nanos() == 0 => u128::from(d.as_secs()),
            "ms" if d.as_nanos().is_multiple_of(1_000_000) => d.as_millis(),
            _ => {
                return Err(format!(
                    "{d:?} is not a whole number of {unit:?} (a duration is in s or ms)"
                ))
            }
        },
    };
    let mut text = grouped(n);
    if unit == "bytes" && n >= 1024 && n.is_multiple_of(1024) {
        let (k, m) = (n / 1024, n / (1024 * 1024));
        text.push_str(&if n.is_multiple_of(1024 * 1024) {
            format!(" ({} MiB)", grouped(m))
        } else {
            format!(" ({} KiB)", grouped(k))
        });
    }
    Ok(text)
}

macro_rules! nc {
    ($id:literal, $path:path) => {
        ($id, stringify!($path), Value::from($path))
    };
}

/// A flag of the node: shown as it is typed, with the value the node runs with when it is not given.
macro_rules! flag {
    ($id:literal, $args:ident . $field:ident) => {
        flag!($id, $args.$field, $args.$field)
    };
    ($id:literal, $args:ident . $field:ident, $value:expr) => {{
        let _ = &$args.$field; // the flag exists
        let shown = format!("--{}", stringify!($field).replace('_', "-"));
        ($id, &*shown.leak(), Value::from($value))
    }};
}

/// A number of a file the node reads: shown as its struct and field, with the value in force when the
/// file leaves it out.
macro_rules! setting {
    ($id:literal, $file:ident . $field:ident, $value:expr) => {{
        let _ = |s: &$file| s.$field; // the setting exists
        (
            $id,
            concat!(stringify!($file), ".", stringify!($field)),
            Value::from($value),
        )
    }};
}

/// A number an operator gives on a command line read by hand: shown as it is typed. It has no value of
/// its own: the command refuses to run without it.
macro_rules! argument {
    ($id:literal, $policy:path, $field:ident, $typed:literal) => {{
        let _ = |p: &$policy| p.$field; // what the argument sets
        ($id, $typed, Value::Given)
    }};
}

/// A number of a script that decides a source's mode: the value is read from its line in the script.
macro_rules! script {
    ($id:literal, $script:literal, $name:literal) => {
        (
            $id,
            concat!($script, ":", $name),
            script_number(
                include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../", $script)),
                $name,
            ),
        )
    };
}

/// A number that stands in the code itself, or in a constant or a flag this list cannot name (another
/// binary's, the kernel program's): the contract quotes it, and the value is the quote's one number.
/// scripts/check-numeric-contracts.py holds the quote to one place of the shipped code.
macro_rules! written {
    ($id:literal, $file:literal, $quote:literal) => {{
        let (shown, value) = quoted(
            $file,
            include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../", $file)),
            $quote,
        );
        ($id, &*shown.leak(), value)
    }};
}

/// How a quote is shown and what it says: `DELIVERY_BUDGET` of `const DELIVERY_BUDGET: …`, `--poll-secs`
/// of `default_value = "5")] poll_secs: u64`, any other as it is.
fn quoted(file: &str, text: &str, quote: &str) -> (String, Value) {
    let bare = |s: &str| s.split_whitespace().collect::<String>();
    assert!(bare(text).contains(&bare(quote)), "{file}: no {quote}");
    let word = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let start = |s: &str| {
        s.char_indices()
            .zip(std::iter::once(' ').chain(s.chars()))
            .find_map(|((i, c), before)| (c.is_ascii_digit() && !word(before)).then_some(i))
    };
    let from = &quote[start(quote).unwrap_or_else(|| panic!("no number in {quote}"))..];
    let end = from
        .find(|c: char| !(word(c) || c == '*' || c == ' '))
        .unwrap_or(from.len());
    assert!(start(&from[end..]).is_none(), "two numbers in {quote}");
    let n: u64 = from[..end]
        .split('*')
        .map(|f| f.trim().replace('_', ""))
        .map(|f| match f.strip_prefix("0x") {
            Some(hex) => u64::from_str_radix(hex, 16).unwrap(),
            None => f.parse().unwrap(),
        })
        .product();
    let value = if quote.contains("from_secs(") {
        Value::from(Duration::from_secs(n))
    } else {
        Value::from(n)
    };
    let shown = if let Some((name, _)) = quote
        .strip_prefix("const ")
        .and_then(|rest| rest.split_once(':'))
    {
        name.to_string()
    } else if let Some((_, rest)) = quote.split_once(")] ") {
        let (field, _) = rest.split_once(':').unwrap();
        format!("--{}", field.replace('_', "-"))
    } else {
        quote.to_string()
    };
    (format!("{file}:{shown}"), value)
}

/// `NAME = 2 * 3600` of a script as its number; a `--flag` it takes is the operator's.
fn script_number(text: &str, name: &str) -> Value {
    if name.starts_with("--") {
        assert!(text.contains(&format!("add_argument(\"{name}\", required=True")));
        return Value::Given;
    }
    let line = text
        .lines()
        .find_map(|l| l.strip_prefix(name)?.strip_prefix(" = "))
        .unwrap_or_else(|| panic!("no {name}"));
    Value::Int(
        line.split('*')
            .map(|n| n.trim().parse::<u128>().unwrap())
            .product(),
    )
}

/// Every contracted constant, flag, setting, argument, script's number and number in the code: the id its entry in docs/numeric-contracts.json carries.
fn constants() -> Vec<(&'static str, &'static str, Value)> {
    let args = no_flags();
    let peers = super::PeerLimits::from_args(&args);
    vec![
        flag!("NC-MIN-BLOCK-PREFIX-V4", args.min_block_prefix_v4),
        flag!("NC-MIN-BLOCK-PREFIX-V6", args.min_block_prefix_v6),
        flag!("NC-BLOCK-TTL", args.block_ttl),
        flag!("NC-BLOCK-TTL-MAX", args.block_ttl_max),
        flag!("NC-QUORUM", args.quorum, peers.quorum.k),
        flag!(
            "NC-QUORUM-PREFIX-V4",
            args.quorum_prefix_v4,
            peers.quorum.wide_v4
        ),
        flag!(
            "NC-QUORUM-PREFIX-V6",
            args.quorum_prefix_v6,
            peers.quorum.wide_v6
        ),
        flag!(
            "NC-PEER-MAX-ACTIVE",
            args.peer_max_active,
            peers.default.max_active
        ),
        flag!("NC-PEER-MAX-TTL", args.peer_max_ttl, peers.default.max_ttl),
        setting!(
            "NC-PEER-MIN-PREFIX-V4",
            EnvelopeSpec.min_prefix_v4,
            peers.default.min_prefix_v4
        ),
        setting!(
            "NC-PEER-MIN-PREFIX-V6",
            EnvelopeSpec.min_prefix_v6,
            peers.default.min_prefix_v6
        ),
        flag!("NC-ATTACK-DROPS", args.attack_drops_per_sec),
        flag!("NC-ATTACK-REPORT-TTL", args.attack_report_ttl_secs),
        flag!("NC-STORM-THRESHOLD", args.storm_threshold),
        flag!("NC-RX-RATE-ALERT", args.rx_rate_alert_pps),
        flag!("NC-AUDIT-MAX-BYTES", args.audit_max_bytes),
        flag!("NC-AUDIT-KEEP", args.audit_keep),
        flag!("NC-AUDIT-HEAD-INTERVAL", args.audit_head_secs),
        flag!("NC-ANCHOR-INTERVAL", args.anchor_secs),
        nc!("NC-HANDSHAKE-TIMEOUT", crate::p2p::HANDSHAKE_TIMEOUT),
        nc!("NC-PENDING-HANDSHAKES", crate::p2p::MAX_PENDING_HANDSHAKES),
        nc!(
            "NC-PENDING-PER-ADDRESS",
            crate::p2p::MAX_PENDING_PER_ADDRESS
        ),
        nc!(
            "NC-CONNECTIONS-PER-NODE",
            crate::p2p::MAX_CONNECTIONS_PER_NODE
        ),
        nc!("NC-PEER-FRAME-RATE", crate::p2p::FRAMES_PER_SEC),
        nc!("NC-PEER-FRAME-BURST", crate::p2p::FRAME_BURST),
        nc!("NC-PEER-BYTE-RATE", crate::p2p::BYTES_PER_SEC),
        nc!("NC-PEER-BYTE-BURST", crate::p2p::BYTE_BURST),
        nc!("NC-MAX-FRAME", crate::p2p::MAX_FRAME_BYTES),
        nc!(
            "NC-SNAPSHOT-PAYLOAD",
            crate::mesh_sync::SNAPSHOT_PAYLOAD_BUDGET
        ),
        nc!("NC-SYNC-COOLDOWN", super::SYNC_COOLDOWN),
        nc!("NC-URGENT-QUEUE", crate::p2p::URGENT_QUEUE),
        nc!("NC-BULK-QUEUE", crate::p2p::BULK_QUEUE),
        nc!("NC-CLOCK-SKEW", common::replay::MAX_CLOCK_SKEW_MS),
        nc!("NC-REPLAY-WINDOW", common::replay::REPLAY_WINDOW_MS),
        nc!("NC-REPLAY-PER-SENDER", crate::p2p::REPLAY_PER_SENDER),
        nc!("NC-IPC-CONNECTIONS", super::IPC_MAX_CONNS),
        nc!("NC-IPC-IDLE", super::IPC_IDLE),
        nc!("NC-IPC-LINE-BYTES", super::MAX_IPC_LINE),
        nc!("NC-IPC-LINE-RATE", super::IPC_LINES_PER_SEC),
        nc!("NC-IPC-LINE-BURST", super::IPC_LINE_BURST),
        nc!("NC-IPC-TOTAL-RATE", super::IPC_TOTAL_PER_SEC),
        nc!("NC-IPC-TOTAL-BURST", super::IPC_TOTAL_BURST),
        nc!("NC-CONTROL-CONNECTIONS", super::CONTROL_MAX_CONNS),
        nc!("NC-CONTROL-IDLE", super::CONTROL_IDLE),
        nc!("NC-CONTROL-LINE-BYTES", crate::control::MAX_LINE),
        nc!("NC-CONTROL-LINE-RATE", super::CONTROL_LINES_PER_SEC),
        nc!("NC-CONTROL-LINE-BURST", super::CONTROL_LINE_BURST),
        nc!("NC-BLOCKLIST-CAPACITY", common::BLOCKLIST_CAPACITY),
        nc!("NC-KNOWN-CLAIMS", crate::block_table::MAX_KNOWN_CLAIMS),
        nc!("NC-OWN-RESERVE", crate::block_table::OWN_RESERVE),
        flag!(
            "NC-PEER-SHARE-DEFAULT",
            args.peer_max_known,
            peers.default.max_known
        ),
        nc!("NC-REFUSED-CLAIMS", crate::block_table::MAX_REFUSED_CLAIMS),
        nc!(
            "NC-PEER-RETRACTIONS",
            crate::block_table::MAX_PEER_RETRACTIONS
        ),
        nc!("NC-LEASE-ROOM-BATCH", crate::block_table::LEASE_ROOM_BATCH),
        nc!("NC-STRIKE-TARGETS", crate::block_table::MAX_STRIKES),
        nc!("NC-STRIKE-MEMORY", crate::block_table::STRIKE_MEMORY),
        nc!("NC-EVENT-IDS", crate::block_table::MAX_EVENTS),
        nc!("NC-EVENT-MEMORY", crate::block_table::EVENT_MEMORY),
        nc!("NC-REASON-BYTES", crate::block_table::MAX_REASON_BYTES),
        nc!(
            "NC-SUPPORT-PER-TARGET",
            crate::block_table::MAX_SUPPORT_PER_TARGET
        ),
        nc!(
            "NC-SUPPORT-TARGETS",
            crate::block_table::MAX_SUPPORT_TARGETS
        ),
        nc!(
            "NC-SUPPORT-REASONS",
            crate::block_table::MAX_SUPPORT_REASONS
        ),
        nc!("NC-FORGET-GRACE", crate::block_table::FORGET_GRACE),
        nc!(
            "NC-RETRIES-PER-TICK",
            crate::block_table::MAX_RETRIES_PER_TICK
        ),
        nc!("NC-TICK-SETTLES", crate::block_table::MAX_TICK_SETTLES),
        nc!("NC-MESH-FLOORS", crate::block_table::MAX_MESH_FLOORS),
        nc!("NC-STATE-FILE-BYTES", crate::state_input::MAX_STATE_BYTES),
        nc!("NC-DURABLE-WAIT", crate::state_store::DURABLE_WAIT),
        nc!("NC-STALE-AFTER", crate::state_store::STALE_AFTER),
        nc!("NC-COPY-SPACING", crate::state_store::COPY_SPACING),
        nc!("NC-AUDIT-RECORD-PAYLOAD", common::audit_log::MAX_PAYLOAD),
        nc!(
            "NC-AUDIT-SEGMENTS",
            common::audit_log::MAX_RETAINED_SEGMENTS
        ),
        nc!("NC-EVENTS-PER-CPU", common::MAX_EVENTS_PER_CPU_PER_SEC),
        nc!("NC-EVENTS-RING", common::EVENTS_RING_BYTES),
        nc!("NC-SOURCE-LABELS", crate::detections::MAX_SOURCES),
        nc!("NC-ISSUER-LABELS", crate::detections::MAX_ISSUERS),
        nc!("NC-CLOCK-STEP", crate::clock_watch::STEP_THRESHOLD_MS),
        nc!(
            "NC-FLOWSPEC-OPS-PER-ROUND",
            crate::flowspec::MAX_OPS_PER_ROUND
        ),
        nc!("NC-FLOWSPEC-CALL-TIMEOUT", crate::flowspec::CALL_TIMEOUT),
        nc!("NC-FLOWSPEC-RIB-BYTES", crate::flowspec::MAX_RIB_BYTES),
        nc!("NC-FLOWSPEC-SHUTDOWN", crate::flowspec::SHUTDOWN_BUDGET),
        nc!("NC-SOURCE-MODES", crate::block_table::MAX_SOURCE_NAMES),
        nc!("NC-SOURCE-MODES-FILE", crate::source_modes::MAX_FILE_BYTES),
        nc!("NC-SOURCE-NAME-BYTES", crate::source_modes::MAX_NAME_BYTES),
        nc!(
            "NC-SOURCE-CAUSE-BYTES",
            crate::source_modes::MAX_CAUSE_BYTES
        ),
        argument!(
            "NC-GATE-MIN-DECISIONS",
            common::shadow::ShadowPolicy,
            min_decisions,
            "--shadow-gate MIN_DECISIONS"
        ),
        argument!(
            "NC-GATE-MIN-USEFUL",
            common::shadow::ShadowPolicy,
            min_useful_blocks,
            "--shadow-gate MIN_USEFUL"
        ),
        argument!(
            "NC-GATE-MAX-REGRET",
            common::shadow::ShadowPolicy,
            max_regret_num,
            "--shadow-gate NUM/DEN"
        ),
        script!(
            "NC-VERDICT-RENEWAL",
            "scripts/shadow-bridge.py",
            "REFRESH_SECONDS"
        ),
        script!(
            "NC-VERDICT-SOURCES",
            "scripts/shadow-bridge.py",
            "MAX_SOURCES"
        ),
        script!(
            "NC-VERDICT-GAP",
            "scripts/mode-compiler.py",
            "MAX_VERDICT_GAP_SECONDS"
        ),
        script!("NC-BRAKE", "scripts/mode-compiler.py", "--brake"),
        script!(
            "NC-BRAKE-MIN",
            "scripts/mode-compiler.py",
            "MIN_BRAKE_SECONDS"
        ),
        script!(
            "NC-BRAKE-MAX",
            "scripts/mode-compiler.py",
            "MAX_BRAKE_SECONDS"
        ),
        script!(
            "NC-CHALLENGERS",
            "scripts/mode-compiler.py",
            "MAX_CHALLENGERS"
        ),
        script!(
            "NC-CHALLENGE-WINDOW",
            "scripts/mode-compiler.py",
            "CHALLENGE_WINDOW_SECONDS"
        ),
        script!(
            "NC-CHALLENGES-PER-WINDOW",
            "scripts/mode-compiler.py",
            "MAX_CHALLENGES_PER_WINDOW"
        ),
        script!(
            "NC-REPLAYS-PER-RUN",
            "scripts/source-challenge.py",
            "MAX_REPLAYS"
        ),
        nc!("NC-GATE-FLUSHES", orchestrator::limits::MAX_FLUSHES),
        nc!("NC-GATE-ENDS", orchestrator::limits::MAX_ENDS),
        nc!(
            "NC-GATE-CORRECTIONS",
            orchestrator::limits::CORRECTION_HORIZON_MS
        ),
        nc!(
            "NC-GATE-FLUSH-WINDOW",
            orchestrator::limits::FLUSH_WINDOW_MS
        ),
        nc!("NC-LISTED-BANS", super::LIST_BANS_MAX),
        nc!("NC-CROWDSEC-OUTBOX", orchestrator::limits::CROWDSEC_OUTBOX),
        nc!("NC-SURICATA-OUTBOX", orchestrator::limits::SURICATA_OUTBOX),
        nc!(
            "NC-SURICATA-COOLDOWNS",
            orchestrator::limits::SURICATA_COOLDOWNS
        ),
        nc!("NC-EVE-LINE-BYTES", orchestrator::limits::EVE_LINE_BYTES),
        nc!(
            "NC-TRAP-SUBMIT-QUEUE",
            orchestrator::limits::TRAP_SUBMIT_QUEUE
        ),
        nc!("NC-TRAP-OUTBOX", orchestrator::limits::TRAP_OUTBOX),
        nc!(
            "NC-TRAP-CONNECTIONS",
            orchestrator::limits::TRAP_CONNECTIONS
        ),
        nc!("NC-TRAP-SESSION", orchestrator::limits::TRAP_SESSION),
        nc!("NC-SIGNAL-BYTES", orchestrator::delivery::MAX_SIGNAL_BYTES),
        nc!("NC-ANSWER-BYTES", orchestrator::delivery::MAX_ANSWER_BYTES),
        nc!("NC-DIAL-BACKOFF-MIN", crate::p2p::DIAL_BACKOFF_MIN),
        nc!("NC-DIAL-BACKOFF-MAX", crate::p2p::DIAL_BACKOFF_MAX),
        nc!("NC-DIGEST-INTERVAL", crate::mesh_sync::DIGEST_INTERVAL),
        nc!("NC-RETRACTORS", crate::block_table::MAX_RETRACTORS),
        nc!("NC-OUTCOMES", crate::block_table::MAX_OUTCOMES),
        nc!("NC-CAPACITY-WARNING", crate::block_table::WATERMARK),
        nc!("NC-PROTECTED-REFRESH", super::PROTECTED_REFRESH),
        nc!("NC-LOAD-REPORT", common::load::TELEMETRY_INTERVAL_MS),
        nc!("NC-PEER-SILENCE", common::load::PEER_SILENCE_MS),
        nc!("NC-STATE-RETRY", crate::state_store::RETRY_AFTER),
        nc!("NC-AUDIT-QUEUE", super::SentinelDb::QUEUE_CAPACITY),
        nc!("NC-AUDIT-SYNC-INTERVAL", super::SentinelDb::SYNC_INTERVAL),
        nc!("NC-AUDIT-SYNC-BATCH", super::SentinelDb::SYNC_BATCH),
        nc!(
            "NC-WITNESS-INTERVAL",
            crate::mesh_sync::WITNESS_MIN_INTERVAL
        ),
        nc!("NC-FLOWSPEC-ROUND-PAUSE", crate::flowspec::ROUND_PAUSE),
        nc!("NC-ANSWER-TIMEOUT", orchestrator::delivery::ANSWER_TIMEOUT),
        nc!(
            "NC-DELIVERY-BACKOFF-MIN",
            orchestrator::delivery::BACKOFF_MIN
        ),
        nc!(
            "NC-DELIVERY-BACKOFF-MAX",
            orchestrator::delivery::BACKOFF_MAX
        ),
        written!(
            "NC-MESH-CONNECTIONS",
            "orchestrator/src/main.rs",
            r#"mesh_cmd_tx.clone(), 100,"#
        ),
        written!(
            "NC-LINK-PING",
            "orchestrator/src/p2p.rs",
            r#"interval(Duration::from_secs(10))"#
        ),
        written!(
            "NC-LINK-SILENCE",
            "orchestrator/src/p2p.rs",
            r#"Duration::from_secs(30),"#
        ),
        written!(
            "NC-FRAME-READ",
            "orchestrator/src/p2p.rs",
            r#"Some(_) => tokio::time::Instant::now() + Duration::from_secs(5),"#
        ),
        written!(
            "NC-FRAME-WRITE",
            "orchestrator/src/p2p.rs",
            r#"timeout(Duration::from_secs(5), writer.write_all(&frame))"#
        ),
        written!(
            "NC-PEER-COMMANDS",
            "orchestrator/src/main.rs",
            r#"channel::<MeshCommand>(1000)"#
        ),
        written!(
            "NC-LOAD-REPORTS-WAITING",
            "orchestrator/src/main.rs",
            r#"channel::<NodeTelemetry>(1000)"#
        ),
        written!(
            "NC-LOCAL-COMMANDS",
            "orchestrator/src/main.rs",
            r#"channel::<mesh_sync::LocalCommand>(1000)"#
        ),
        written!(
            "NC-STORM-HOLD",
            "orchestrator/src/main.rs",
            r#"args.ipv6_prefix.clone(), Duration::from_secs(30),"#
        ),
        written!(
            "NC-EVENT-ID",
            "orchestrator/src/signal.rs",
            r#"64).contains(&id.len())"#
        ),
        written!(
            "NC-SIGNAL-REASON",
            "orchestrator/src/signal.rs",
            r#".take(200)"#
        ),
        written!(
            "NC-OPERATOR-TOKEN",
            "orchestrator/src/bin/interdict-ctl.rs",
            r#"token.len() >= 16"#
        ),
        written!(
            "NC-STATUS-FRESH",
            "orchestrator/src/metrics.rs",
            r#"age <= std::time::Duration::from_secs(5)"#
        ),
        written!(
            "NC-RENEWAL-PART",
            "orchestrator/src/block_table.rs",
            r#"have.saturating_add(ms(t) / 4)"#
        ),
        written!(
            "NC-FINAL-STATE-WAIT",
            "orchestrator/src/main.rs",
            r#"persist_now(&state_store, &blocks, Duration::from_secs(5))"#
        ),
        written!(
            "NC-EVENT-SAMPLE",
            "ebpf/src/main.rs",
            r#"stats.observed_packets) & 0xFF)"#
        ),
        written!("NC-EVENT-WINDOW", "ebpf/src/main.rs", r#">= 1_000_000_000"#),
        written!(
            "NC-HOOK-BUDGET",
            "orchestrator/src/bin/interdict-fastnetmon-notify.rs",
            r#"const DELIVERY_BUDGET: Duration = Duration::from_secs(3);"#
        ),
        written!(
            "NC-LAPI-TIMEOUT",
            "orchestrator/src/bin/interdict-crowdsec.rs",
            r#".timeout(Duration::from_secs(10))"#
        ),
        written!(
            "NC-CROWDSEC-POLL",
            "orchestrator/src/bin/interdict-crowdsec.rs",
            r#"default_value = "5")] poll_secs: u64"#
        ),
        written!(
            "NC-CROWDSEC-RATE",
            "orchestrator/src/bin/interdict-crowdsec.rs",
            r#"default_value = "200")] max_signals_per_sec: NonZeroU32"#
        ),
        written!(
            "NC-SURICATA-SEVERITY",
            "orchestrator/src/bin/interdict-suricata.rs",
            r#"default_value = "2")] max_severity: u64"#
        ),
        written!(
            "NC-SURICATA-NO-SEVERITY",
            "orchestrator/src/bin/interdict-suricata.rs",
            r#"unwrap_or(3)"#
        ),
        written!(
            "NC-SURICATA-COOLDOWN",
            "orchestrator/src/bin/interdict-suricata.rs",
            r#"default_value = "60")] cooldown_secs: u64"#
        ),
        written!(
            "NC-SURICATA-RATE",
            "orchestrator/src/bin/interdict-suricata.rs",
            r#"default_value = "50")] max_signals_per_sec: u32"#
        ),
        written!(
            "NC-SURICATA-AGE",
            "orchestrator/src/bin/interdict-suricata.rs",
            r#"default_value = "600", value_parser = forwarding_age_secs)] max_alert_age_secs: u64"#
        ),
        written!(
            "NC-TRAP-FIRST-BYTES",
            "orchestrator/src/bin/trident_trap.rs",
            r#"timeout(Duration::from_secs(5), stream.read(&mut buf))"#
        ),
        written!(
            "NC-TRAP-CAPTURE",
            "orchestrator/src/bin/trident_trap.rs",
            r#"2 * 1024 * 1024"#
        ),
        written!(
            "NC-TRAP-JAIL-CAPTURE",
            "orchestrator/src/bin/trident_trap.rs",
            r#"captured_data.len() > 1024 * 1024"#
        ),
        written!(
            "NC-GATE-EARLY-LIFT",
            "orchestrator/src/bin/monitor.rs",
            r#"seconds.saturating_mul(2000) < ttl"#
        ),
        written!(
            "NC-IPV6-EXTENSIONS",
            "ebpf/src/main.rs",
            r#"..4 { match curr_next {"#
        ),
    ]
}

fn no_flags() -> super::Args {
    use clap::Parser;
    super::Args::try_parse_from(["interdictd"]).unwrap()
}

const FIELDS: [&str; 6] = ["id", "unit", "scope", "source", "promises", "not"];

fn docs() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../docs")
}

/// A contract's id: NC- and upper-case words joined by single hyphens.
fn id_shape(id: &str) -> bool {
    id.strip_prefix("NC-").is_some_and(|rest| {
        !rest.is_empty()
            && rest.split('-').all(|w| {
                !w.is_empty()
                    && w.bytes()
                        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
            })
    })
}

fn cell(s: &str) -> String {
    s.replace('|', "\\|").replace('\n', " ")
}

/// A reference: an ADR or a finding id stays text; a test name is a code span (scripts/check-claims.sh
/// then requires it to be in the compiler's list of tests).
fn reference(r: &str) -> String {
    if r.bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        && r.contains('_')
    {
        format!("`{r}`")
    } else {
        cell(r)
    }
}

/// The contracts file against the constants: every problem found, and the rendering.
fn check_and_render(
    doc: &serde_json::Value,
    consts: &[(&str, &str, Value)],
) -> (Vec<String>, String) {
    let mut problems = Vec::new();
    let mut by_id: BTreeMap<&str, (&str, &Value)> = BTreeMap::new();
    for (id, path, v) in consts {
        if by_id.insert(id, (path, v)).is_some() {
            problems.push(format!("{id} names two constants"));
        }
    }
    if doc.get("format").and_then(|f| f.as_str()) != Some("interdict.numeric-contracts@1") {
        problems.push("format is not interdict.numeric-contracts@1".into());
    }
    let groups = doc
        .get("groups")
        .and_then(|g| g.as_array())
        .cloned()
        .unwrap_or_default();
    let mut out = String::from(
        "# Numeric contracts\n\n\
         Generated from `docs/numeric-contracts.json` and the constants themselves by\n\
         `orchestrator/src/numeric_contracts_tests.rs`; do not edit (roadmap goal G5). The value\n\
         column is read from the code (for a flag or a setting of the peers file, what the node runs\n\
         with when it is not given; an argument has no value but the one typed); the words are the contract. Behaviour that depends on a\n\
         bound is a row of [INVARIANTS.md](INVARIANTS.md); an entry cites it.\n",
    );
    let mut seen = BTreeSet::new();
    for g in &groups {
        let title = g.get("title").and_then(|t| t.as_str()).unwrap_or("");
        if title.is_empty() {
            problems.push("a group has no title".into());
        }
        out.push_str(&format!(
            "\n## {}\n\n| Id | Constant, flag or setting | Value | Unit | Scope | Source | Promises | Does not promise | Refs |\n\
             |---|---|---|---|---|---|---|---|---|\n",
            cell(title)
        ));
        for c in g
            .get("contracts")
            .and_then(|c| c.as_array())
            .into_iter()
            .flatten()
        {
            let f = |k: &str| {
                c.get(k)
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_string()
            };
            let id = f("id");
            for k in FIELDS {
                if f(k).is_empty() {
                    problems.push(format!("{id:?}: {k} is missing or empty"));
                }
            }
            if !id_shape(&id) {
                problems.push(format!("{id:?} is not an NC- id"));
            }
            if !seen.insert(id.clone()) {
                problems.push(format!("{id} is listed twice"));
            }
            let refs: Vec<String> = c
                .get("refs")
                .and_then(|r| r.as_array())
                .map(|a| a.iter().filter_map(|x| x.as_str()).map(reference).collect())
                .unwrap_or_default();
            if refs.is_empty() {
                problems.push(format!("{id}: refs is missing or empty"));
            }
            let (path, value) = match by_id.get(id.as_str()) {
                Some((path, v)) => match render_value(v, &f("unit")) {
                    Ok(text) => (format!("`{}`", path.replace(' ', "")), text),
                    Err(why) => {
                        problems.push(format!("{id}: {why}"));
                        (String::new(), String::new())
                    }
                },
                None => {
                    problems.push(format!("{id} is in the file but names no constant here"));
                    (String::new(), String::new())
                }
            };
            out.push_str(&format!(
                "| {} | {} | {} | {} | {} | {} | {} | {} | {} |\n",
                cell(&id),
                path,
                value,
                cell(&f("unit")),
                cell(&f("scope")),
                cell(&f("source")),
                cell(&f("promises")),
                cell(&f("not")),
                refs.join(", ")
            ));
        }
    }
    for id in by_id.keys() {
        if !seen.contains(*id) {
            problems.push(format!(
                "{id} names a constant but has no entry in the file"
            ));
        }
    }
    if seen.is_empty() {
        problems.push("the file lists no contract: an empty scope is not a pass".into());
    }
    (problems, out)
}

fn load(file: &str) -> serde_json::Value {
    let text = std::fs::read_to_string(docs().join(file)).expect(file);
    serde_json::from_str(&text).expect(file)
}

/// The numbers without a contract, as the exemptions list them: none is left out of the document
/// because somebody judged it not critical.
fn render_exempted(doc: &serde_json::Value) -> String {
    let mut out = String::from(
        "\n## Numbers without a contract\n\n\
         As the code declares them (`docs/numeric-contract-exemptions.json`, held to the code by\n\
         `scripts/check-numeric-contracts.py`). One that behaviour comes to depend on gets a contract above.\n\n\
         | File | Constant, flag or setting | Declared as | Kind | What it is |\n|---|---|---|---|---|\n",
    );
    for (list, name) in [
        ("exemptions", "const"),
        ("flag_exemptions", "flag"),
        ("setting_exemptions", "setting"),
        ("script_exemptions", "name"),
        ("in_place", "fn"),
    ] {
        for e in doc[list].as_array().into_iter().flatten() {
            let f = |k: &str| cell(e[k].as_str().unwrap_or(""));
            let value = f("value");
            // a script's flag is cited with its script: no binary of ours declares it
            let shown = match (list, f(name)) {
                ("script_exemptions", flag) if flag.starts_with("--") => {
                    format!("{}:{flag}", f("path"))
                }
                (_, shown) => shown,
            };
            out.push_str(&format!(
                "| {} | `{}` | {} | {} | {} |\n",
                f("path"),
                shown,
                if value.is_empty() {
                    "read from the file".to_string()
                } else {
                    format!("`{value}`")
                },
                f("category"),
                f("reason"),
            ));
        }
    }
    out
}

#[test]
fn every_numeric_contract_names_its_constant_and_the_table_is_its_rendering() {
    let (problems, mut rendered) = check_and_render(&load("numeric-contracts.json"), &constants());
    rendered.push_str(&render_exempted(&load("numeric-contract-exemptions.json")));
    assert!(problems.is_empty(), "numeric contracts: {problems:#?}");
    let table = docs().join("NUMERIC-CONTRACTS.md");
    if std::env::var_os("NUMERIC_CONTRACTS_WRITE").is_some() {
        std::fs::write(&table, &rendered).expect("write docs/NUMERIC-CONTRACTS.md");
    }
    let committed = std::fs::read_to_string(&table).unwrap_or_default();
    assert!(
        committed == rendered,
        "docs/NUMERIC-CONTRACTS.md is not the rendering of docs/numeric-contracts.json and the constants; \
         run NUMERIC_CONTRACTS_WRITE=1 cargo test -p orchestrator numeric_contracts"
    );
}

/// What the contracts of a peer's envelope say: a field its entry leaves out, and the whole envelope
/// when it has none, is the node's default; a field it gives is that peer's own.
#[test]
fn a_peers_envelope_sets_what_it_names_and_leaves_the_rest_at_the_default() {
    let dir = std::env::temp_dir().join(format!("interdict-nc-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("peers.json");
    let key = crate::p2p::NodeCrypto::generate().public_key_hex();
    std::fs::write(
        &path,
        format!(
            r#"[{{"node_id": 2, "public_key": "{key}", "envelope": {{"min_prefix_v4": 24}}}},
               {{"node_id": 3, "public_key": "{key}", "envelope": {{"min_prefix_v6": 64}}}},
               {{"node_id": 4, "public_key": "{key}"}}]"#
        ),
    )
    .unwrap();
    let trust = crate::p2p::TrustStore::load(&path).unwrap();
    std::fs::remove_dir_all(dir).unwrap();
    let limits = super::PeerLimits::from_args(&no_flags());
    let (own, default) = (limits.per_peer(&trust), limits.default);
    assert_eq!((default.min_prefix_v4, default.min_prefix_v6), (0, 0));
    assert_eq!(
        own.get(&2),
        Some(&crate::block_table::Envelope {
            min_prefix_v4: 24,
            ..default
        })
    );
    assert_eq!(
        own.get(&3),
        Some(&crate::block_table::Envelope {
            min_prefix_v6: 64,
            ..default
        })
    );
    assert!(!own.contains_key(&4), "node 4 runs with the default");
}

#[test]
fn a_contract_without_its_constant_or_a_constant_without_its_contract_is_refused() {
    let doc = load("numeric-contracts.json");
    let mut consts = constants();
    let dropped = consts.pop().expect("at least one constant");
    let (problems, _) = check_and_render(&doc, &consts);
    assert!(
        problems
            .iter()
            .any(|p| p.starts_with(dropped.0) && p.contains("names no constant")),
        "{problems:?}"
    );
    consts.push(dropped);
    consts.push((
        "NC-NOT-IN-THE-FILE",
        "crate::p2p::BULK_QUEUE",
        Value::from(crate::p2p::BULK_QUEUE),
    ));
    let (problems, _) = check_and_render(&doc, &consts);
    assert_eq!(
        problems,
        vec!["NC-NOT-IN-THE-FILE names a constant but has no entry in the file".to_string()]
    );
    let (problems, _) = check_and_render(
        &serde_json::json!({"format": "interdict.numeric-contracts@1", "groups": []}),
        &[],
    );
    assert!(
        problems.iter().any(|p| p.contains("empty scope")),
        "{problems:?}"
    );
}

#[test]
fn a_contract_with_an_empty_field_or_a_bad_id_is_refused() {
    let entry = |id: &str, promises: &str| {
        serde_json::json!({"format": "interdict.numeric-contracts@1", "groups": [{"title": "t", "contracts": [
            {"id": id, "unit": "messages", "scope": "s", "source": "c", "promises": promises, "not": "n", "refs": ["ADR-0013"]}
        ]}]})
    };
    let consts = [(
        "NC-BULK-QUEUE",
        "crate::p2p::BULK_QUEUE",
        Value::from(crate::p2p::BULK_QUEUE),
    )];
    assert!(check_and_render(&entry("NC-BULK-QUEUE", "p"), &consts)
        .0
        .is_empty());
    let (problems, _) = check_and_render(&entry("NC-BULK-QUEUE", "  "), &consts);
    assert_eq!(
        problems,
        vec!["\"NC-BULK-QUEUE\": promises is missing or empty".to_string()]
    );
    for bad in [
        "NC-",
        "NC-bulk",
        "NC--BULK",
        "NC-BULK-",
        "BULK-QUEUE",
        "NC-BULK-QUEUE\n",
    ] {
        assert!(!id_shape(bad), "{bad:?}");
    }
}

#[test]
fn a_value_is_shown_exactly_in_its_unit_or_refused() {
    assert_eq!(
        render_value(&Value::Int(65_536), "entries").unwrap(),
        "65 536"
    );
    assert_eq!(
        render_value(&Value::Int(131_072), "bytes").unwrap(),
        "131 072 (128 KiB)"
    );
    assert_eq!(
        render_value(&Value::Float(4.0 * 1024.0 * 1024.0), "bytes/s").unwrap(),
        "4 194 304"
    );
    assert_eq!(
        render_value(&Value::Int(33_554_432), "bytes").unwrap(),
        "33 554 432 (32 MiB)"
    );
    assert_eq!(
        render_value(&Value::Dur(Duration::from_secs(86_400)), "s").unwrap(),
        "86 400"
    );
    assert_eq!(
        render_value(&Value::Dur(Duration::from_secs(2)), "ms").unwrap(),
        "2 000"
    );
    assert!(render_value(&Value::Dur(Duration::from_millis(1500)), "s").is_err());
    assert!(render_value(&Value::Dur(Duration::from_secs(5)), "entries").is_err());
    assert!(render_value(&Value::Float(0.5), "frames/s").is_err());
    assert_eq!(render_value(&Value::Float(0.5), "share").unwrap(), "0.5");
    assert!(render_value(&Value::Float(1.5), "share").is_err());
    assert!(render_value(&Value::Float(f64::NAN), "frames/s").is_err());
}

#[test]
fn a_quote_is_read_as_its_one_number_and_shown_by_the_name_it_declares() {
    let code = "const A: Duration =\n    Duration::from_secs(3);\n#[arg(long, default_value = \"5\")]\n poll_secs: u64, x > 2 * 1024, y & 0xFF) f(a, 7)";
    let show = |quote: &str| {
        let (shown, value) = quoted("f.rs", code, quote);
        let unit = if quote.contains("from_secs") {
            "s"
        } else {
            "n"
        };
        (shown, render_value(&value, unit).unwrap())
    };
    for (quote, shown, value) in [
        ("const A: Duration = Duration::from_secs(3);", "f.rs:A", "3"),
        (
            "default_value = \"5\")] poll_secs: u64",
            "f.rs:--poll-secs",
            "5",
        ),
        ("x > 2 * 1024", "f.rs:x > 2 * 1024", "2 048"),
        ("& 0xFF)", "f.rs:& 0xFF)", "255"),
    ] {
        assert_eq!(show(quote), (shown.to_string(), value.to_string()));
    }
    for bad in ["f(a, 8)", "f(a", "0xFF) f(a, 7)"] {
        assert!(
            std::panic::catch_unwind(|| quoted("f.rs", code, bad)).is_err(),
            "{bad}"
        );
    }
}

#[test]
fn an_adapter_signal_line_is_exactly_as_long_as_the_node_admits() {
    // NC-SIGNAL-BYTES says it equals NC-IPC-LINE-BYTES: an adapter allowed more would send lines
    // the node closes the connection over; one allowed less would refuse what the node admits.
    assert_eq!(
        orchestrator::delivery::MAX_SIGNAL_BYTES as u64,
        super::MAX_IPC_LINE
    );
}

/// What a queue's contract calls a command. No default arm: a new command does not compile until
/// it has a word, and the test below then wants it in the scope of the queue that carries it.
fn queue_word(command: &MeshCommand) -> &'static str {
    match command {
        MeshCommand::Claim { .. } => "claims",
        MeshCommand::Retract { .. } => "retractions",
        MeshCommand::Digest { .. } => "digests",
        MeshCommand::SyncRequest { .. } => "sync requests",
        MeshCommand::BlockSync { .. } => "snapshots",
        MeshCommand::Telemetry { .. } => "telemetry",
        MeshCommand::Alert { .. } => "alerts",
        MeshCommand::AuditHead { .. } => "audit heads",
    }
}

/// The words of a scope's parenthesis: "... queue (a, b, c)".
fn scope_words(doc: &serde_json::Value, id: &str) -> BTreeSet<String> {
    let scope = doc["groups"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|g| g["contracts"].as_array().unwrap())
        .find(|c| c["id"] == id)
        .and_then(|c| c["scope"].as_str())
        .unwrap();
    let (_, list) = scope.split_once('(').unwrap();
    list.trim_end_matches(')')
        .split(", ")
        .map(str::to_string)
        .collect()
}

#[test]
fn each_queue_contract_names_the_commands_the_node_puts_in_that_queue() {
    // Codex 21742b61 (2026-12-17): after snapshots and digests changed queues on 2026-12-04 the
    // contracts still named the old ones, and nothing compared a scope with the code.
    let (issuer, text) = (1, String::new);
    let commands = [
        MeshCommand::Claim {
            claim: crate::block_table::Claim {
                issuer,
                kind: crate::block_table::ClaimKind::Detector,
                target: text(),
                issued_ms: 0,
                expires_ms: None,
                reason: text(),
            },
        },
        MeshCommand::Retract {
            issuer,
            claims: vec![],
        },
        MeshCommand::Digest {
            issuer,
            digest: text(),
        },
        MeshCommand::SyncRequest { issuer },
        MeshCommand::BlockSync {
            issuer,
            claims: vec![],
            retracted: vec![],
        },
        MeshCommand::Telemetry {
            node_id: issuer,
            rx_pps: 0,
            drops_per_sec: 0,
            under_attack: false,
            blocks_active: 0,
        },
        MeshCommand::Alert {
            level: AlertLevel::Info,
            message: text(),
        },
        MeshCommand::AuditHead {
            issuer,
            records: 0,
            head: text(),
        },
    ];
    let mut want = [BTreeSet::new(), BTreeSet::new()];
    for c in &commands {
        want[usize::from(c.urgent())].insert(queue_word(c).to_string());
    }
    want[1].insert("keepalives".to_string()); // no command: the writer's own frame, sent as urgent
    let text = std::fs::read_to_string(docs().join("numeric-contracts.json")).unwrap();
    let doc: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(scope_words(&doc, "NC-BULK-QUEUE"), want[0]);
    assert_eq!(scope_words(&doc, "NC-URGENT-QUEUE"), want[1]);
}

#[test]
fn a_peers_default_share_is_the_flags_default() {
    // The block table's own tests use the constant as a peer's share.
    assert_eq!(
        no_flags().peer_max_known,
        crate::block_table::PEER_MAX_KNOWN_DEFAULT
    );
}

#[test]
fn the_special_values_of_the_policy_flags_are_the_ones_their_contracts_name() {
    use clap::Parser;
    let args = |flags: &[&str]| {
        super::Args::try_parse_from(["interdictd"].iter().chain(flags).copied()).unwrap()
    };
    let peers = |flags: &[&str]| super::PeerLimits::from_args(&args(flags));
    // NC-QUORUM: 0 is 1, which disables it.
    assert_eq!(peers(&["--quorum", "0"]).quorum.k, 1);
    // NC-QUORUM-PREFIX-*: taken as given, also beyond the length of an address.
    assert_eq!(peers(&["--quorum-prefix-v4", "33"]).quorum.wide_v4, 33);
    // NC-PEER-MAX-TTL: follows --block-ttl-max as typed, not raised to --block-ttl.
    let ttl = ["--block-ttl", "900", "--block-ttl-max", "60"];
    assert_eq!(peers(&ttl).default.max_ttl, Duration::from_secs(60));
    // NC-MIN-BLOCK-PREFIX-*: above an address's length only single addresses pass; 0 lets every
    // prefix pass that covers nothing protected.
    let blockable = |flags: &[&str], net: &str| {
        super::build_block_policy(&args(flags))
            .unwrap()
            .check_net(net.parse().unwrap())
            .is_ok()
    };
    for (flag, host, pair, wide) in [
        (
            "--min-block-prefix-v4",
            "198.51.100.1/32",
            "198.51.100.0/31",
            "64.0.0.0/3",
        ),
        (
            "--min-block-prefix-v6",
            "2001:db8::1/128",
            "2001:db8::/127",
            "4000::/2",
        ),
    ] {
        assert!(blockable(&[flag, "200"], host));
        assert!(!blockable(&[flag, "200"], pair));
        assert!(blockable(&[], pair) && !blockable(&[], wide));
        assert!(blockable(&[flag, "0"], wide));
    }
}

/// How long a table with `policy` enforces a peer's claim of an hour, the peer held to `envelope`.
fn a_peers_lease_secs(
    policy: crate::block_table::TtlPolicy,
    envelope: crate::block_table::Envelope,
) -> u64 {
    use crate::block_table::{Adoption, BlockTable, ClaimKind, Quorum, TtlPolicy};
    const T0: u64 = 1_000_000_000;
    let hour = Duration::from_secs(3600);
    let hour = TtlPolicy {
        base: hour,
        max: hour,
    };
    let target = "203.0.113.70/32".parse().unwrap();
    let mut peer = BlockTable::with_lists(Lists, hour, 2);
    let claim = peer
        .add_local(target, ClaimKind::Detector, "test", T0)
        .unwrap()
        .claim;
    let mut node = BlockTable::with_lists(Lists, policy, 1);
    let one = Quorum {
        k: 1,
        wide_v4: 0,
        wide_v6: 0,
    };
    node.configure_peers(envelope, Default::default(), one, T0);
    assert_eq!(node.adopt(claim, true, T0), Adoption::Enforced);
    (1..=3600)
        .find(|s| {
            node.tick(T0 + s * 1000);
            !node.is_blocked(target)
        })
        .expect("the claim ends within its hour")
}

/// A kernel map that takes every entry.
struct Lists;
impl crate::block_table::Blocklist for Lists {
    fn add(&mut self, _: ipnet::IpNet) -> Result<(), aya::maps::MapError> {
        Ok(())
    }
    fn delete(&mut self, _: ipnet::IpNet) -> Result<(), aya::maps::MapError> {
        Ok(())
    }
    fn hits(&self, _: ipnet::IpNet) -> Option<u64> {
        Some(0)
    }
}

/// Codex 2026-12-19 (f344f102): NC-BLOCK-TTL-MAX said a ceiling below --block-ttl is raised for
/// this node's own decisions; the table raises it for a peer's claims too.
#[test]
fn the_peer_ttl_ceiling_is_raised_with_the_nodes_own() {
    use clap::Parser;
    let lease_secs = |flags: &[&str]| {
        let args =
            super::Args::try_parse_from(["interdictd"].iter().chain(flags).copied()).unwrap();
        let policy = super::ttl_policy(&args);
        a_peers_lease_secs(policy, super::PeerLimits::from_args(&args).default)
    };
    let low = ["--block-ttl", "900", "--block-ttl-max", "60"];
    // Without --peer-max-ttl the peer's own bound is the 60 s as typed; it is the smaller.
    assert_eq!(lease_secs(&low), 60);
    // With one, the smaller of the two holds, and the node's ceiling counts as 900 s.
    let with = |max| [&low[..], &["--peer-max-ttl", max]].concat();
    assert_eq!(lease_secs(&with("900")), 900);
    assert_eq!(lease_secs(&with("600")), 600);
    assert_eq!(lease_secs(&with("3000")), 900);
    // A ceiling above --block-ttl is taken as given.
    let high = ["--block-ttl", "60", "--block-ttl-max", "300"];
    let high = [&high[..], &["--peer-max-ttl", "3000"]].concat();
    assert_eq!(lease_secs(&high), 300);
}
