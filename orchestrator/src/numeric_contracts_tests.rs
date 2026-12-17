//! Numeric contracts (roadmap goal G5): docs/numeric-contracts.json says what each critical bound
//! means; the value comes from the constant itself, named here so the compiler checks it exists.
//! The test holds the file's ids to this list both ways and renders docs/NUMERIC-CONTRACTS.md,
//! compared byte for byte (`NUMERIC_CONTRACTS_WRITE=1 cargo test -p orchestrator numeric_contracts`
//! rewrites it). Nothing is parsed out of Rust source and no value is written twice.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::time::Duration;

use crate::mesh_sync::{AlertLevel, MeshCommand};

enum Value {
    Int(u128),
    Float(f64),
    Dur(Duration),
}

impl From<usize> for Value {
    fn from(v: usize) -> Self {
        Value::Int(v as u128)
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
        Value::Int(n) => *n,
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

/// Every contracted constant: the id its entry in docs/numeric-contracts.json carries.
fn constants() -> Vec<(&'static str, &'static str, Value)> {
    vec![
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
        nc!(
            "NC-PEER-SHARE-DEFAULT",
            crate::block_table::PEER_MAX_KNOWN_DEFAULT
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
        nc!("NC-SIGNAL-BYTES", orchestrator::delivery::MAX_SIGNAL_BYTES),
        nc!("NC-ANSWER-BYTES", orchestrator::delivery::MAX_ANSWER_BYTES),
    ]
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
         column is read from the code; the words are the contract. Behaviour that depends on a\n\
         bound is a row of [INVARIANTS.md](INVARIANTS.md); an entry cites it.\n",
    );
    let mut seen = BTreeSet::new();
    for g in &groups {
        let title = g.get("title").and_then(|t| t.as_str()).unwrap_or("");
        if title.is_empty() {
            problems.push("a group has no title".into());
        }
        out.push_str(&format!(
            "\n## {}\n\n| Id | Constant | Value | Unit | Scope | Source | Promises | Does not promise | Refs |\n\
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

fn load() -> serde_json::Value {
    let text = std::fs::read_to_string(docs().join("numeric-contracts.json"))
        .expect("docs/numeric-contracts.json");
    serde_json::from_str(&text).expect("docs/numeric-contracts.json is JSON")
}

#[test]
fn every_numeric_contract_names_its_constant_and_the_table_is_its_rendering() {
    let (problems, rendered) = check_and_render(&load(), &constants());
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

#[test]
fn a_contract_without_its_constant_or_a_constant_without_its_contract_is_refused() {
    let doc = load();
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
    assert!(render_value(&Value::Float(f64::NAN), "frames/s").is_err());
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
    use clap::Parser;
    let args = super::Args::try_parse_from(["orchestrator"]).unwrap();
    assert_eq!(
        args.peer_max_known,
        crate::block_table::PEER_MAX_KNOWN_DEFAULT
    );
}
