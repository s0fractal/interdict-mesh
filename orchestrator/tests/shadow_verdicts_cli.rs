//! `monitor --shadow-verdicts` through the real binary (ADR-0036): the JSON document the bridge
//! (`scripts/shadow-bridge.py`) files, read from a chain on disk.
use common::audit_log::{verify_chain, AuditLog};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// How long the binary may take on a two-record chain before the test calls it hung: without its
/// own mode, `monitor` would fall through to the live view and never exit.
const SV_CLI_SECONDS: u64 = 30;

#[test]
fn the_monitor_binary_prints_shadow_verdicts_for_the_bridge() {
    let dir = std::env::temp_dir().join(format!("sokol-sv-cli-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("audit.log");
    let mut log = AuditLog::open(&path).unwrap();
    log.append(b"DYNAMIC_BLOCK_V4|IP:198.51.100.9|TTL:600s|Reason:detector: suricata: sid:9")
        .unwrap();
    log.append(
        b"BLOCK_OUTCOME|IP:198.51.100.9|Dropped:15|Seconds:60|Applied:0|Removed:60000|Mode:observe|Cause:detector: suricata: sid:9",
    )
    .unwrap();
    log.sync().unwrap();
    drop(log);

    let mut child = Command::new(env!("CARGO_BIN_EXE_monitor"))
        .arg("--shadow-verdicts")
        .arg(&path)
        .args(["--shadow-gate", "1", "1", "0/1"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(SV_CLI_SECONDS);
    while child.try_wait().unwrap().is_none() {
        if Instant::now() > deadline {
            let _ = child.kill();
            panic!("monitor --shadow-verdicts did not exit within {SV_CLI_SECONDS} s");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let doc: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(doc["format"], "interdict-shadow-verdicts/1");
    let head: String = verify_chain(&path)
        .unwrap()
        .head
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(doc["audit"]["head"], head);
    assert_eq!(
        doc["sources"],
        serde_json::json!([{"source": "suricata", "verdict": "ELIGIBLE", "blocks": 1, "useful": 1,
                            "regret": 0, "unknown": 0, "observed": 1}])
    );
    let _ = std::fs::remove_dir_all(&dir);
}
