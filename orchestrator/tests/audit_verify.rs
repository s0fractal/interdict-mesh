//! Exercise the real monitor CLI, not a reproduction of its exit-code classifier.
use common::audit_log::{rotated_segments, AuditLog, Rotation};
use std::path::{Path, PathBuf};
use std::process::Command;

fn path(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("sokol-verify-cli-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("audit.log")
}

fn check(path: &Path, status: i32, label: &str) {
    let output = Command::new(env!("CARGO_BIN_EXE_monitor"))
        .arg("--verify")
        .arg(path)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(status), "{:?}", output);
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(
        stdout.starts_with(&format!("{label} {}:", path.display())),
        "{stdout}"
    );
}

#[test]
fn verify_cli_confirms_an_intact_chain() {
    let path = path("intact");
    let mut log = AuditLog::open(&path).unwrap();
    log.append(b"decision").unwrap();
    log.sync().unwrap();
    drop(log);
    check(&path, 0, "OK");
}

#[test]
fn verify_cli_reports_an_actual_hash_mismatch_as_broken() {
    let path = path("edited");
    let mut log = AuditLog::open(&path).unwrap();
    log.append(b"decision").unwrap();
    log.sync().unwrap();
    drop(log);
    let mut bytes = std::fs::read(&path).unwrap();
    *bytes.last_mut().unwrap() ^= 1;
    std::fs::write(&path, bytes).unwrap();
    check(&path, 1, "BROKEN");
}

#[test]
fn verify_cli_missing_active_file_is_unverified() {
    check(&path("missing"), 2, "UNVERIFIED");
}

#[test]
fn verify_cli_unavailable_segment_directory_is_unverified() {
    check(
        &path("missing-parent").join("missing/audit.log"),
        2,
        "UNVERIFIED",
    );
}

#[test]
fn verify_cli_read_failure_is_unverified() {
    let path = path("directory");
    std::fs::create_dir(&path).unwrap();
    check(&path, 2, "UNVERIFIED");
}

#[test]
fn verify_cli_unreadable_rotated_segment_is_unverified() {
    let path = path("rotated-directory");
    std::fs::write(&path, b"").unwrap();
    std::fs::create_dir(path.with_file_name("audit.log.00000000000000000000")).unwrap();
    check(&path, 2, "UNVERIFIED");
}

#[test]
fn verify_cli_observed_segment_gap_is_broken() {
    let path = path("gap");
    let mut log = AuditLog::open_with(
        &path,
        Some(Rotation {
            max_bytes: 80,
            keep: 10,
        }),
    )
    .unwrap();
    for _ in 0..8 {
        log.append(b"decision").unwrap();
    }
    log.sync().unwrap();
    drop(log);
    let segments = rotated_segments(&path).unwrap();
    assert!(segments.len() > 2);
    std::fs::remove_file(&segments[1].1).unwrap();
    check(&path, 1, "BROKEN");
}

#[test]
fn verify_cli_trailing_bytes_in_a_rotated_segment_are_broken() {
    use std::io::Write;
    let path = path("rotated-tail");
    let mut log = AuditLog::open_with(
        &path,
        Some(Rotation {
            max_bytes: 80,
            keep: 10,
        }),
    )
    .unwrap();
    for _ in 0..4 {
        log.append(b"decision").unwrap();
    }
    log.sync().unwrap();
    drop(log);
    let segments = rotated_segments(&path).unwrap();
    let mut file = std::fs::OpenOptions::new()
        .append(true)
        .open(&segments[0].1)
        .unwrap();
    file.write_all(b"torn").unwrap();
    drop(file);
    check(&path, 1, "BROKEN");
}

#[test]
fn verify_cli_retains_the_active_torn_tail_policy_without_modifying_bytes() {
    use std::io::Write;
    let path = path("active-tail");
    let mut log = AuditLog::open(&path).unwrap();
    log.append(b"decision").unwrap();
    log.sync().unwrap();
    drop(log);
    let mut file = std::fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .unwrap();
    file.write_all(b"torn").unwrap();
    drop(file);
    let before = std::fs::read(&path).unwrap();
    check(&path, 0, "OK");
    assert_eq!(std::fs::read(&path).unwrap(), before);
}

#[test]
fn monitor_cli_renders_outcomes_and_shadow_gate_report() {
    let path = path("outcomes-and-shadow-gate");
    let mut log = AuditLog::open(&path).unwrap();
    log.append(b"DYNAMIC_BLOCK_V4|IP:198.51.100.9|TTL:600s|Reason:detector: suricata: sid:9")
        .unwrap();
    log.append(
        b"BLOCK_OUTCOME|IP:198.51.100.9|Dropped:15|Seconds:60|Applied:0|Removed:60000|Cause:detector: suricata: sid:9",
    )
    .unwrap();
    log.sync().unwrap();
    drop(log);

    let out_outcomes = Command::new(env!("CARGO_BIN_EXE_monitor"))
        .arg("--outcomes")
        .arg(&path)
        .output()
        .unwrap();
    assert_eq!(out_outcomes.status.code(), Some(0), "{:?}", out_outcomes);
    let text_outcomes = String::from_utf8(out_outcomes.stdout).unwrap();
    assert!(text_outcomes.contains("suricata"), "{text_outcomes}");

    let out_gate = Command::new(env!("CARGO_BIN_EXE_monitor"))
        .arg("--regret")
        .arg(&path)
        .args(["--shadow-gate", "1", "1", "0/1"])
        .output()
        .unwrap();
    assert_eq!(out_gate.status.code(), Some(0), "{:?}", out_gate);
    let text_gate = String::from_utf8(out_gate.stdout).unwrap();
    assert!(
        text_gate.contains("ELIGIBLE") && text_gate.contains("suricata"),
        "{text_gate}"
    );
}

/// The command's exit status and what it printed; a view that does not end by itself is a failure.
fn monitor(args: &[&str]) -> (Option<i32>, String, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_monitor"))
        .args(args)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    for _ in 0..200 {
        if child.try_wait().unwrap().is_some() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    let _ = child.kill();
    let out = child.wait_with_output().unwrap();
    (
        out.status.code(),
        String::from_utf8(out.stdout).unwrap(),
        String::from_utf8(out.stderr).unwrap(),
    )
}

#[test]
fn outcomes_of_a_log_that_is_missing_or_broken_are_refused_not_an_empty_table() {
    let missing = path("outcomes-missing");
    let _ = std::fs::remove_file(&missing);
    let (code, table, why) = monitor(&["--outcomes", missing.to_str().unwrap()]);
    assert_eq!((code, table.as_str()), (Some(1), ""), "{why}");
    assert!(why.starts_with("no outcomes: "), "{why}");

    // Two blocks, a byte of the second spoiled: the first alone is no answer.
    let broken = path("outcomes-broken");
    let mut log = AuditLog::open(&broken).unwrap();
    for n in 1..3 {
        log.append(
            format!("BLOCK_OUTCOME|IP:198.51.100.{n}|Dropped:15|Seconds:60|Cause:operator: ban")
                .as_bytes(),
        )
        .unwrap();
    }
    log.sync().unwrap();
    drop(log);
    let mut bytes = std::fs::read(&broken).unwrap();
    let at = bytes.len() - 40;
    bytes[at] ^= 1;
    std::fs::write(&broken, bytes).unwrap();
    let (code, table, why) = monitor(&["--outcomes", broken.to_str().unwrap()]);
    assert_eq!((code, table.as_str()), (Some(1), ""), "{why}");
}

#[test]
fn a_mistyped_option_or_a_path_alone_is_refused_not_the_live_view() {
    for args in [
        &["--verfy", "audit.log"][..],
        &["audit.log"],
        &["--verify", "audit.log", "other.log"],
        &["--outcomes", "audit.log", "--json"],
    ] {
        let (code, out, why) = monitor(args);
        assert_eq!((code, out.as_str()), (Some(2), ""), "{args:?}: {why}");
        assert!(why.starts_with("usage: "), "{why}");
    }
}
