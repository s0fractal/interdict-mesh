//! The per-source mode table the store's compiler writes (ADR-0037): `--source-modes-file`, read
//! at start and again on the control command `RELOAD_SOURCE_MODES`. An entry overrides
//! `--source-mode` for the name it lists; a name neither lists takes `--source-mode-default`.
//!
//! ```json
//! {"format": "interdict-source-modes/1",
//!  "sources": [{"source": "suricata", "mode": "drop", "cause": "compiler: ..."}]}
//! ```
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::block_table::{SourceMode, MAX_SOURCE_NAMES};

pub const FORMAT: &str = "interdict-source-modes/1";
/// A source name: 1 to this many bytes of letters, digits, `.`, `_` and `-` (ADR-0035).
pub const MAX_NAME_BYTES: usize = 64;
/// Why a source is in its mode, as the audit log records it: printable ASCII without `|`.
pub const MAX_CAUSE_BYTES: usize = 256;
/// What the file may hold. The largest valid file (MAX_SOURCE_NAMES entries with the longest name
/// and cause, pretty-printed) is about 7 KiB; `the_largest_file_fits_its_read_bound` holds that.
pub const MAX_FILE_BYTES: u64 = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub source: String,
    pub mode: SourceMode,
    pub cause: String,
}

/// What the node was started with: the file and `--source-mode`'s list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub file: PathBuf,
    pub cli: Vec<(String, SourceMode)>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFile {
    format: String,
    sources: Vec<RawEntry>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RawEntry {
    source: String,
    mode: String,
    cause: String,
}

/// A name an adapter may give its source, and not `other`, the label of sources past the bound.
pub fn is_source_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME_BYTES
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
        && name != "other"
}

fn is_cause(cause: &str) -> bool {
    !cause.is_empty()
        && cause.len() <= MAX_CAUSE_BYTES
        && cause
            .bytes()
            .all(|b| (0x20..=0x7e).contains(&b) && b != b'|')
}

/// The file's entries: at most MAX_SOURCE_NAMES, names distinct. Refused whole on any fault.
pub fn parse(text: &str) -> Result<Vec<Entry>, String> {
    let raw: RawFile =
        serde_json::from_str(text).map_err(|e| format!("not a source-modes file: {e}"))?;
    if raw.format != FORMAT {
        return Err(format!("format {:?} is not {FORMAT}", raw.format));
    }
    if raw.sources.len() > MAX_SOURCE_NAMES {
        return Err(format!(
            "{} sources, more than {MAX_SOURCE_NAMES}",
            raw.sources.len()
        ));
    }
    let mut out: Vec<Entry> = Vec::with_capacity(raw.sources.len());
    for e in raw.sources {
        if !is_source_name(&e.source) {
            return Err(format!("{:?} is not a source name", e.source));
        }
        if out.iter().any(|o| o.source == e.source) {
            return Err(format!("{:?} is listed twice", e.source));
        }
        let mode = match e.mode.as_str() {
            "observe" => SourceMode::Observe,
            "drop" => SourceMode::Drop,
            _ => return Err(format!("{:?}: the mode is observe or drop", e.mode)),
        };
        if !is_cause(&e.cause) {
            return Err(format!(
                "the cause of {:?} is not 1 to {MAX_CAUSE_BYTES} bytes of printable ASCII without '|'",
                e.source
            ));
        }
        out.push(Entry {
            source: e.source,
            mode,
            cause: e.cause,
        });
    }
    Ok(out)
}

/// The file's entries, or `None` when there is no file at `path`.
pub fn read(path: &Path) -> Result<Option<Vec<Entry>>, String> {
    let file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    let mut bytes = Vec::new();
    file.take(MAX_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if bytes.len() as u64 > MAX_FILE_BYTES {
        return Err(format!(
            "{} is larger than {MAX_FILE_BYTES} bytes",
            path.display()
        ));
    }
    let text = String::from_utf8(bytes).map_err(|_| format!("{} is not UTF-8", path.display()))?;
    parse(&text)
        .map(Some)
        .map_err(|e| format!("{}: {e}", path.display()))
}

/// The named modes the node runs: `--source-mode`'s, each overridden by the file's entry of
/// the same name, then the file's other entries. More than MAX_SOURCE_NAMES are refused by
/// `BlockTable::set_source_modes`, with nothing changed.
pub fn merged(cli: &[(String, SourceMode)], file: &[Entry]) -> Vec<(String, SourceMode)> {
    let mut out: Vec<(String, SourceMode)> = cli
        .iter()
        .map(|(name, mode)| {
            let mode = file
                .iter()
                .find(|e| &e.source == name)
                .map_or(*mode, |e| e.mode);
            (name.clone(), mode)
        })
        .collect();
    for e in file {
        if !out.iter().any(|(n, _)| n == &e.source) {
            out.push((e.source.clone(), e.mode));
        }
    }
    out
}

/// Why `name` is in its mode, for its SOURCE_MODE record: the file's cause for a name it lists,
/// else `--source-mode`, else the default.
pub fn cause(name: &str, cli: &[(String, SourceMode)], file: &[Entry]) -> String {
    if let Some(e) = file.iter().find(|e| e.source == name) {
        e.cause.clone()
    } else if cli.iter().any(|(n, _)| n == name) {
        "--source-mode".to_string()
    } else {
        "--source-mode-default".to_string()
    }
}

/// The audit records of the file's entries at start, after `--source-mode`'s.
pub fn start_records(file: &[Entry]) -> Vec<String> {
    file.iter()
        .map(|e| {
            format!(
                "SOURCE_MODE|Source:{}|Mode:{}|Cause:{}",
                e.source,
                e.mode.label(),
                e.cause
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn smf_doc(entries: &[(&str, &str, &str)]) -> String {
        let sources: Vec<serde_json::Value> = entries
            .iter()
            .map(|(s, m, c)| serde_json::json!({"source": s, "mode": m, "cause": c}))
            .collect();
        serde_json::json!({"format": FORMAT, "sources": sources}).to_string()
    }

    #[test]
    fn a_source_modes_file_names_each_source_its_mode_and_why() {
        let got = parse(&smf_doc(&[
            ("suricata", "drop", "compiler: ELIGIBLE since 1796230000"),
            ("crowdsec", "observe", "compiler: challenge abc reproduced"),
        ]))
        .unwrap();
        assert_eq!(
            got,
            vec![
                Entry {
                    source: "suricata".into(),
                    mode: SourceMode::Drop,
                    cause: "compiler: ELIGIBLE since 1796230000".into()
                },
                Entry {
                    source: "crowdsec".into(),
                    mode: SourceMode::Observe,
                    cause: "compiler: challenge abc reproduced".into()
                },
            ]
        );
        assert_eq!(parse(&smf_doc(&[])).unwrap(), vec![]);
    }

    #[test]
    fn a_source_modes_file_that_does_not_read_is_refused_whole() {
        let long_name = "n".repeat(MAX_NAME_BYTES + 1);
        let long_cause = "c".repeat(MAX_CAUSE_BYTES + 1);
        let many: Vec<(String, &str, &str)> = (0..=MAX_SOURCE_NAMES)
            .map(|i| (format!("s{i}"), "drop", "x"))
            .collect();
        let many: Vec<(&str, &str, &str)> =
            many.iter().map(|(a, b, c)| (a.as_str(), *b, *c)).collect();
        for (text, why) in [
            ("not json".to_string(), "not a source-modes file"),
            (
                smf_doc(&[("suricata", "drop", "x")]).replace(FORMAT, "interdict-source-modes/2"),
                "is not",
            ),
            (smf_doc(&[("suricata", "block", "x")]), "observe or drop"),
            (smf_doc(&[("other", "drop", "x")]), "not a source name"),
            (smf_doc(&[("a b", "drop", "x")]), "not a source name"),
            (smf_doc(&[(long_name.as_str(), "drop", "x")]), "not a source name"),
            (smf_doc(&[("suricata", "drop", "")]), "the cause"),
            (smf_doc(&[("suricata", "drop", "a|b")]), "the cause"),
            (smf_doc(&[("suricata", "drop", "a\nb")]), "the cause"),
            (smf_doc(&[("suricata", "drop", long_cause.as_str())]), "the cause"),
            (
                smf_doc(&[("suricata", "drop", "x"), ("suricata", "observe", "y")]),
                "listed twice",
            ),
            (smf_doc(&many), "more than"),
            (
                r#"{"format":"interdict-source-modes/1","sources":[],"extra":1}"#.to_string(),
                "not a source-modes file",
            ),
            (
                r#"{"format":"interdict-source-modes/1","sources":[{"source":"s","mode":"drop","cause":"x","ttl":1}]}"#
                    .to_string(),
                "not a source-modes file",
            ),
        ] {
            let got = parse(&text);
            assert!(
                got.as_ref().is_err_and(|e| e.contains(why)),
                "{text:.80}: {got:?}, expected {why:?}"
            );
        }
        let at_bound: Vec<(String, &str, &str)> = (0..MAX_SOURCE_NAMES)
            .map(|i| (format!("s{i}"), "drop", "x"))
            .collect();
        let at_bound: Vec<(&str, &str, &str)> = at_bound
            .iter()
            .map(|(a, b, c)| (a.as_str(), *b, *c))
            .collect();
        assert_eq!(parse(&smf_doc(&at_bound)).unwrap().len(), MAX_SOURCE_NAMES);
        let edge_name = "n".repeat(MAX_NAME_BYTES);
        let edge_cause = "~".repeat(MAX_CAUSE_BYTES);
        assert!(parse(&smf_doc(&[(
            edge_name.as_str(),
            "drop",
            edge_cause.as_str()
        )]))
        .is_ok());
    }

    #[test]
    fn a_source_modes_file_past_its_read_bound_is_refused_whole() {
        let text = format!(
            r#"{{"format":"{FORMAT}","sources":[{{"source":"s","mode":"observe","cause":"c"}}]}}"#
        );
        let path = std::env::temp_dir().join(format!(
            "interdict-smb-{}-{}.json",
            std::process::id(),
            rand::random::<u64>()
        ));
        let padded = |len: u64| text.clone() + &" ".repeat(len as usize - text.len());
        std::fs::write(&path, padded(MAX_FILE_BYTES)).unwrap();
        assert_eq!(read(&path).unwrap().map(|e| e.len()), Some(1));
        std::fs::write(&path, padded(MAX_FILE_BYTES + 1)).unwrap();
        assert!(read(&path).unwrap_err().contains("is larger than"));
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn the_largest_source_modes_file_fits_its_read_bound() {
        let names: Vec<String> = (0..MAX_SOURCE_NAMES)
            .map(|i| format!("{i:0>width$}", width = MAX_NAME_BYTES))
            .collect();
        let cause = "~".repeat(MAX_CAUSE_BYTES);
        let sources: Vec<serde_json::Value> = names
            .iter()
            .map(|s| serde_json::json!({"source": s, "mode": "observe", "cause": cause}))
            .collect();
        let text = serde_json::to_string_pretty(
            &serde_json::json!({"format": FORMAT, "sources": sources}),
        )
        .unwrap();
        assert_eq!(parse(&text).unwrap().len(), MAX_SOURCE_NAMES);
        assert!(
            (text.len() as u64) * 4 <= MAX_FILE_BYTES,
            "{} bytes: keep a fourfold margin",
            text.len()
        );
        let dir = std::env::temp_dir().join(format!(
            "sokol-smf-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("modes.json");
        assert_eq!(read(&path), Ok(None), "no file: nothing to read");
        let not_a_dir = dir.join("plain");
        std::fs::write(&not_a_dir, "x").unwrap();
        assert!(
            read(&not_a_dir.join("modes.json")).is_err(),
            "a path that cannot be opened is no missing file"
        );
        std::fs::write(&path, &text).unwrap();
        assert_eq!(read(&path).unwrap().unwrap().len(), MAX_SOURCE_NAMES);
        let padded = format!(
            "{text}{}",
            " ".repeat(MAX_FILE_BYTES as usize + 1 - text.len())
        );
        std::fs::write(&path, padded).unwrap();
        assert!(read(&path).is_err_and(|e| e.contains("larger than")));
        let at = format!("{text}{}", " ".repeat(MAX_FILE_BYTES as usize - text.len()));
        std::fs::write(&path, at).unwrap();
        assert!(read(&path).is_ok(), "exactly MAX_FILE_BYTES reads");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn the_file_overrides_the_flags_for_the_names_it_lists_and_says_why() {
        let cli = vec![
            ("suricata".to_string(), SourceMode::Observe),
            ("trap".to_string(), SourceMode::Drop),
        ];
        let file = parse(&smf_doc(&[
            ("suricata", "drop", "compiler: eligible"),
            ("crowdsec", "observe", "compiler: new"),
        ]))
        .unwrap();
        assert_eq!(
            merged(&cli, &file),
            vec![
                ("suricata".to_string(), SourceMode::Drop),
                ("trap".to_string(), SourceMode::Drop),
                ("crowdsec".to_string(), SourceMode::Observe),
            ]
        );
        assert_eq!(merged(&cli, &[]), cli);
        assert_eq!(cause("suricata", &cli, &file), "compiler: eligible");
        assert_eq!(cause("trap", &cli, &file), "--source-mode");
        assert_eq!(cause("fastnetmon", &cli, &file), "--source-mode-default");
        assert_eq!(
            start_records(&file),
            vec![
                "SOURCE_MODE|Source:suricata|Mode:drop|Cause:compiler: eligible".to_string(),
                "SOURCE_MODE|Source:crowdsec|Mode:observe|Cause:compiler: new".to_string(),
            ]
        );
    }
}
