//! Bounded decoding of the state the node's own writer can produce.
//! The reader validates JSON token sizes before serde allocates strings; sequences refuse
//! before storing more than their runtime limits. One extra, bounded record may be decoded.
use crate::block_table::{self, Claim, ClaimId, Persisted, SavedReasons};
use serde::de::{DeserializeOwned, Error, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};
use std::fmt;
use std::io::{self, BufReader, Read};

pub const MAX_TARGET_BYTES: usize = 43; // longest canonical IPv6 prefix, including /128
pub const MAX_ID_BYTES: usize = 64;
pub const MAX_EVENT_BYTES: usize = 32;
/// A source name, as an adapter may name it (ADR-0035, `detections`).
pub const MAX_SOURCE_BYTES: usize = 64;
pub const MAX_JSON_STRING_BYTES: usize = 6 * block_table::MAX_REASON_BYTES;
pub const MAX_JSON_ATOM_BYTES: usize = 32; // u64 uses at most 20 decimal bytes
pub const READ_BUFFER_BYTES: usize = 65_536; // 64 KiB prefetch, independent of admission
/// Input policy ceiling, derived for the current maximal compact writer profile:
/// known*(6*reason+256+3*128) + events*80 + support*(128+8*80) + mesh_floors*48 + 1024, and
/// strikes*80 since 2026-12-23 (ADR-0004).
/// Its named runtime counts/record sizes are checked against real serialization below;
/// increasing them beyond this ceiling requires a new input policy, not a silent larger cap.
pub const MAX_STATE_BYTES: usize = 1_034_093_568;

struct JsonReader<R> {
    inner: R,
    budget: usize,
    string_bytes: usize,
    atom_bytes: usize,
    in_string: bool,
    escaped: bool,
}

impl<R: Read> Read for JsonReader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let count = self.inner.read(out)?;
        for byte in out.iter().take(count) {
            self.budget = self
                .budget
                .checked_sub(1)
                .ok_or_else(|| io::Error::other("state file exceeds byte limit"))?;
            if self.in_string {
                if *byte == b'"' && !self.escaped {
                    self.in_string = false;
                } else {
                    self.string_bytes += 1;
                    if self.string_bytes > MAX_JSON_STRING_BYTES {
                        return Err(io::Error::other("state JSON string exceeds wire limit"));
                    }
                    self.escaped = *byte == b'\\' && !self.escaped;
                }
            } else if *byte == b'"' {
                self.in_string = true;
                self.escaped = false;
                self.string_bytes = 0;
                self.atom_bytes = 0;
            } else if byte.is_ascii_whitespace() || b"{}[]:,".contains(byte) {
                self.atom_bytes = 0;
            } else {
                self.atom_bytes += 1;
                if self.atom_bytes > MAX_JSON_ATOM_BYTES {
                    return Err(io::Error::other("state JSON atom exceeds wire limit"));
                }
            }
        }
        Ok(count)
    }
}

fn entries<'de, D, T, F>(deserializer: D, limit: usize, valid: F) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: DeserializeOwned,
    F: Fn(&T) -> bool,
{
    struct Bounded<T, F>(usize, F, std::marker::PhantomData<T>);
    impl<'de, T: DeserializeOwned, F: Fn(&T) -> bool> Visitor<'de> for Bounded<T, F> {
        type Value = Vec<T>;
        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            f.write_str("bounded state sequence")
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut input: A) -> Result<Vec<T>, A::Error> {
            let mut values = Vec::new();
            while let Some(value) = input.next_element::<T>()? {
                if values.len() >= self.0 || !(self.1)(&value) {
                    return Err(A::Error::custom("state sequence or record exceeds limit"));
                }
                values.push(value);
            }
            Ok(values)
        }
    }
    deserializer.deserialize_seq(Bounded(limit, valid, std::marker::PhantomData))
}

fn claims<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<Claim>, D::Error> {
    entries(d, block_table::MAX_KNOWN_CLAIMS, |v: &Claim| {
        v.target.len() <= MAX_TARGET_BYTES && v.reason.len() <= block_table::MAX_REASON_BYTES
    })
}
fn ids<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<(ClaimId, Option<u64>)>, D::Error> {
    entries(
        d,
        block_table::MAX_KNOWN_CLAIMS,
        |v: &(String, Option<u64>)| v.0.len() <= MAX_ID_BYTES,
    )
}
type SavedEnd = (ClaimId, u64, Option<u64>);
fn ends<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<SavedEnd>, D::Error> {
    entries(
        d,
        block_table::MAX_KNOWN_CLAIMS,
        |v: &(String, u64, Option<u64>)| v.0.len() <= MAX_ID_BYTES,
    )
}
fn events<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<(String, u64)>, D::Error> {
    entries(d, block_table::MAX_EVENTS, |v: &(String, u64)| {
        v.0.len() <= MAX_EVENT_BYTES
    })
}
fn reasons<'de, D: Deserializer<'de>>(d: D) -> Result<SavedReasons, D::Error> {
    entries(
        d,
        block_table::MAX_SUPPORT_PER_TARGET,
        |v: &(Option<String>, Option<u64>)| v.0.as_ref().is_none_or(|s| s.len() <= MAX_EVENT_BYTES),
    )
}
#[derive(Deserialize)]
struct Support(String, #[serde(deserialize_with = "reasons")] SavedReasons);
/// At most MAX_SUPPORT_TARGETS targets and MAX_SUPPORT_REASONS reasons in all, as the table
/// holds them.
fn support<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<Support>, D::Error> {
    let reasons = std::cell::Cell::new(0usize);
    entries(d, block_table::MAX_SUPPORT_TARGETS, |v: &Support| {
        reasons.set(reasons.get().saturating_add(v.1.len()));
        v.0.len() <= MAX_TARGET_BYTES && reasons.get() <= block_table::MAX_SUPPORT_REASONS
    })
}
/// Source names (ADR-0035): at most MAX_SOURCE_NAMES, each at most MAX_SOURCE_BYTES.
fn sources<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    entries(d, block_table::MAX_SOURCE_NAMES, |v: &String| {
        v.len() <= MAX_SOURCE_BYTES
    })
}
/// Per target, its reasons' sources (ADR-0035): at most MAX_SUPPORT_TARGETS targets, each with
/// at most MAX_SUPPORT_PER_TARGET sources.
fn support_sources<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<(String, Vec<u8>)>, D::Error> {
    entries(
        d,
        block_table::MAX_SUPPORT_TARGETS,
        |v: &(String, Vec<u8>)| {
            v.0.len() <= MAX_TARGET_BYTES && v.1.len() <= block_table::MAX_SUPPORT_PER_TARGET
        },
    )
}
/// Targets whose claims no peer was offered (ADR-0035): at most one per claim.
fn withheld<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    entries(d, block_table::MAX_KNOWN_CLAIMS, |v: &String| {
        v.len() <= MAX_TARGET_BYTES
    })
}
/// Counted detector blocks (ADR-0003): at most MAX_STRIKES targets.
fn strikes<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<SavedStrike>, D::Error> {
    entries(d, block_table::MAX_STRIKES, |_: &SavedStrike| true)
}
type SavedStrike = (block_table::SavedNet, u32, u64);
fn schema<'de, D: Deserializer<'de>>(d: D) -> Result<u32, D::Error> {
    let schema = u32::deserialize(d)?;
    if schema != block_table::STATE_SCHEMA {
        return Err(D::Error::custom(format!(
            "state schema {schema}, this build reads {} (no migration)",
            block_table::STATE_SCHEMA
        )));
    }
    Ok(schema)
}
fn first_schema() -> u32 {
    1 // an unversioned file has layout 1, even if a future writer changes its schema
}
#[derive(Deserialize)]
struct State {
    #[serde(default = "first_schema", deserialize_with = "schema")]
    schema: u32,
    #[serde(deserialize_with = "claims")]
    claims: Vec<Claim>,
    #[serde(deserialize_with = "ids")]
    operator_lifts: Vec<(ClaimId, Option<u64>)>,
    #[serde(deserialize_with = "ids")]
    retracted: Vec<(ClaimId, Option<u64>)>,
    #[serde(default, deserialize_with = "ends")]
    peer_ends: Vec<SavedEnd>,
    #[serde(default, deserialize_with = "events")]
    events: Vec<(String, u64)>,
    #[serde(default, deserialize_with = "support")]
    support: Vec<Support>,
    #[serde(default, deserialize_with = "sources")]
    sources: Vec<String>,
    #[serde(default, deserialize_with = "support_sources")]
    support_sources: Vec<(String, Vec<u8>)>,
    #[serde(default, deserialize_with = "withheld")]
    withheld: Vec<String>,
    #[serde(default, deserialize_with = "strikes")]
    strikes: Vec<SavedStrike>,
    #[serde(default)]
    saved_ms: Option<u64>,
    #[serde(default)]
    past_shift_ms: u64,
    #[serde(default, deserialize_with = "floors")]
    mesh_floors: Vec<(u64, u64)>,
}
fn floors<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<(u64, u64)>, D::Error> {
    entries(d, block_table::MAX_MESH_FLOORS, |_: &(u64, u64)| true)
}

pub fn parse<R: Read>(input: R) -> Result<Persisted, String> {
    let state: State = serde_json::from_reader(JsonReader {
        inner: BufReader::with_capacity(READ_BUFFER_BYTES, input),
        budget: MAX_STATE_BYTES,
        string_bytes: 0,
        atom_bytes: 0,
        in_string: false,
        escaped: false,
    })
    .map_err(|e| e.to_string())?;
    Ok(Persisted {
        schema: state.schema,
        claims: state.claims,
        operator_lifts: state.operator_lifts,
        retracted: state.retracted,
        peer_ends: state.peer_ends,
        events: state.events,
        support: state.support.into_iter().map(|v| (v.0, v.1)).collect(),
        sources: state.sources,
        support_sources: state.support_sources,
        withheld: state.withheld,
        strikes: state.strikes,
        strike_turns: Vec::new(),
        saved_ms: state.saved_ms,
        past_shift_ms: state.past_shift_ms,
        mesh_floors: state.mesh_floors,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reader(bytes: &[u8], budget: usize) -> JsonReader<&[u8]> {
        JsonReader {
            inner: bytes,
            budget,
            string_bytes: 0,
            atom_bytes: 0,
            in_string: false,
            escaped: false,
        }
    }

    #[test]
    fn a_byte_budget_counts_whitespace_and_refuses_a_growing_stream() {
        let mut read = reader(b"{} ", 3);
        let mut bytes = Vec::new();
        assert_eq!(read.read_to_end(&mut bytes).unwrap(), 3);
        assert_eq!(bytes, b"{} ");
        assert!(reader(b"{}  ", 3).read_to_end(&mut Vec::new()).is_err());
        assert_eq!(reader(b"", 0).read(&mut [0]).unwrap(), 0);
    }

    #[test]
    fn wire_string_and_atom_bounds_apply_before_serde_allocates() {
        let string = |n| format!("\"{}\"", "x".repeat(n));
        for (n, ok) in [
            (MAX_JSON_STRING_BYTES, true),
            (MAX_JSON_STRING_BYTES + 1, false),
        ] {
            let bytes = string(n);
            assert_eq!(
                reader(bytes.as_bytes(), usize::MAX)
                    .read_to_end(&mut Vec::new())
                    .is_ok(),
                ok
            );
        }
        for (n, ok) in [
            (MAX_JSON_ATOM_BYTES, true),
            (MAX_JSON_ATOM_BYTES + 1, false),
        ] {
            assert_eq!(
                reader(&vec![b'1'; n], usize::MAX)
                    .read_to_end(&mut Vec::new())
                    .is_ok(),
                ok
            );
        }
        let escaped = br#"{"k":"a\\\"b\\c","n":18446744073709551615}"#;
        let mut bytes = Vec::new();
        reader(escaped, escaped.len())
            .read_to_end(&mut bytes)
            .unwrap();
        assert_eq!(bytes, escaped);
        // An escaped quote must not restart the wire budget. Spaces after it keep a
        // broken scanner from accidentally refusing this vector as an oversized atom.
        for (n, ok) in [
            (MAX_JSON_STRING_BYTES, true),
            (MAX_JSON_STRING_BYTES + 1, false),
        ] {
            let prefix = (n - 2) / 2;
            let json = format!(
                "\"{}\\\"{}\"",
                " ".repeat(prefix),
                " ".repeat(n - 2 - prefix)
            );
            assert!(serde_json::from_str::<String>(&json).is_ok());
            assert_eq!(
                reader(json.as_bytes(), usize::MAX)
                    .read_to_end(&mut Vec::new())
                    .is_ok(),
                ok,
                "escaped quote split the {n}-byte string budget"
            );
        }
    }

    #[test]
    fn sequences_refuse_cardinality_and_invalid_records_without_eviction() {
        for (json, expected) in [
            ("[]", Some(vec![])),
            ("[1,2]", Some(vec![1, 2])),
            ("[1,2,3]", None),
            ("[1,9]", None),
        ] {
            let mut d = serde_json::Deserializer::from_str(json);
            let result = entries(&mut d, 2, |v: &u64| *v < 3);
            assert_eq!(result.ok(), expected);
        }
    }

    #[test]
    fn maximal_writer_records_roundtrip_with_escaped_reasons_and_all_tables() {
        let target = "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128";
        assert_eq!(target.len(), MAX_TARGET_BYTES);
        let claim = Claim {
            issuer: u64::MAX,
            kind: block_table::ClaimKind::Detector,
            target: target.into(),
            issued_ms: u64::MAX,
            expires_ms: Some(u64::MAX),
            reason: "\0".repeat(block_table::MAX_REASON_BYTES),
        };
        assert!(
            serde_json::to_vec(&claim).unwrap().len() <= 6 * block_table::MAX_REASON_BYTES + 256
        );
        let id = "f".repeat(MAX_ID_BYTES);
        let event = "f".repeat(MAX_EVENT_BYTES);
        let pair = (id.clone(), Some(u64::MAX));
        let end = (id, u64::MAX, Some(u64::MAX));
        assert!(serde_json::to_vec(&pair).unwrap().len() <= 128);
        assert!(serde_json::to_vec(&end).unwrap().len() <= 128);
        let reason = (Some(event.clone()), Some(u64::MAX));
        assert!(serde_json::to_vec(&reason).unwrap().len() <= 80);
        let saved = Persisted {
            claims: vec![claim],
            operator_lifts: vec![pair.clone()],
            retracted: vec![pair],
            peer_ends: vec![end],
            events: vec![(event, u64::MAX)],
            support: vec![(
                target.into(),
                vec![reason; block_table::MAX_SUPPORT_PER_TARGET],
            )],
            saved_ms: Some(u64::MAX),
            mesh_floors: vec![(u64::MAX, u64::MAX)],
            ..Persisted::default()
        };
        assert_eq!(
            parse(serde_json::to_vec(&saved).unwrap().as_slice()).unwrap(),
            saved
        );
        // Compute the complete maximal writer size from its serialized record bytes,
        // without allocating a gigabyte-sized test snapshot. A sequence with one record
        // gains exactly serialized_record.len()+1 bytes for each additional element.
        let mut full_bytes = serde_json::to_vec(&saved).unwrap().len();
        let tables = [
            (
                block_table::MAX_KNOWN_CLAIMS,
                serde_json::to_vec(&saved.claims[0]).unwrap().len(),
            ),
            (
                block_table::MAX_KNOWN_CLAIMS,
                serde_json::to_vec(&saved.operator_lifts[0]).unwrap().len(),
            ),
            (
                block_table::MAX_KNOWN_CLAIMS,
                serde_json::to_vec(&saved.retracted[0]).unwrap().len(),
            ),
            (
                block_table::MAX_KNOWN_CLAIMS,
                serde_json::to_vec(&saved.peer_ends[0]).unwrap().len(),
            ),
            (
                block_table::MAX_EVENTS,
                serde_json::to_vec(&saved.events[0]).unwrap().len(),
            ),
            (
                block_table::MAX_MESH_FLOORS,
                serde_json::to_vec(&saved.mesh_floors[0]).unwrap().len(),
            ),
        ];
        for (count, bytes) in tables {
            full_bytes += (count - 1) * (bytes + 1);
        }
        // Support: every target holds at least one reason, and the reasons together are at
        // most MAX_SUPPORT_REASONS. The record above has MAX_SUPPORT_PER_TARGET of them; the
        // largest file gives every target one and spreads the rest.
        let reason = &saved.support[0].1[0];
        let one = serde_json::to_vec(&(target, vec![reason])).unwrap().len();
        let each = serde_json::to_vec(reason).unwrap().len() + 1;
        full_bytes -= (block_table::MAX_SUPPORT_PER_TARGET - 1) * each;
        full_bytes += (block_table::MAX_SUPPORT_TARGETS - 1) * (one + 1);
        full_bytes += (block_table::MAX_SUPPORT_REASONS - block_table::MAX_SUPPORT_TARGETS) * each;
        assert!(
            full_bytes <= MAX_STATE_BYTES,
            "writer profile needs {full_bytes} bytes"
        );
    }

    /// The counts of repeated blocks are read back as written up to MAX_STRIKES of them, and are
    /// refused past it or for a target that is none.
    #[test]
    fn saved_strikes_are_read_back_up_to_their_bound_and_refused_past_it() {
        let longest = "ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe/127";
        let net = block_table::SavedNet(block_table::parse_target(longest).unwrap());
        let record = (net, u32::MAX, u64::MAX);
        let bytes = serde_json::to_vec(&record).unwrap().len();
        assert_eq!(
            bytes,
            MAX_TARGET_BYTES + 36,
            "the longest target, count and time"
        );
        // Their bytes in the largest file: `the_largest_file_with_reason_sources_fits_the_input_bound`.
        let file = |n: usize| {
            let strikes = vec![record; n];
            serde_json::to_vec(&Persisted {
                strikes,
                ..Persisted::default()
            })
            .unwrap()
        };
        let full = parse(file(block_table::MAX_STRIKES).as_slice()).unwrap();
        assert_eq!(full.strikes.len(), block_table::MAX_STRIKES);
        assert_eq!(full.strikes[0], record);
        assert!(parse(file(block_table::MAX_STRIKES + 1).as_slice()).is_err());
        let bad =
            br#"{"claims":[],"operator_lifts":[],"retracted":[],"strikes":[["nowhere",1,1]]}"#;
        assert!(parse(bad.as_slice())
            .unwrap_err()
            .contains("not an address"));
    }

    #[test]
    fn oversized_state_fields_are_refused_in_each_table() {
        let mut saved = Persisted::default();
        saved.claims.push(Claim {
            issuer: 1,
            kind: block_table::ClaimKind::Detector,
            target: "x".repeat(MAX_TARGET_BYTES + 1),
            issued_ms: 0,
            expires_ms: None,
            reason: String::new(),
        });
        assert!(parse(serde_json::to_vec(&saved).unwrap().as_slice()).is_err());
        for field in [
            "operator_lifts",
            "retracted",
            "peer_ends",
            "events",
            "support",
        ] {
            let mut json = serde_json::to_value(Persisted::default()).unwrap();
            let tuple = match field {
                "peer_ends" => serde_json::json!(["x".repeat(MAX_ID_BYTES + 1), 0, null]),
                "events" => serde_json::json!(["x".repeat(MAX_EVENT_BYTES + 1), 0]),
                "support" => serde_json::json!(["x".repeat(MAX_TARGET_BYTES + 1), []]),
                _ => serde_json::json!(["x".repeat(MAX_ID_BYTES + 1), null]),
            };
            json[field] = serde_json::json!([tuple]);
            assert!(
                parse(serde_json::to_vec(&json).unwrap().as_slice()).is_err(),
                "{field}"
            );
        }
        for reason in [
            serde_json::json!(["x".repeat(MAX_EVENT_BYTES + 1), null]),
            serde_json::json!([null, null]),
        ] {
            let count = if reason[0].is_null() {
                block_table::MAX_SUPPORT_PER_TARGET + 1
            } else {
                1
            };
            let json = serde_json::json!({"claims":[],"operator_lifts":[],"retracted":[],"support":[["198.51.100.1",vec![reason;count]]]});
            assert!(parse(serde_json::to_vec(&json).unwrap().as_slice()).is_err());
        }
    }

    /// Reasons are bounded in all, not only per target: MAX_SUPPORT_REASONS are read, one more
    /// is refused even though every target is within MAX_SUPPORT_PER_TARGET.
    #[test]
    fn support_past_its_reasons_in_all_is_refused() {
        let reason = serde_json::json!([null, 1]);
        let per = block_table::MAX_SUPPORT_PER_TARGET;
        let state = |reasons: usize| {
            let support: Vec<serde_json::Value> = (0..reasons.div_ceil(per))
                .map(|i| {
                    let n = per.min(reasons - i * per);
                    serde_json::json!([
                        format!("10.{}.{}.0/24", i / 256, i % 256),
                        vec![reason.clone(); n]
                    ])
                })
                .collect();
            serde_json::to_vec(&serde_json::json!({"claims":[],"operator_lifts":[],"retracted":[],"support":support})).unwrap()
        };
        let at = parse(state(block_table::MAX_SUPPORT_REASONS).as_slice()).unwrap();
        assert_eq!(
            at.support.iter().map(|(_, r)| r.len()).sum::<usize>(),
            block_table::MAX_SUPPORT_REASONS
        );
        assert!(parse(state(block_table::MAX_SUPPORT_REASONS + 1).as_slice()).is_err());
    }

    /// The write time is a bounded atom like any other time in the file, and survives the
    /// bounded reader; a file without it reads as one written before the field existed.
    #[test]
    fn the_write_time_roundtrips_and_may_be_absent() {
        let saved = Persisted {
            saved_ms: Some(u64::MAX),
            ..Persisted::default()
        };
        assert_eq!(
            parse(serde_json::to_vec(&saved).unwrap().as_slice()).unwrap(),
            saved
        );
        let old = parse(&br#"{"claims":[],"operator_lifts":[],"retracted":[]}"#[..]).unwrap();
        assert_eq!(old.saved_ms, None);
    }

    /// Saved mesh floors are bounded like every other table in the file.
    #[test]
    fn mesh_floors_roundtrip_within_their_bound_and_refuse_past_it() {
        let full = Persisted {
            mesh_floors: (0..block_table::MAX_MESH_FLOORS as u64)
                .map(|i| (i, u64::MAX))
                .collect(),
            ..Persisted::default()
        };
        let bytes = serde_json::to_vec(&full).unwrap();
        assert_eq!(parse(bytes.as_slice()).unwrap(), full);
        let mut over = full;
        over.mesh_floors.push((u64::MAX, 0));
        assert!(parse(serde_json::to_vec(&over).unwrap().as_slice()).is_err());
    }
}

/// ADR-0035: the reason sources a state file keeps are read within their bounds, and the
/// largest file they allow still fits MAX_STATE_BYTES.
#[cfg(test)]
mod source_tests {
    use super::*;

    fn sm_state_with(extra: &str) -> Result<Persisted, String> {
        parse(format!(r#"{{"claims":[],"operator_lifts":[],"retracted":[]{extra}}}"#).as_bytes())
    }

    #[test]
    fn reason_sources_are_read_within_their_bounds() {
        let ok =
            sm_state_with(r#","sources":["ids"],"support_sources":[["203.0.113.7/32",[0,255]]]"#)
                .unwrap();
        assert_eq!(ok.sources, vec!["ids".to_string()]);
        assert_eq!(
            ok.support_sources,
            vec![("203.0.113.7/32".into(), vec![0, 255])]
        );
        let names: Vec<String> = (0..=block_table::MAX_SOURCE_NAMES)
            .map(|i| format!("\"s{i}\""))
            .collect();
        assert!(sm_state_with(&format!(r#","sources":[{}]"#, names.join(","))).is_err());
        let long = "x".repeat(MAX_SOURCE_BYTES + 1);
        assert!(sm_state_with(&format!(r#","sources":["{long}"]"#)).is_err());
        let nine = ["1"; block_table::MAX_SUPPORT_PER_TARGET + 1].join(",");
        assert!(sm_state_with(&format!(
            r#","support_sources":[["203.0.113.7/32",[{nine}]]]"#
        ))
        .is_err());
        assert!(sm_state_with(r#","support_sources":[["203.0.113.7/32",[256]]]"#).is_err());
    }

    #[test]
    fn withheld_targets_are_read_within_their_bounds() {
        let ok = sm_state_with(r#","withheld":["203.0.113.7"]"#).unwrap();
        assert_eq!(ok.withheld, vec!["203.0.113.7".to_string()]);
        assert!(sm_state_with("").unwrap().withheld.is_empty());
        let long = "x".repeat(MAX_TARGET_BYTES + 1);
        assert!(sm_state_with(&format!(r#","withheld":["{long}"]"#)).is_err());
        let list = |n: usize| format!(r#","withheld":[{}]"#, vec!["\"1.1.1.1\""; n].join(","));
        assert!(sm_state_with(&list(block_table::MAX_KNOWN_CLAIMS)).is_ok());
        assert!(sm_state_with(&list(block_table::MAX_KNOWN_CLAIMS + 1)).is_err());
    }

    /// The bytes the sources and the counts of repeated blocks add to the largest file: every support target listed sm_state_with
    /// MAX_SUPPORT_PER_TARGET of the widest index, and every name at its longest. Added to the
    /// rest of the largest file (the pinned `maximal_writer_records_roundtrip_...` profile,
    /// recomputed here), the total stays within MAX_STATE_BYTES.
    #[test]
    fn the_largest_file_with_reason_sources_fits_the_input_bound() {
        let target = "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128";
        let row = (
            target.to_string(),
            vec![254u8; block_table::MAX_SUPPORT_PER_TARGET],
        );
        let row_bytes = serde_json::to_vec(&row).unwrap().len() + 1;
        let name = serde_json::to_vec(&"x".repeat(MAX_SOURCE_BYTES))
            .unwrap()
            .len()
            + 1;
        let added = block_table::MAX_SUPPORT_TARGETS * row_bytes
            + block_table::MAX_SOURCE_NAMES * name
            + block_table::MAX_KNOWN_CLAIMS * (MAX_TARGET_BYTES + 3)
            + block_table::MAX_STRIKES * (MAX_TARGET_BYTES + 37)
            + 100; // the four field names, colons and brackets
        let rest = super::sm_profile::sm_maximal_writer_bytes();
        assert!(
            rest + added <= MAX_STATE_BYTES,
            "the writer profile sm_state_with sources needs {} bytes",
            rest + added
        );
    }
}

/// The largest state file the writer profile allows without reason sources: the computation
/// of the pinned witness `maximal_writer_records_roundtrip_with_escaped_reasons_and_all_tables`,
/// repeated so a new test can add to it without changing that witness.
#[cfg(test)]
mod sm_profile {
    use super::*;

    pub fn sm_maximal_writer_bytes() -> usize {
        let target = "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128";
        let claim = Claim {
            issuer: u64::MAX,
            kind: block_table::ClaimKind::Detector,
            target: target.into(),
            issued_ms: u64::MAX,
            expires_ms: Some(u64::MAX),
            reason: "\0".repeat(block_table::MAX_REASON_BYTES),
        };
        let id = "f".repeat(MAX_ID_BYTES);
        let event = "f".repeat(MAX_EVENT_BYTES);
        let pair = (id.clone(), Some(u64::MAX));
        let end = (id, u64::MAX, Some(u64::MAX));
        let reason = (Some(event.clone()), Some(u64::MAX));
        let saved = Persisted {
            claims: vec![claim],
            operator_lifts: vec![pair.clone()],
            retracted: vec![pair],
            peer_ends: vec![end],
            events: vec![(event, u64::MAX)],
            support: vec![(
                target.into(),
                vec![reason; block_table::MAX_SUPPORT_PER_TARGET],
            )],
            saved_ms: Some(u64::MAX),
            mesh_floors: vec![(u64::MAX, u64::MAX)],
            ..Persisted::default()
        };
        let mut full = serde_json::to_vec(&saved).unwrap().len();
        let sm_one = |v: &dyn sm_erased::SmJson| v.sm_bytes();
        let tables = [
            (block_table::MAX_KNOWN_CLAIMS, sm_one(&saved.claims[0])),
            (
                block_table::MAX_KNOWN_CLAIMS,
                sm_one(&saved.operator_lifts[0]),
            ),
            (block_table::MAX_KNOWN_CLAIMS, sm_one(&saved.retracted[0])),
            (block_table::MAX_KNOWN_CLAIMS, sm_one(&saved.peer_ends[0])),
            (block_table::MAX_EVENTS, sm_one(&saved.events[0])),
            (block_table::MAX_MESH_FLOORS, sm_one(&saved.mesh_floors[0])),
        ];
        for (count, bytes) in tables {
            full += (count - 1) * (bytes + 1);
        }
        let reason = &saved.support[0].1[0];
        let first = serde_json::to_vec(&(target, vec![reason])).unwrap().len();
        let each = serde_json::to_vec(reason).unwrap().len() + 1;
        full -= (block_table::MAX_SUPPORT_PER_TARGET - 1) * each;
        full += (block_table::MAX_SUPPORT_TARGETS - 1) * (first + 1);
        full += (block_table::MAX_SUPPORT_REASONS - block_table::MAX_SUPPORT_TARGETS) * each;
        full
    }

    mod sm_erased {
        pub trait SmJson {
            fn sm_bytes(&self) -> usize;
        }
        impl<T: serde::Serialize> SmJson for T {
            fn sm_bytes(&self) -> usize {
                serde_json::to_vec(self).unwrap().len()
            }
        }
    }
}
