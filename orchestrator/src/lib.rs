//! What the node's binaries share as a library instead of compiling one file into each of them.
//!
//! `delivery` (the detector adapters' outbox, ACK mode) was included with `#[path]` into four
//! binaries (`interdict-suricata`, `interdict-crowdsec`, `interdict-fastnetmon-notify`,
//! `trident_trap`): its tests ran four times and cargo-mutants, which does not follow `#[path]`,
//! never mutated it (docs/MUTATION.md). As a module of this library it is built and tested once
//! and its mutants run.
//!
//! Outside tests nothing here may panic, as in the binaries (AGENTS.md).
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

pub mod delivery;
pub mod limits;
