//! One operator log line per interval for a failure that can repeat per packet or per signal.
//!
//! With the tables full, every detection and every peer's claim logged its own refusal: 506 MB in
//! 30 minutes (measurement 2026-12-15-mass-end-paced). The log says that it happens and how often;
//! a refused detection keeps its own signed event (`BLOCK_PENDING`, `BLOCK_REFUSED`), and a peer's
//! refused claim is counted in the metrics.

use std::sync::atomic::{AtomicU64, Ordering};

/// Lets one line through per `every_ms` and counts the ones it held back.
pub struct LogGate {
    every_ms: u64,
    /// When the next line may pass; 0 lets the first one through.
    next_ms: AtomicU64,
    held: AtomicU64,
}

impl LogGate {
    pub const fn new(every_ms: u64) -> Self {
        Self {
            every_ms,
            next_ms: AtomicU64::new(0),
            held: AtomicU64::new(0),
        }
    }

    /// `Some(held back since the last line)` when a line may be written at `now_ms`, a clock
    /// that does not step back (`block_table::local_ms`).
    pub fn pass(&self, now_ms: u64) -> Option<u64> {
        let next = self.next_ms.load(Ordering::Relaxed);
        let won = now_ms >= next
            && self
                .next_ms
                .compare_exchange(
                    next,
                    now_ms.saturating_add(self.every_ms),
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                )
                .is_ok();
        if won {
            Some(self.held.swap(0, Ordering::Relaxed))
        } else {
            self.held.fetch_add(1, Ordering::Relaxed);
            None
        }
    }

    /// [`Self::pass`] for a refused claim: only a full table repeats without end, so any other
    /// reason is always written.
    pub fn pass_refusal(&self, why: &str, now_ms: u64) -> Option<u64> {
        if why == crate::block_table::TOO_MANY_CLAIMS {
            self.pass(now_ms)
        } else {
            Some(0)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::LogGate;

    #[test]
    fn one_line_per_interval_and_the_rest_counted() {
        let g = LogGate::new(10_000);
        assert_eq!(g.pass(1_000), Some(0), "the first line passes at once");
        assert_eq!(g.pass(1_000), None);
        assert_eq!(g.pass(10_999), None);
        assert_eq!(g.pass(11_000), Some(2), "the next names the two held back");
        assert_eq!(g.pass(21_000), Some(0), "counted once");
    }

    #[test]
    fn only_a_full_table_is_held_back() {
        let full = crate::block_table::TOO_MANY_CLAIMS;
        let g = LogGate::new(10_000);
        assert_eq!(g.pass_refusal(full, 1_000), Some(0));
        assert_eq!(g.pass_refusal(full, 1_001), None);
        assert_eq!(
            g.pass_refusal("protected", 1_002),
            Some(0),
            "always written"
        );
        assert_eq!(g.pass_refusal(full, 11_000), Some(1), "and not counted");
    }
}
