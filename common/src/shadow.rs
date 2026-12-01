//! Shadow-to-action readiness arithmetic ("Тінь → дія", ROADMAP & ADR-0014):
//! evaluates whether an observed detector source's measured outcome history meets an
//! owner-specified regret and utility gate, using exact `u128` cross-multiplication (no floats,
//! no overflow across `u64`).
//!
//! Evaluating this function grants no authority by itself: `monitor --regret --shadow-gate`
//! reports the verdict to the operator, who alone changes source policy.
//!
//! Three invariants hold across all `u64` inputs (proved under `#[cfg(kani)]` below: #1 across
//! full `u64`, #2 and #3 on the `u8` grid):
//! 1. **Anti-Goodhart utility floor:** a silent or no-op source (`useful_blocks < min_useful_blocks`,
//!    where `min_useful_blocks >= 1`) or under-sampled source (`blocks < min_decisions`) is never
//!    `Eligible`, even with zero regret.
//! 2. **Unknown is unknown (Rule 3):** outcomes whose drop counter was unreadable (`unknown_blocks`)
//!    never count as useful and are added to the worst-case regret upper bound, so lost telemetry
//!    can never turn a rejected source `Eligible`.
//! 3. **Exact rational bound without overflow:** `Eligible` holds iff
//!    `(regret_blocks + unknown_blocks) / blocks <= max_regret_num / max_regret_den`.

/// Owner-chosen thresholds for judging an observed source's shadow history.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShadowPolicy {
    /// Minimum completed block outcomes required (`>= 1`).
    pub min_decisions: u64,
    /// Minimum blocks that dropped `>= 1` packet without operator correction (`>= 1`).
    pub min_useful_blocks: u64,
    /// Numerator of maximum allowed worst-case regret fraction (`0 <= num <= den`).
    pub max_regret_num: u64,
    /// Denominator of maximum allowed worst-case regret fraction (`>= 1`).
    pub max_regret_den: u64,
}

/// Disjoint three-way partition of a source's completed `BLOCK_OUTCOME` records:
/// `blocks == regret_blocks + unknown_blocks + useful_blocks`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShadowCounts {
    /// Total completed block outcomes (`BLOCK_OUTCOME`).
    pub blocks: u64,
    /// Operator-corrected (`lifted_early`, `flushed`, `protected`) or idle (`Dropped:0`) blocks.
    pub regret_blocks: u64,
    /// Uncorrected blocks whose drop count was unreadable (`Dropped:unknown`).
    pub unknown_blocks: u64,
    /// Uncorrected blocks confirmed to have dropped at least one packet (`Dropped:N`, `N >= 1`).
    pub useful_blocks: u64,
}

/// Explicit boundary verdict of `evaluate` (no implicit booleans).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShadowVerdict {
    InvalidPolicy,
    InvalidCounts,
    InsufficientDecisions,
    InsufficientUtility,
    RegretExceeded,
    Eligible,
}

impl ShadowVerdict {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidPolicy => "INVALID_POLICY",
            Self::InvalidCounts => "INVALID_COUNTS",
            Self::InsufficientDecisions => "INSUFFICIENT_DECISIONS",
            Self::InsufficientUtility => "INSUFFICIENT_UTILITY",
            Self::RegretExceeded => "REGRET_EXCEEDED",
            Self::Eligible => "ELIGIBLE",
        }
    }
}

/// Whether `policy` specifies positive sample/utility floors and a valid ratio in `[0, 1]`.
pub const fn valid_policy(policy: ShadowPolicy) -> bool {
    policy.min_decisions >= 1
        && policy.min_useful_blocks >= 1
        && policy.max_regret_den >= 1
        && policy.max_regret_num <= policy.max_regret_den
}

/// Whether `counts` forms an exact overflow-free partition of `counts.blocks`.
pub fn valid_counts(counts: ShadowCounts) -> bool {
    counts
        .regret_blocks
        .checked_add(counts.unknown_blocks)
        .and_then(|w| w.checked_add(counts.useful_blocks))
        == Some(counts.blocks)
}

/// Evaluate `counts` against `policy` without floating-point arithmetic or overflow.
pub fn evaluate(policy: ShadowPolicy, counts: ShadowCounts) -> ShadowVerdict {
    if !valid_policy(policy) {
        return ShadowVerdict::InvalidPolicy;
    }
    if !valid_counts(counts) {
        return ShadowVerdict::InvalidCounts;
    }
    if counts.blocks < policy.min_decisions {
        return ShadowVerdict::InsufficientDecisions;
    }
    if counts.useful_blocks < policy.min_useful_blocks {
        return ShadowVerdict::InsufficientUtility;
    }
    let worst_regret = counts.regret_blocks.saturating_add(counts.unknown_blocks);
    let lhs = u128::from(worst_regret) * u128::from(policy.max_regret_den);
    let rhs = u128::from(counts.blocks) * u128::from(policy.max_regret_num);
    if lhs > rhs {
        ShadowVerdict::RegretExceeded
    } else {
        ShadowVerdict::Eligible
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const POLICY_10_PCT: ShadowPolicy = ShadowPolicy {
        min_decisions: 100,
        min_useful_blocks: 10,
        max_regret_num: 1,
        max_regret_den: 10,
    };

    #[test]
    fn shadow_gate_enforces_policy_partition_utility_unknown_and_exact_ratio() {
        assert_eq!(
            evaluate(
                ShadowPolicy {
                    min_decisions: 0,
                    ..POLICY_10_PCT
                },
                ShadowCounts {
                    blocks: 100,
                    regret_blocks: 0,
                    unknown_blocks: 0,
                    useful_blocks: 100,
                }
            ),
            ShadowVerdict::InvalidPolicy
        );
        assert_eq!(
            evaluate(
                ShadowPolicy {
                    min_useful_blocks: 0,
                    ..POLICY_10_PCT
                },
                ShadowCounts {
                    blocks: 100,
                    regret_blocks: 0,
                    unknown_blocks: 0,
                    useful_blocks: 100,
                }
            ),
            ShadowVerdict::InvalidPolicy
        );
        assert_eq!(
            evaluate(
                ShadowPolicy {
                    max_regret_num: 11,
                    max_regret_den: 10,
                    ..POLICY_10_PCT
                },
                ShadowCounts {
                    blocks: 100,
                    regret_blocks: 0,
                    unknown_blocks: 0,
                    useful_blocks: 100,
                }
            ),
            ShadowVerdict::InvalidPolicy
        );
        assert_eq!(
            evaluate(
                ShadowPolicy {
                    max_regret_num: 0,
                    max_regret_den: 0,
                    ..POLICY_10_PCT
                },
                ShadowCounts {
                    blocks: 100,
                    regret_blocks: 0,
                    unknown_blocks: 0,
                    useful_blocks: 100,
                }
            ),
            ShadowVerdict::InvalidPolicy
        );
        assert_eq!(
            evaluate(
                ShadowPolicy {
                    max_regret_num: 10,
                    max_regret_den: 10,
                    ..POLICY_10_PCT
                },
                ShadowCounts {
                    blocks: 100,
                    regret_blocks: 90,
                    unknown_blocks: 0,
                    useful_blocks: 10,
                }
            ),
            ShadowVerdict::Eligible,
            "exact num == den and exact min_decisions / min_useful_blocks boundaries pass"
        );
        assert_eq!(
            evaluate(
                POLICY_10_PCT,
                ShadowCounts {
                    blocks: 100,
                    regret_blocks: 5,
                    unknown_blocks: 0,
                    useful_blocks: 90,
                }
            ),
            ShadowVerdict::InvalidCounts
        );
        assert_eq!(
            evaluate(
                POLICY_10_PCT,
                ShadowCounts {
                    blocks: 0,
                    regret_blocks: u64::MAX,
                    unknown_blocks: 1,
                    useful_blocks: 0,
                }
            ),
            ShadowVerdict::InvalidCounts
        );
        assert_eq!(
            evaluate(
                POLICY_10_PCT,
                ShadowCounts {
                    blocks: 0,
                    regret_blocks: 0,
                    unknown_blocks: u64::MAX,
                    useful_blocks: 1,
                }
            ),
            ShadowVerdict::InvalidCounts
        );
        assert_eq!(
            evaluate(
                POLICY_10_PCT,
                ShadowCounts {
                    blocks: 99,
                    regret_blocks: 0,
                    unknown_blocks: 0,
                    useful_blocks: 99,
                }
            ),
            ShadowVerdict::InsufficientDecisions
        );
        assert_eq!(
            evaluate(
                POLICY_10_PCT,
                ShadowCounts {
                    blocks: 100,
                    regret_blocks: 91,
                    unknown_blocks: 0,
                    useful_blocks: 9,
                }
            ),
            ShadowVerdict::InsufficientUtility
        );
        // Exact boundary 10/100 == 1/10 is Eligible; 11/100 (or 10 regret + 1 unknown) is RegretExceeded.
        let at_bound = ShadowCounts {
            blocks: 100,
            regret_blocks: 10,
            unknown_blocks: 0,
            useful_blocks: 90,
        };
        assert_eq!(evaluate(POLICY_10_PCT, at_bound), ShadowVerdict::Eligible);
        assert_eq!(ShadowVerdict::InvalidPolicy.as_str(), "INVALID_POLICY");
        assert_eq!(ShadowVerdict::InvalidCounts.as_str(), "INVALID_COUNTS");
        assert_eq!(
            ShadowVerdict::InsufficientDecisions.as_str(),
            "INSUFFICIENT_DECISIONS"
        );
        assert_eq!(
            ShadowVerdict::InsufficientUtility.as_str(),
            "INSUFFICIENT_UTILITY"
        );
        assert_eq!(ShadowVerdict::RegretExceeded.as_str(), "REGRET_EXCEEDED");
        assert_eq!(ShadowVerdict::Eligible.as_str(), "ELIGIBLE");
        let with_unknown = ShadowCounts {
            blocks: 100,
            regret_blocks: 10,
            unknown_blocks: 1,
            useful_blocks: 89,
        };
        assert_eq!(
            evaluate(POLICY_10_PCT, with_unknown),
            ShadowVerdict::RegretExceeded,
            "unknown outcomes count toward worst-case regret"
        );
        // Large u64 values near u64::MAX must never overflow u128 cross-multiplication.
        let big = u64::MAX - 10;
        assert_eq!(
            evaluate(
                ShadowPolicy {
                    min_decisions: 1,
                    min_useful_blocks: 1,
                    max_regret_num: 1,
                    max_regret_den: 2,
                },
                ShadowCounts {
                    blocks: big,
                    regret_blocks: big / 2,
                    unknown_blocks: 0,
                    useful_blocks: big - (big / 2),
                }
            ),
            ShadowVerdict::Eligible
        );
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    fn spec_eligible(p: ShadowPolicy, c: ShadowCounts) -> bool {
        p.min_decisions >= 1
            && p.min_useful_blocks >= 1
            && p.max_regret_den >= 1
            && p.max_regret_num <= p.max_regret_den
            && u128::from(c.regret_blocks)
                + u128::from(c.unknown_blocks)
                + u128::from(c.useful_blocks)
                == u128::from(c.blocks)
            && c.blocks >= p.min_decisions
            && c.useful_blocks >= p.min_useful_blocks
            && (u128::from(c.regret_blocks) + u128::from(c.unknown_blocks))
                * u128::from(p.max_regret_den)
                <= u128::from(c.blocks) * u128::from(p.max_regret_num)
    }

    /// No silent, zero-utility or under-sampled source is ever judged `Eligible`, whatever its
    /// regret ratio looks like ("бо жаль без користі обманюється бездіяльністю", ROADMAP).
    #[kani::proof]
    fn no_idle_or_under_sampled_source_is_ever_eligible() {
        let p = ShadowPolicy {
            min_decisions: kani::any(),
            min_useful_blocks: kani::any(),
            max_regret_num: kani::any(),
            max_regret_den: kani::any(),
        };
        let c = ShadowCounts {
            blocks: kani::any(),
            regret_blocks: kani::any(),
            unknown_blocks: kani::any(),
            useful_blocks: kani::any(),
        };
        let eligible = evaluate(p, c) == ShadowVerdict::Eligible;
        let has_floor = c.blocks >= 1
            && p.min_decisions >= 1
            && c.blocks >= p.min_decisions
            && p.min_useful_blocks >= 1
            && c.useful_blocks >= p.min_useful_blocks;
        assert!(!eligible || has_floor);
    }

    /// Rule 3 ("Unknown is unknown"): degrading confirmed outcomes (`useful_blocks` or
    /// `regret_blocks`) into `unknown_blocks` while holding `blocks` constant never turns an
    /// ineligible source into an `Eligible` one (bounded over `u8` counts and ratios so SAT
    /// bit-blasting of cross-multiplication terminates quickly).
    #[kani::proof]
    fn unknown_outcomes_never_help_a_source_pass() {
        let p = ShadowPolicy {
            min_decisions: u64::from(kani::any::<u8>()),
            min_useful_blocks: u64::from(kani::any::<u8>()),
            max_regret_num: u64::from(kani::any::<u8>()),
            max_regret_den: u64::from(kani::any::<u8>()),
        };
        let c = ShadowCounts {
            blocks: u64::from(kani::any::<u8>()),
            regret_blocks: u64::from(kani::any::<u8>()),
            unknown_blocks: u64::from(kani::any::<u8>()),
            useful_blocks: u64::from(kani::any::<u8>()),
        };
        kani::assume(valid_policy(p) && valid_counts(c));
        let lost_useful = u64::from(kani::any::<u8>());
        let lost_regret = u64::from(kani::any::<u8>());
        kani::assume(lost_useful <= c.useful_blocks && lost_regret <= c.regret_blocks);
        let degraded = ShadowCounts {
            blocks: c.blocks,
            regret_blocks: c.regret_blocks - lost_regret,
            unknown_blocks: c.unknown_blocks + lost_useful + lost_regret,
            useful_blocks: c.useful_blocks - lost_useful,
        };
        let promoted_by_loss = evaluate(p, c) != ShadowVerdict::Eligible
            && evaluate(p, degraded) == ShadowVerdict::Eligible;
        assert!(!promoted_by_loss);
    }

    /// Exact equivalence on the `u8` grid: `evaluate` returns `Eligible` if and only if the
    /// independent rational specification holds (full-width `u64` overflow freedom is covered by
    /// `no_idle_or_under_sampled_source_is_ever_eligible`).
    #[kani::proof]
    fn exact_rational_bound_holds_without_overflow() {
        let p = ShadowPolicy {
            min_decisions: u64::from(kani::any::<u8>()),
            min_useful_blocks: u64::from(kani::any::<u8>()),
            max_regret_num: u64::from(kani::any::<u8>()),
            max_regret_den: u64::from(kani::any::<u8>()),
        };
        let c = ShadowCounts {
            blocks: u64::from(kani::any::<u8>()),
            regret_blocks: u64::from(kani::any::<u8>()),
            unknown_blocks: u64::from(kani::any::<u8>()),
            useful_blocks: u64::from(kani::any::<u8>()),
        };
        let got = evaluate(p, c) == ShadowVerdict::Eligible;
        assert!(got == spec_eligible(p, c));
    }
}
