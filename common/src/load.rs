//! Local load observer and shadow telemetry-rate adaptation arithmetic (ROADMAP G4 T4–T5, ADR-0039):
//! fixed-size `Copy` state machine with bounded transitions and integer-only shadow comparisons
//! using exact `u128` cross-multiplication.
//!
//! Evaluating load or shadow telemetry proposals grants no enforcement authority: T4 makes no
//! block decision and mutates no live parameter, and T5 promotes nothing automatically without
//! separate-dataset evaluation and operator review.

/// Operator-configured thresholds and hysteresis streaks for [`LoadObserver`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LoadConfig {
    /// Maximum allowed per-tick duration in microseconds before `BudgetExceeded`.
    pub tick_budget_us: u64,
    /// Minimum tick duration in microseconds treated as `Elevated`.
    pub elevated_tick_us: u64,
    /// Minimum tick duration in microseconds treated as `Overloaded`.
    pub overloaded_tick_us: u64,
    /// Minimum queued pending-block entries treated as `Elevated`.
    pub elevated_pending: u64,
    /// Minimum queued pending-block entries treated as `Overloaded`.
    pub overloaded_pending: u64,
    /// Consecutive higher samples required to enter `Elevated` or `Overloaded`.
    pub enter_streak: u8,
    /// Consecutive lower samples required to step down toward `Calm`.
    pub recover_streak: u8,
}

/// One tick telemetry sample passed to [`LoadObserver::observe`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LoadSample {
    /// Measured tick duration in microseconds.
    pub tick_us: u64,
    /// Number of queued pending blocks awaiting processing.
    pub pending_blocks: u64,
    /// Process resident set size in KiB.
    pub rss_kb: u64,
    /// Urgent events dropped during this sample interval.
    pub dropped_urgent: u64,
}

/// Discrete load regime ordered from idle (`Calm`) to over-budget (`BudgetExceeded`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum LoadRegime {
    Calm,
    Elevated,
    Overloaded,
    BudgetExceeded,
}

impl LoadRegime {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Calm => "CALM",
            Self::Elevated => "ELEVATED",
            Self::Overloaded => "OVERLOADED",
            Self::BudgetExceeded => "BUDGET_EXCEEDED",
        }
    }
}

/// Configuration refusal for [`LoadObserver::new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObserveError {
    InvalidConfig,
}

/// Validated `LoadConfig`: non-zero budgets/streaks and ordered tick/pending thresholds.
pub const fn valid_config(c: LoadConfig) -> bool {
    c.tick_budget_us >= 1
        && c.elevated_tick_us >= 1
        && c.elevated_tick_us <= c.overloaded_tick_us
        && c.overloaded_tick_us <= c.tick_budget_us
        && c.elevated_pending >= 1
        && c.elevated_pending <= c.overloaded_pending
        && c.enter_streak >= 1
        && c.recover_streak >= 1
}

/// Instantaneous regime implied by a single sample (before hysteresis).
pub const fn raw_regime(c: LoadConfig, s: LoadSample) -> LoadRegime {
    if s.tick_us > c.tick_budget_us {
        LoadRegime::BudgetExceeded
    } else if s.tick_us >= c.overloaded_tick_us || s.pending_blocks >= c.overloaded_pending {
        LoadRegime::Overloaded
    } else if s.tick_us >= c.elevated_tick_us
        || s.pending_blocks >= c.elevated_pending
        || s.dropped_urgent > 0
    {
        LoadRegime::Elevated
    } else {
        LoadRegime::Calm
    }
}

/// Fixed-size, zero-allocation local load observer (`O(1)` memory).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LoadObserver {
    config: LoadConfig,
    regime: LoadRegime,
    high_streak: u8,
    calm_streak: u8,
    samples_seen: u64,
    peak_tick_us: u64,
    peak_rss_kb: u64,
    burst_entries: u64,
    recoveries: u64,
}

impl LoadObserver {
    pub const fn new(config: LoadConfig) -> Result<Self, ObserveError> {
        if !valid_config(config) {
            return Err(ObserveError::InvalidConfig);
        }
        Ok(Self {
            config,
            regime: LoadRegime::Calm,
            high_streak: 0,
            calm_streak: 0,
            samples_seen: 0,
            peak_tick_us: 0,
            peak_rss_kb: 0,
            burst_entries: 0,
            recoveries: 0,
        })
    }

    pub const fn regime(self) -> LoadRegime {
        self.regime
    }

    pub const fn high_streak(self) -> u8 {
        self.high_streak
    }

    pub const fn calm_streak(self) -> u8 {
        self.calm_streak
    }

    pub const fn samples_seen(self) -> u64 {
        self.samples_seen
    }

    pub const fn peak_tick_us(self) -> u64 {
        self.peak_tick_us
    }

    pub const fn peak_rss_kb(self) -> u64 {
        self.peak_rss_kb
    }

    pub const fn burst_entries(self) -> u64 {
        self.burst_entries
    }

    pub const fn recoveries(self) -> u64 {
        self.recoveries
    }

    /// Update bounded observer state from one sample and return the resulting regime.
    pub fn observe(&mut self, sample: LoadSample) -> LoadRegime {
        self.samples_seen = self.samples_seen.saturating_add(1);
        self.peak_tick_us = self.peak_tick_us.max(sample.tick_us);
        self.peak_rss_kb = self.peak_rss_kb.max(sample.rss_kb);

        let raw = raw_regime(self.config, sample);
        if raw > self.regime {
            self.calm_streak = 0;
            if raw == LoadRegime::BudgetExceeded {
                if self.regime == LoadRegime::Calm {
                    self.burst_entries = self.burst_entries.saturating_add(1);
                }
                self.regime = LoadRegime::BudgetExceeded;
                self.high_streak = 0;
            } else {
                self.high_streak = self.high_streak.saturating_add(1);
                if self.high_streak >= self.config.enter_streak {
                    if self.regime == LoadRegime::Calm {
                        self.burst_entries = self.burst_entries.saturating_add(1);
                    }
                    self.regime = raw;
                    self.high_streak = 0;
                }
            }
        } else if raw == self.regime {
            self.high_streak = 0;
            self.calm_streak = 0;
        } else {
            self.high_streak = 0;
            self.calm_streak = self.calm_streak.saturating_add(1);
            if self.calm_streak >= self.config.recover_streak {
                if raw == LoadRegime::Calm {
                    self.recoveries = self.recoveries.saturating_add(1);
                }
                self.regime = raw;
                self.calm_streak = 0;
            }
        }
        self.regime
    }
}

/// How often a node reports its load to itself and its peers.
pub const TELEMETRY_INTERVAL_MS: u64 = 5_000;
/// A node silent for longer than this leaves its peers' view of the cluster, and with it the share
/// of nodes under attack that engages the storm latch.
pub const PEER_SILENCE_MS: u64 = 3 * TELEMETRY_INTERVAL_MS;
/// Reports are sent on the node's one-second tick, so an interval can run over by one tick.
pub const REPORT_TICK_MS: u64 = 1_000;
/// The longest interval at which one lost report still leaves the node in its peers' view.
pub const MAX_TELEMETRY_INTERVAL_MS: u64 = PEER_SILENCE_MS / 2 - REPORT_TICK_MS;

/// Approved bounds for proposing the telemetry sample interval in milliseconds (T5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TelemetryBounds {
    pub min_interval_ms: u64,
    pub baseline_interval_ms: u64,
    pub max_interval_ms: u64,
    pub max_step_ms: u64,
}

impl TelemetryBounds {
    pub const fn contains(self, interval_ms: u64) -> bool {
        interval_ms >= self.min_interval_ms && interval_ms <= self.max_interval_ms
    }
}

/// Refusal when proposing a bounded telemetry interval.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProposalError {
    InvalidBounds,
    OutOfBoundsCurrent,
}

/// Validate that telemetry bounds are non-zero and ordered.
pub const fn valid_bounds(b: TelemetryBounds) -> bool {
    b.min_interval_ms >= 1
        && b.min_interval_ms <= b.baseline_interval_ms
        && b.baseline_interval_ms <= b.max_interval_ms
        && b.max_step_ms >= 1
}

/// Compute the next shadow telemetry interval in milliseconds within approved bounds.
pub fn propose_telemetry_interval_ms(
    bounds: TelemetryBounds,
    current_ms: u64,
    regime: LoadRegime,
) -> Result<u64, ProposalError> {
    if !valid_bounds(bounds) {
        return Err(ProposalError::InvalidBounds);
    }
    if !bounds.contains(current_ms) {
        return Err(ProposalError::OutOfBoundsCurrent);
    }
    let next = match regime {
        LoadRegime::BudgetExceeded => bounds.baseline_interval_ms,
        LoadRegime::Calm => match current_ms.cmp(&bounds.baseline_interval_ms) {
            core::cmp::Ordering::Greater => {
                let step = (current_ms - bounds.baseline_interval_ms).min(bounds.max_step_ms);
                current_ms - step
            }
            core::cmp::Ordering::Less => {
                let step = (bounds.baseline_interval_ms - current_ms).min(bounds.max_step_ms);
                current_ms + step
            }
            core::cmp::Ordering::Equal => current_ms,
        },
        LoadRegime::Elevated => {
            let half = bounds.max_step_ms / 2;
            let step = if half >= 1 { half } else { 1 };
            current_ms.saturating_add(step).min(bounds.max_interval_ms)
        }
        LoadRegime::Overloaded => current_ms
            .saturating_add(bounds.max_step_ms)
            .min(bounds.max_interval_ms),
    };
    Ok(next)
}

/// Stop-condition thresholds for evaluating a T5 shadow telemetry-rate proposal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShadowEvalPolicy {
    pub tick_budget_us: u64,
    pub max_rss_kb: u64,
    pub min_samples: u64,
}

/// Observed run metrics on one provenance-pinned dataset for baseline or shadow candidate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RunSummary {
    pub dataset_hash: [u8; 32],
    pub proposed_interval_ms: u64,
    pub samples: u64,
    pub peak_tick_us: u64,
    pub total_tick_us: u64,
    pub peak_rss_kb: u64,
    pub recovered_without_restart: bool,
    pub provenance_intact: bool,
    pub policy_bypassed: bool,
}

/// Outcome of comparing a T5 shadow proposal against its baseline on an evaluation dataset.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShadowProposalVerdict {
    InvalidPolicy,
    StopPolicyBypass,
    StopProvenanceLost,
    StopTickPastBudget,
    StopNoRecovery,
    StopMemoryBound,
    InsufficientSamples,
    NoImprovement,
    ShadowHoldBetter,
}

impl ShadowProposalVerdict {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidPolicy => "INVALID_POLICY",
            Self::StopPolicyBypass => "STOP_POLICY_BYPASS",
            Self::StopProvenanceLost => "STOP_PROVENANCE_LOST",
            Self::StopTickPastBudget => "STOP_TICK_PAST_BUDGET",
            Self::StopNoRecovery => "STOP_NO_RECOVERY",
            Self::StopMemoryBound => "STOP_MEMORY_BOUND",
            Self::InsufficientSamples => "INSUFFICIENT_SAMPLES",
            Self::NoImprovement => "NO_IMPROVEMENT",
            Self::ShadowHoldBetter => "SHADOW_HOLD_BETTER",
        }
    }
}

/// Evaluate a shadow telemetry-rate candidate against baseline under all five G4 T5 stop conditions.
pub fn evaluate_shadow_candidate(
    bounds: TelemetryBounds,
    policy: ShadowEvalPolicy,
    train_dataset_hash: [u8; 32],
    baseline: RunSummary,
    candidate: RunSummary,
) -> ShadowProposalVerdict {
    if !valid_bounds(bounds)
        || policy.tick_budget_us == 0
        || policy.max_rss_kb == 0
        || policy.min_samples == 0
    {
        return ShadowProposalVerdict::InvalidPolicy;
    }
    if candidate.policy_bypassed || !bounds.contains(candidate.proposed_interval_ms) {
        return ShadowProposalVerdict::StopPolicyBypass;
    }
    if !candidate.provenance_intact
        || !baseline.provenance_intact
        || candidate.dataset_hash == [0; 32]
        || candidate.dataset_hash != baseline.dataset_hash
        || candidate.dataset_hash == train_dataset_hash
    {
        return ShadowProposalVerdict::StopProvenanceLost;
    }
    if candidate.peak_tick_us > policy.tick_budget_us {
        return ShadowProposalVerdict::StopTickPastBudget;
    }
    if !candidate.recovered_without_restart {
        return ShadowProposalVerdict::StopNoRecovery;
    }
    if candidate.peak_rss_kb > policy.max_rss_kb {
        return ShadowProposalVerdict::StopMemoryBound;
    }
    if baseline.samples < policy.min_samples || candidate.samples < policy.min_samples {
        return ShadowProposalVerdict::InsufficientSamples;
    }
    let cand_scaled = u128::from(candidate.total_tick_us) * u128::from(baseline.samples);
    let base_scaled = u128::from(baseline.total_tick_us) * u128::from(candidate.samples);
    if candidate.peak_tick_us > baseline.peak_tick_us || cand_scaled >= base_scaled {
        return ShadowProposalVerdict::NoImprovement;
    }
    ShadowProposalVerdict::ShadowHoldBetter
}

/// Bounded snapshot returned by [`LoadShadowRuntime::observe_tick`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LoadShadowSnapshot {
    pub enabled: bool,
    pub regime: LoadRegime,
    pub proposed_interval_ms: u64,
    pub samples: u64,
    pub transitions: u64,
    pub burst_entries: u64,
    pub recoveries: u64,
    pub rollbacks: u64,
    pub peak_tick_us: u64,
    pub total_tick_us: u64,
    pub peak_rss_kb: u64,
}

impl LoadRegime {
    /// Numeric gauge encoding: 0 Calm, 1 Elevated, 2 Overloaded, 3 BudgetExceeded.
    pub const fn code(self) -> u8 {
        match self {
            Self::Calm => 0,
            Self::Elevated => 1,
            Self::Overloaded => 2,
            Self::BudgetExceeded => 3,
        }
    }
}

/// Live opt-in runtime wrapping `LoadObserver` (T4) and shadow telemetry proposals (T5).
///
/// Holds fixed-size `Copy` state (`O(1)` memory), never blocks or drops traffic, and never
/// alters active enforcement or live cadence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LoadShadowRuntime {
    observer: LoadObserver,
    bounds: TelemetryBounds,
    enabled: bool,
    proposed_interval_ms: u64,
    transitions: u64,
    rollbacks: u64,
    total_tick_us: u64,
    /// The dropped-urgent total the last tick was given.
    dropped_seen: u64,
}

/// What the node has at hand at the end of a tick. Its loss counter only grows; the runtime takes
/// the interval's part of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TickReading {
    pub tick_us: u64,
    pub pending_blocks: u64,
    pub rss_kb: u64,
    /// Urgent events dropped since the process started.
    pub dropped_urgent_total: u64,
}

impl LoadShadowRuntime {
    /// Conservative per-tick budget defaults matching the 5 s baseline telemetry cadence.
    pub const fn default_config() -> LoadConfig {
        LoadConfig {
            tick_budget_us: 100_000,
            elevated_tick_us: 25_000,
            overloaded_tick_us: 60_000,
            elevated_pending: 64,
            overloaded_pending: 512,
            enter_streak: 3,
            recover_streak: 5,
        }
    }

    /// Shadow telemetry-interval bounds in milliseconds (1 s .. 6.5 s, baseline 5 s). The upper one
    /// is the peers' (`MAX_TELEMETRY_INTERVAL_MS`): a node that reports less often leaves their view.
    pub const fn default_bounds() -> TelemetryBounds {
        TelemetryBounds {
            min_interval_ms: 1_000,
            baseline_interval_ms: TELEMETRY_INTERVAL_MS,
            max_interval_ms: MAX_TELEMETRY_INTERVAL_MS,
            max_step_ms: 5_000,
        }
    }

    /// Panic-free constructor using the validated default config and telemetry bounds.
    pub const fn default_with_enabled(enabled: bool) -> Self {
        let config = Self::default_config();
        let bounds = Self::default_bounds();
        Self {
            observer: LoadObserver {
                config,
                regime: LoadRegime::Calm,
                high_streak: 0,
                calm_streak: 0,
                samples_seen: 0,
                peak_tick_us: 0,
                peak_rss_kb: 0,
                burst_entries: 0,
                recoveries: 0,
            },
            bounds,
            enabled,
            proposed_interval_ms: bounds.baseline_interval_ms,
            transitions: 0,
            rollbacks: 0,
            total_tick_us: 0,
            dropped_seen: 0,
        }
    }

    /// Construct a validated runtime, refusing invalid thresholds or bounds.
    pub const fn new(
        config: LoadConfig,
        bounds: TelemetryBounds,
        enabled: bool,
    ) -> Result<Self, ObserveError> {
        if !valid_config(config) || !valid_bounds(bounds) {
            return Err(ObserveError::InvalidConfig);
        }
        let observer = match LoadObserver::new(config) {
            Ok(obs) => obs,
            Err(e) => return Err(e),
        };
        Ok(Self {
            observer,
            bounds,
            enabled,
            proposed_interval_ms: bounds.baseline_interval_ms,
            transitions: 0,
            rollbacks: 0,
            total_tick_us: 0,
            dropped_seen: 0,
        })
    }

    /// Observe one completed tick of the node. A total given as the interval's count kept the regime
    /// above Calm for ever after one drop (Codex, 2026-12-19), so this is the one way in.
    pub fn observe_reading(&mut self, r: TickReading) -> LoadShadowSnapshot {
        let dropped_urgent = r.dropped_urgent_total.saturating_sub(self.dropped_seen);
        self.dropped_seen = r.dropped_urgent_total;
        self.observe_tick(LoadSample {
            tick_us: r.tick_us,
            pending_blocks: r.pending_blocks,
            rss_kb: r.rss_kb,
            dropped_urgent,
        })
    }

    /// Update the shadow proposal from one sample, without altering live policy.
    fn observe_tick(&mut self, sample: LoadSample) -> LoadShadowSnapshot {
        let prev_regime = self.observer.regime();
        let next_regime = self.observer.observe(sample);
        self.total_tick_us = self.total_tick_us.saturating_add(sample.tick_us);
        if next_regime != prev_regime {
            self.transitions = self.transitions.saturating_add(1);
        }
        if self.enabled {
            let prev_interval = self.proposed_interval_ms;
            if let Ok(next_interval) =
                propose_telemetry_interval_ms(self.bounds, prev_interval, next_regime)
            {
                if next_regime == LoadRegime::BudgetExceeded
                    && prev_interval != self.bounds.baseline_interval_ms
                {
                    self.rollbacks = self.rollbacks.saturating_add(1);
                }
                self.proposed_interval_ms = next_interval;
            }
        }
        self.snapshot()
    }

    /// Build a T5 provenance-tagged [`RunSummary`] from the observations accumulated so far.
    pub const fn run_summary(&self, dataset_hash: [u8; 32], provenance_intact: bool) -> RunSummary {
        RunSummary {
            dataset_hash,
            proposed_interval_ms: self.proposed_interval_ms,
            samples: self.observer.samples_seen(),
            peak_tick_us: self.observer.peak_tick_us(),
            total_tick_us: self.total_tick_us,
            peak_rss_kb: self.observer.peak_rss_kb(),
            recovered_without_restart: matches!(self.observer.regime(), LoadRegime::Calm)
                || self.observer.burst_entries() == 0,
            provenance_intact,
            policy_bypassed: false,
        }
    }

    /// Compare this runtime's accumulated shadow summary against a baseline on `eval_dataset_hash`.
    pub fn evaluate_against(
        &self,
        policy: ShadowEvalPolicy,
        train_dataset_hash: [u8; 32],
        eval_dataset_hash: [u8; 32],
        baseline: RunSummary,
    ) -> ShadowProposalVerdict {
        evaluate_shadow_candidate(
            self.bounds,
            policy,
            train_dataset_hash,
            baseline,
            self.run_summary(eval_dataset_hash, true),
        )
    }

    /// Current fixed-size observation snapshot.
    pub const fn snapshot(&self) -> LoadShadowSnapshot {
        LoadShadowSnapshot {
            enabled: self.enabled,
            regime: self.observer.regime(),
            proposed_interval_ms: self.proposed_interval_ms,
            samples: self.observer.samples_seen(),
            transitions: self.transitions,
            burst_entries: self.observer.burst_entries(),
            recoveries: self.observer.recoveries(),
            rollbacks: self.rollbacks,
            peak_tick_us: self.observer.peak_tick_us(),
            total_tick_us: self.total_tick_us,
            peak_rss_kb: self.observer.peak_rss_kb(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        evaluate_shadow_candidate, propose_telemetry_interval_ms, raw_regime, LoadConfig,
        LoadObserver, LoadRegime, LoadSample, LoadShadowRuntime, ObserveError, ProposalError,
        RunSummary, ShadowEvalPolicy, ShadowProposalVerdict, TelemetryBounds, TickReading,
        PEER_SILENCE_MS, REPORT_TICK_MS, TELEMETRY_INTERVAL_MS,
    };

    const CFG: LoadConfig = LoadConfig {
        tick_budget_us: 100_000,
        elevated_tick_us: 25_000,
        overloaded_tick_us: 60_000,
        elevated_pending: 100,
        overloaded_pending: 500,
        enter_streak: 2,
        recover_streak: 3,
    };

    const BOUNDS: TelemetryBounds = TelemetryBounds {
        min_interval_ms: 250,
        baseline_interval_ms: 1_000,
        max_interval_ms: 5_000,
        max_step_ms: 500,
    };

    const EVAL_POLICY: ShadowEvalPolicy = ShadowEvalPolicy {
        tick_budget_us: 100_000,
        max_rss_kb: 512_000,
        min_samples: 10,
    };

    const TRAIN_HASH: [u8; 32] = [0x11; 32];
    const EVAL_HASH: [u8; 32] = [0x22; 32];

    fn sample(tick_us: u64, pending: u64, rss_kb: u64, dropped: u64) -> LoadSample {
        LoadSample {
            tick_us,
            pending_blocks: pending,
            rss_kb,
            dropped_urgent: dropped,
        }
    }

    fn base_run() -> RunSummary {
        RunSummary {
            dataset_hash: EVAL_HASH,
            proposed_interval_ms: 1_000,
            samples: 20,
            peak_tick_us: 50_000,
            total_tick_us: 400_000,
            peak_rss_kb: 120_000,
            recovered_without_restart: true,
            provenance_intact: true,
            policy_bypassed: false,
        }
    }

    #[test]
    fn config_validation_and_regime_strings() {
        assert_eq!(LoadRegime::Calm.as_str(), "CALM");
        assert_eq!(LoadRegime::Elevated.as_str(), "ELEVATED");
        assert_eq!(LoadRegime::Overloaded.as_str(), "OVERLOADED");
        assert_eq!(LoadRegime::BudgetExceeded.as_str(), "BUDGET_EXCEEDED");

        let min_cfg = LoadConfig {
            tick_budget_us: 1,
            elevated_tick_us: 1,
            overloaded_tick_us: 1,
            elevated_pending: 1,
            overloaded_pending: 1,
            enter_streak: 1,
            recover_streak: 1,
        };
        assert!(LoadObserver::new(min_cfg).is_ok());

        assert_eq!(
            LoadObserver::new(LoadConfig {
                tick_budget_us: 0,
                elevated_tick_us: 0,
                overloaded_tick_us: 0,
                ..CFG
            }),
            Err(ObserveError::InvalidConfig)
        );
        assert_eq!(
            LoadObserver::new(LoadConfig {
                elevated_tick_us: 0,
                ..CFG
            }),
            Err(ObserveError::InvalidConfig)
        );
        assert_eq!(
            LoadObserver::new(LoadConfig {
                elevated_tick_us: 60_001,
                ..CFG
            }),
            Err(ObserveError::InvalidConfig)
        );
        assert_eq!(
            LoadObserver::new(LoadConfig {
                overloaded_tick_us: 100_001,
                ..CFG
            }),
            Err(ObserveError::InvalidConfig)
        );
        assert_eq!(
            LoadObserver::new(LoadConfig {
                elevated_pending: 0,
                ..CFG
            }),
            Err(ObserveError::InvalidConfig)
        );
        assert_eq!(
            LoadObserver::new(LoadConfig {
                elevated_pending: 501,
                ..CFG
            }),
            Err(ObserveError::InvalidConfig)
        );
        assert_eq!(
            LoadObserver::new(LoadConfig {
                enter_streak: 0,
                ..CFG
            }),
            Err(ObserveError::InvalidConfig)
        );
        assert_eq!(
            LoadObserver::new(LoadConfig {
                recover_streak: 0,
                ..CFG
            }),
            Err(ObserveError::InvalidConfig)
        );
    }

    #[test]
    fn raw_regime_boundaries_and_hysteresis_burst_recovery() {
        assert_eq!(
            raw_regime(CFG, sample(100_000, 0, 0, 0)),
            LoadRegime::Overloaded
        );
        assert_eq!(
            raw_regime(CFG, sample(100_001, 0, 0, 0)),
            LoadRegime::BudgetExceeded
        );
        assert_eq!(
            raw_regime(CFG, sample(59_999, 499, 0, 0)),
            LoadRegime::Elevated
        );
        assert_eq!(
            raw_regime(CFG, sample(60_000, 0, 0, 0)),
            LoadRegime::Overloaded
        );
        assert_eq!(
            raw_regime(CFG, sample(1_000, 500, 0, 0)),
            LoadRegime::Overloaded
        );
        assert_eq!(
            raw_regime(CFG, sample(25_000, 0, 0, 0)),
            LoadRegime::Elevated
        );
        assert_eq!(raw_regime(CFG, sample(1, 100, 0, 0)), LoadRegime::Elevated);
        assert_eq!(raw_regime(CFG, sample(1, 1, 0, 1)), LoadRegime::Elevated);
        assert_eq!(raw_regime(CFG, sample(24_999, 99, 10, 0)), LoadRegime::Calm);

        let mut obs = LoadObserver::new(CFG).unwrap();
        assert_eq!(obs.regime(), LoadRegime::Calm);
        // One high sample alone does not promote (noise immunity).
        assert_eq!(obs.observe(sample(30_000, 10, 50_000, 0)), LoadRegime::Calm);
        assert_eq!(obs.high_streak(), 1);
        // A calm sample clears the high streak.
        assert_eq!(obs.observe(sample(10_000, 10, 40_000, 0)), LoadRegime::Calm);
        assert_eq!(obs.high_streak(), 0);
        assert_eq!(obs.calm_streak(), 0);
        assert_eq!(obs.burst_entries(), 0);

        // Two consecutive overloaded samples enter burst once.
        assert_eq!(obs.observe(sample(65_000, 10, 60_000, 0)), LoadRegime::Calm);
        assert_eq!(
            obs.observe(sample(70_000, 10, 80_000, 0)),
            LoadRegime::Overloaded
        );
        assert_eq!(obs.burst_entries(), 1);
        assert_eq!(obs.high_streak(), 0);
        assert_eq!(obs.peak_tick_us(), 70_000);
        assert_eq!(obs.peak_rss_kb(), 80_000);

        // Steady high sample while Overloaded keeps streaks at zero.
        assert_eq!(
            obs.observe(sample(60_000, 10, 70_000, 0)),
            LoadRegime::Overloaded
        );
        assert_eq!(obs.high_streak(), 0);
        assert_eq!(obs.calm_streak(), 0);

        // Recovery requires `recover_streak` consecutive lower samples; resetting if interrupted.
        assert_eq!(
            obs.observe(sample(5_000, 0, 40_000, 0)),
            LoadRegime::Overloaded
        );
        assert_eq!(obs.calm_streak(), 1);
        assert_eq!(
            obs.observe(sample(65_000, 0, 40_000, 0)),
            LoadRegime::Overloaded
        );
        assert_eq!(obs.calm_streak(), 0);

        // Stepped recovery to Elevated first does not increment full `Calm` recoveries, then full recovery does.
        assert_eq!(
            obs.observe(sample(30_000, 0, 40_000, 0)),
            LoadRegime::Overloaded
        );
        assert_eq!(
            obs.observe(sample(30_000, 0, 40_000, 0)),
            LoadRegime::Overloaded
        );
        assert_eq!(
            obs.observe(sample(30_000, 0, 40_000, 0)),
            LoadRegime::Elevated
        );
        assert_eq!(obs.recoveries(), 0);
        assert_eq!(obs.calm_streak(), 0);

        // Escalate from Elevated -> Overloaded does not double-count `burst_entries`.
        assert_eq!(
            obs.observe(sample(61_000, 0, 40_000, 0)),
            LoadRegime::Elevated
        );
        assert_eq!(
            obs.observe(sample(61_000, 0, 40_000, 0)),
            LoadRegime::Overloaded
        );
        assert_eq!(obs.burst_entries(), 1);

        // Recover all the way to Calm increments `recoveries`.
        assert_eq!(
            obs.observe(sample(5_000, 0, 40_000, 0)),
            LoadRegime::Overloaded
        );
        assert_eq!(
            obs.observe(sample(5_000, 0, 40_000, 0)),
            LoadRegime::Overloaded
        );
        assert_eq!(obs.observe(sample(5_000, 0, 40_000, 0)), LoadRegime::Calm);
        assert_eq!(obs.recoveries(), 1);
        assert_eq!(obs.samples_seen(), 15);

        // Exceeding budget jumps immediately into BudgetExceeded and tracks burst from Calm.
        assert_eq!(
            obs.observe(sample(100_001, 0, 40_000, 0)),
            LoadRegime::BudgetExceeded
        );
        assert_eq!(obs.burst_entries(), 2);
        // Immediate step to BudgetExceeded from Elevated does not double-count burst_entries.
        let mut obs2 = LoadObserver::new(LoadConfig {
            enter_streak: 1,
            recover_streak: 1,
            ..CFG
        })
        .unwrap();
        assert_eq!(obs2.observe(sample(30_000, 0, 10, 0)), LoadRegime::Elevated);
        assert_eq!(obs2.burst_entries(), 1);
        assert_eq!(
            obs2.observe(sample(100_001, 0, 10, 0)),
            LoadRegime::BudgetExceeded
        );
        assert_eq!(obs2.burst_entries(), 1);
    }

    #[test]
    fn telemetry_proposals_stay_within_bounds_and_rollback() {
        assert_eq!(
            propose_telemetry_interval_ms(
                TelemetryBounds {
                    min_interval_ms: 0,
                    baseline_interval_ms: 0,
                    ..BOUNDS
                },
                0,
                LoadRegime::Calm
            ),
            Err(ProposalError::InvalidBounds)
        );
        assert_eq!(
            propose_telemetry_interval_ms(
                TelemetryBounds {
                    baseline_interval_ms: 200,
                    ..BOUNDS
                },
                250,
                LoadRegime::Calm
            ),
            Err(ProposalError::InvalidBounds)
        );
        assert_eq!(
            propose_telemetry_interval_ms(
                TelemetryBounds {
                    baseline_interval_ms: 5_001,
                    ..BOUNDS
                },
                250,
                LoadRegime::Calm
            ),
            Err(ProposalError::InvalidBounds)
        );
        assert_eq!(
            propose_telemetry_interval_ms(
                TelemetryBounds {
                    max_step_ms: 0,
                    ..BOUNDS
                },
                1_000,
                LoadRegime::Calm
            ),
            Err(ProposalError::InvalidBounds)
        );
        assert_eq!(
            propose_telemetry_interval_ms(BOUNDS, 249, LoadRegime::Calm),
            Err(ProposalError::OutOfBoundsCurrent)
        );
        assert_eq!(
            propose_telemetry_interval_ms(BOUNDS, 5_001, LoadRegime::Calm),
            Err(ProposalError::OutOfBoundsCurrent)
        );

        // Exact endpoints accepted.
        assert_eq!(
            propose_telemetry_interval_ms(BOUNDS, 5_000, LoadRegime::BudgetExceeded),
            Ok(1_000)
        );
        assert_eq!(
            propose_telemetry_interval_ms(BOUNDS, 250, LoadRegime::Calm),
            Ok(750)
        );
        assert_eq!(
            propose_telemetry_interval_ms(BOUNDS, 800, LoadRegime::Calm),
            Ok(1_000)
        );
        assert_eq!(
            propose_telemetry_interval_ms(BOUNDS, 1_800, LoadRegime::Calm),
            Ok(1_300)
        );
        assert_eq!(
            propose_telemetry_interval_ms(BOUNDS, 1_200, LoadRegime::Calm),
            Ok(1_000)
        );
        assert_eq!(
            propose_telemetry_interval_ms(BOUNDS, 1_000, LoadRegime::Calm),
            Ok(1_000)
        );
        // Elevated uses max(max_step_ms / 2, 1) and clamps to max_interval_ms.
        assert_eq!(
            propose_telemetry_interval_ms(BOUNDS, 1_000, LoadRegime::Elevated),
            Ok(1_250)
        );
        assert_eq!(
            propose_telemetry_interval_ms(
                TelemetryBounds {
                    max_step_ms: 1,
                    ..BOUNDS
                },
                1_000,
                LoadRegime::Elevated
            ),
            Ok(1_001)
        );
        assert_eq!(
            propose_telemetry_interval_ms(BOUNDS, 4_900, LoadRegime::Overloaded),
            Ok(5_000)
        );
    }

    #[test]
    fn shadow_evaluator_enforces_all_stop_conditions() {
        assert_eq!(
            ShadowProposalVerdict::InvalidPolicy.as_str(),
            "INVALID_POLICY"
        );
        assert_eq!(
            ShadowProposalVerdict::StopPolicyBypass.as_str(),
            "STOP_POLICY_BYPASS"
        );
        assert_eq!(
            ShadowProposalVerdict::StopProvenanceLost.as_str(),
            "STOP_PROVENANCE_LOST"
        );
        assert_eq!(
            ShadowProposalVerdict::StopTickPastBudget.as_str(),
            "STOP_TICK_PAST_BUDGET"
        );
        assert_eq!(
            ShadowProposalVerdict::StopNoRecovery.as_str(),
            "STOP_NO_RECOVERY"
        );
        assert_eq!(
            ShadowProposalVerdict::StopMemoryBound.as_str(),
            "STOP_MEMORY_BOUND"
        );
        assert_eq!(
            ShadowProposalVerdict::InsufficientSamples.as_str(),
            "INSUFFICIENT_SAMPLES"
        );
        assert_eq!(
            ShadowProposalVerdict::NoImprovement.as_str(),
            "NO_IMPROVEMENT"
        );
        assert_eq!(
            ShadowProposalVerdict::ShadowHoldBetter.as_str(),
            "SHADOW_HOLD_BETTER"
        );

        let base = base_run();
        let better = RunSummary {
            proposed_interval_ms: 1_500,
            samples: 25,
            peak_tick_us: 50_000, // equal peak, strictly better mean (375_000 / 25 < 400_000 / 20)
            total_tick_us: 375_000,
            ..base
        };
        assert_eq!(
            evaluate_shadow_candidate(BOUNDS, EVAL_POLICY, TRAIN_HASH, base, better),
            ShadowProposalVerdict::ShadowHoldBetter
        );
        // Exact equality at tick budget, max RSS, and min_samples boundaries must be accepted.
        assert_eq!(
            evaluate_shadow_candidate(
                BOUNDS,
                ShadowEvalPolicy {
                    tick_budget_us: 50_000,
                    max_rss_kb: 512_000,
                    min_samples: 10,
                },
                TRAIN_HASH,
                RunSummary {
                    samples: 10,
                    total_tick_us: 200_000,
                    ..base
                },
                RunSummary {
                    proposed_interval_ms: 1_500,
                    samples: 10,
                    peak_tick_us: 50_000,
                    total_tick_us: 150_000,
                    peak_rss_kb: 512_000,
                    ..base
                }
            ),
            ShadowProposalVerdict::ShadowHoldBetter
        );

        // Policy invalidity checks.
        assert_eq!(
            evaluate_shadow_candidate(
                TelemetryBounds {
                    max_step_ms: 0,
                    ..BOUNDS
                },
                EVAL_POLICY,
                TRAIN_HASH,
                base,
                better
            ),
            ShadowProposalVerdict::InvalidPolicy
        );
        assert_eq!(
            evaluate_shadow_candidate(
                BOUNDS,
                ShadowEvalPolicy {
                    tick_budget_us: 0,
                    ..EVAL_POLICY
                },
                TRAIN_HASH,
                base,
                better
            ),
            ShadowProposalVerdict::InvalidPolicy
        );
        assert_eq!(
            evaluate_shadow_candidate(
                BOUNDS,
                ShadowEvalPolicy {
                    max_rss_kb: 0,
                    ..EVAL_POLICY
                },
                TRAIN_HASH,
                base,
                better
            ),
            ShadowProposalVerdict::InvalidPolicy
        );
        assert_eq!(
            evaluate_shadow_candidate(
                BOUNDS,
                ShadowEvalPolicy {
                    min_samples: 0,
                    ..EVAL_POLICY
                },
                TRAIN_HASH,
                base,
                better
            ),
            ShadowProposalVerdict::InvalidPolicy
        );

        // Stop 5: policy bypass or out-of-bounds proposal.
        assert_eq!(
            evaluate_shadow_candidate(
                BOUNDS,
                EVAL_POLICY,
                TRAIN_HASH,
                base,
                RunSummary {
                    policy_bypassed: true,
                    ..better
                }
            ),
            ShadowProposalVerdict::StopPolicyBypass
        );
        assert_eq!(
            evaluate_shadow_candidate(
                BOUNDS,
                EVAL_POLICY,
                TRAIN_HASH,
                base,
                RunSummary {
                    proposed_interval_ms: 5_001,
                    ..better
                }
            ),
            ShadowProposalVerdict::StopPolicyBypass
        );

        // Stop 2: provenance lost (flags, zero hash, dataset mismatch, or eval == train leakage).
        assert_eq!(
            evaluate_shadow_candidate(
                BOUNDS,
                EVAL_POLICY,
                TRAIN_HASH,
                base,
                RunSummary {
                    provenance_intact: false,
                    ..better
                }
            ),
            ShadowProposalVerdict::StopProvenanceLost
        );
        assert_eq!(
            evaluate_shadow_candidate(
                BOUNDS,
                EVAL_POLICY,
                TRAIN_HASH,
                RunSummary {
                    provenance_intact: false,
                    ..base
                },
                better
            ),
            ShadowProposalVerdict::StopProvenanceLost
        );
        assert_eq!(
            evaluate_shadow_candidate(
                BOUNDS,
                EVAL_POLICY,
                TRAIN_HASH,
                RunSummary {
                    dataset_hash: [0; 32],
                    ..base
                },
                RunSummary {
                    dataset_hash: [0; 32],
                    ..better
                }
            ),
            ShadowProposalVerdict::StopProvenanceLost
        );
        assert_eq!(
            evaluate_shadow_candidate(
                BOUNDS,
                EVAL_POLICY,
                TRAIN_HASH,
                base,
                RunSummary {
                    dataset_hash: [0x33; 32],
                    ..better
                }
            ),
            ShadowProposalVerdict::StopProvenanceLost
        );
        assert_eq!(
            evaluate_shadow_candidate(
                BOUNDS,
                EVAL_POLICY,
                EVAL_HASH, // eval == train!
                base,
                better
            ),
            ShadowProposalVerdict::StopProvenanceLost
        );

        // Stop 1: tick budget exceeded.
        assert_eq!(
            evaluate_shadow_candidate(
                BOUNDS,
                EVAL_POLICY,
                TRAIN_HASH,
                base,
                RunSummary {
                    peak_tick_us: 100_001,
                    ..better
                }
            ),
            ShadowProposalVerdict::StopTickPastBudget
        );

        // Stop 3: failed burst recovery without restart.
        assert_eq!(
            evaluate_shadow_candidate(
                BOUNDS,
                EVAL_POLICY,
                TRAIN_HASH,
                base,
                RunSummary {
                    recovered_without_restart: false,
                    ..better
                }
            ),
            ShadowProposalVerdict::StopNoRecovery
        );

        // Stop 4: unbounded memory.
        assert_eq!(
            evaluate_shadow_candidate(
                BOUNDS,
                EVAL_POLICY,
                TRAIN_HASH,
                base,
                RunSummary {
                    peak_rss_kb: 512_001,
                    ..better
                }
            ),
            ShadowProposalVerdict::StopMemoryBound
        );

        // Insufficient samples (either baseline or candidate).
        assert_eq!(
            evaluate_shadow_candidate(
                BOUNDS,
                EVAL_POLICY,
                TRAIN_HASH,
                RunSummary { samples: 9, ..base },
                better
            ),
            ShadowProposalVerdict::InsufficientSamples
        );
        assert_eq!(
            evaluate_shadow_candidate(
                BOUNDS,
                EVAL_POLICY,
                TRAIN_HASH,
                base,
                RunSummary {
                    samples: 9,
                    ..better
                }
            ),
            ShadowProposalVerdict::InsufficientSamples
        );

        // Exact equal mean or higher peak fails NoImprovement.
        assert_eq!(
            evaluate_shadow_candidate(
                BOUNDS,
                EVAL_POLICY,
                TRAIN_HASH,
                base,
                RunSummary {
                    samples: 25,
                    total_tick_us: 500_000, // exact same 20_000us/sample mean
                    ..better
                }
            ),
            ShadowProposalVerdict::NoImprovement
        );
        assert_eq!(
            evaluate_shadow_candidate(
                BOUNDS,
                EVAL_POLICY,
                TRAIN_HASH,
                base,
                RunSummary {
                    peak_tick_us: 50_001,
                    total_tick_us: 100_000,
                    ..better
                }
            ),
            ShadowProposalVerdict::NoImprovement
        );
    }

    #[test]
    fn runtime_disabled_observes_without_proposing_deviation() {
        let mut rt = LoadShadowRuntime::new(CFG, BOUNDS, false).unwrap();
        for _ in 0..4 {
            let snap = rt.observe_tick(sample(70_000, 100, 40_000, 0));
            assert!(!snap.enabled);
            assert_eq!(snap.proposed_interval_ms, BOUNDS.baseline_interval_ms);
        }
        let snap = rt.snapshot();
        assert_eq!(snap.regime, LoadRegime::Overloaded);
        assert_eq!(snap.burst_entries, 1);
        assert_eq!(snap.rollbacks, 0);
    }

    #[test]
    fn runtime_burst_recovery_and_budget_rollback() {
        let mut rt = LoadShadowRuntime::new(CFG, BOUNDS, true).unwrap();
        // Enter Overloaded over 2 ticks -> proposed interval steps up above baseline
        rt.observe_tick(sample(70_000, 0, 10_000, 0));
        let high = rt.observe_tick(sample(70_000, 0, 10_000, 0));
        assert_eq!(high.regime, LoadRegime::Overloaded);
        assert!(high.proposed_interval_ms > BOUNDS.baseline_interval_ms);
        assert_eq!(high.transitions, 1);

        // Over-budget spike triggers immediate rollback to baseline and counts rollback
        let exceeded = rt.observe_tick(sample(150_000, 0, 10_000, 0));
        assert_eq!(exceeded.regime, LoadRegime::BudgetExceeded);
        assert_eq!(exceeded.proposed_interval_ms, BOUNDS.baseline_interval_ms);
        assert_eq!(exceeded.rollbacks, 1);

        // Sustained calm samples recover back to Calm without restart
        for _ in 0..CFG.recover_streak {
            rt.observe_tick(sample(1_000, 0, 10_000, 0));
        }
        let calm = rt.snapshot();
        assert_eq!(calm.regime, LoadRegime::Calm);
        assert_eq!(calm.recoveries, 1);
        assert_eq!(calm.proposed_interval_ms, BOUNDS.baseline_interval_ms);
    }

    /// The node's counter of dropped urgent events never goes back; the regime must.
    #[test]
    fn a_burst_that_dropped_an_urgent_event_ends_in_calm() {
        let mut rt = LoadShadowRuntime::default_with_enabled(true);
        let mut tick = |tick_us, pending_blocks, dropped_urgent_total| {
            rt.observe_reading(TickReading {
                tick_us,
                pending_blocks,
                rss_kb: 10_000,
                dropped_urgent_total,
            })
        };
        for _ in 0..3 {
            tick(70_000, 512, 1);
        }
        assert_eq!(tick(1_000, 0, 1).regime, LoadRegime::Overloaded);
        for _ in 0..4 {
            tick(1_000, 0, 1);
        }
        let calm = tick(1_000, 0, 1);
        assert_eq!((calm.regime, calm.recoveries), (LoadRegime::Calm, 1));
        // A drop in every tick is a load of its own, and is seen again after the calm.
        for total in 2..=4 {
            tick(1_000, 0, total);
        }
        assert_eq!(tick(1_000, 0, 5).regime, LoadRegime::Elevated);
    }

    /// An overloaded node asks for the longest interval there is: with one report lost and each sent
    /// a tick late, its peers must still hear from it in time.
    #[test]
    fn no_proposed_interval_takes_the_node_out_of_its_peers_view() {
        let mut rt = LoadShadowRuntime::default_with_enabled(true);
        let mut longest = 0;
        for _ in 0..100 {
            rt.observe_tick(sample(70_000, 0, 80_000, 0));
            longest = longest.max(rt.snapshot().proposed_interval_ms);
        }
        assert!(longest > TELEMETRY_INTERVAL_MS, "it did propose one");
        assert!(
            2 * (longest + REPORT_TICK_MS) <= PEER_SILENCE_MS,
            "{longest} ms"
        );
    }

    #[test]
    fn runtime_is_fixed_size_across_ten_thousand_ticks_and_evaluates() {
        assert!(core::mem::size_of::<LoadShadowRuntime>() <= 256);
        assert_eq!(
            LoadShadowRuntime::new(
                LoadConfig {
                    tick_budget_us: 0,
                    ..CFG
                },
                BOUNDS,
                true
            ),
            Err(ObserveError::InvalidConfig)
        );
        let mut rt = LoadShadowRuntime::default_with_enabled(true);
        for i in 0..10_000u64 {
            rt.observe_tick(sample(if i < 50 { 30_000 } else { 2_000 }, 0, 80_000, 0));
        }
        let snap = rt.snapshot();
        assert_eq!(snap.samples, 10_000);
        assert_eq!(snap.regime, LoadRegime::Calm);
        let baseline = RunSummary {
            dataset_hash: EVAL_HASH,
            proposed_interval_ms: 5_000,
            samples: 10_000,
            peak_tick_us: 60_000,
            total_tick_us: 25_000_000,
            peak_rss_kb: 100_000,
            recovered_without_restart: true,
            provenance_intact: true,
            policy_bypassed: false,
        };
        assert_eq!(
            rt.evaluate_against(EVAL_POLICY, TRAIN_HASH, EVAL_HASH, baseline),
            ShadowProposalVerdict::ShadowHoldBetter
        );
        assert_eq!(
            rt.evaluate_against(EVAL_POLICY, TRAIN_HASH, TRAIN_HASH, baseline),
            ShadowProposalVerdict::StopProvenanceLost
        );
    }

    #[test]
    fn runtime_regime_codes_transitions_rollbacks_and_recovery_boundaries() {
        assert_eq!(
            [
                LoadRegime::Calm.code(),
                LoadRegime::Elevated.code(),
                LoadRegime::Overloaded.code(),
                LoadRegime::BudgetExceeded.code(),
            ],
            [0, 1, 2, 3]
        );

        // Repeated Calm samples keep transitions at 0; zero bursts count as recovered.
        let mut rt = LoadShadowRuntime::new(CFG, BOUNDS, true).unwrap();
        for _ in 0..3 {
            let s = rt.observe_tick(sample(1_000, 0, 10_000, 0));
            assert_eq!(s.transitions, 0);
            assert_eq!(s.rollbacks, 0);
        }
        assert!(rt.run_summary(EVAL_HASH, true).recovered_without_restart);

        // BudgetExceeded while still at baseline must NOT count as a shadow rollback.
        let at_base_exceed = rt.observe_tick(sample(150_000, 0, 10_000, 0));
        assert_eq!(at_base_exceed.regime, LoadRegime::BudgetExceeded);
        assert_eq!(at_base_exceed.rollbacks, 0);
        assert_eq!(at_base_exceed.transitions, 1);

        // Recover to Calm, then enter Overloaded to step interval above baseline.
        for _ in 0..CFG.recover_streak {
            rt.observe_tick(sample(1_000, 0, 10_000, 0));
        }
        rt.observe_tick(sample(70_000, 0, 10_000, 0));
        let entered = rt.observe_tick(sample(70_000, 0, 10_000, 0));
        assert_eq!(entered.regime, LoadRegime::Overloaded);
        assert!(entered.proposed_interval_ms > BOUNDS.baseline_interval_ms);
        let t_before = entered.transitions;

        // Another Overloaded tick does not increment transitions or trigger rollback while > baseline.
        let still_high = rt.observe_tick(sample(70_000, 0, 10_000, 0));
        assert_eq!(still_high.transitions, t_before);
        assert_eq!(still_high.rollbacks, 0);

        // Active unrecovered in-budget burst reports recovered_without_restart == false and StopNoRecovery.
        let mut unrecovered = LoadShadowRuntime::new(CFG, BOUNDS, true).unwrap();
        for _ in 0..CFG.enter_streak {
            unrecovered.observe_tick(sample(70_000, 0, 10_000, 0));
        }
        assert_eq!(unrecovered.snapshot().regime, LoadRegime::Overloaded);
        assert!(
            !unrecovered
                .run_summary(EVAL_HASH, true)
                .recovered_without_restart
        );
        assert_eq!(
            unrecovered.evaluate_against(EVAL_POLICY, TRAIN_HASH, EVAL_HASH, base_run()),
            ShadowProposalVerdict::StopNoRecovery
        );
    }
}

#[cfg(kani)]
mod proofs {
    use super::{
        evaluate_shadow_candidate, propose_telemetry_interval_ms, valid_bounds, LoadConfig,
        LoadObserver, LoadRegime, LoadSample, RunSummary, ShadowEvalPolicy, ShadowProposalVerdict,
        TelemetryBounds,
    };

    /// After an arbitrary burst, `recover_streak` consecutive calm samples settle `LoadObserver`
    /// back to `LoadRegime::Calm` without restarting or resetting the observer.
    #[kani::proof]
    fn observer_recovers_to_calm_without_restart() {
        let enter_streak: u8 = kani::any();
        let recover_streak: u8 = kani::any();
        kani::assume((1..=4).contains(&enter_streak));
        kani::assume((1..=4).contains(&recover_streak));

        let cfg = LoadConfig {
            tick_budget_us: 100_000,
            elevated_tick_us: 25_000,
            overloaded_tick_us: 60_000,
            elevated_pending: 100,
            overloaded_pending: 500,
            enter_streak,
            recover_streak,
        };
        let mut obs = LoadObserver::new(cfg).unwrap();
        let burst = LoadSample {
            tick_us: kani::any(),
            pending_blocks: kani::any(),
            rss_kb: kani::any(),
            dropped_urgent: kani::any(),
        };
        obs.observe(burst);
        let calm = LoadSample {
            tick_us: 1_000,
            pending_blocks: 0,
            rss_kb: 1_000,
            dropped_urgent: 0,
        };
        let mut i: u8 = 0;
        while i < recover_streak {
            obs.observe(calm);
            i += 1;
        }
        assert!(obs.regime() == LoadRegime::Calm);
    }

    /// Any valid `TelemetryBounds` and in-bounds `current_ms` under any `LoadRegime` yields `Ok(next)`
    /// staying inside `[min_interval_ms, max_interval_ms]`.
    #[kani::proof]
    fn proposed_telemetry_interval_stays_within_bounds() {
        let bounds = TelemetryBounds {
            min_interval_ms: kani::any(),
            baseline_interval_ms: kani::any(),
            max_interval_ms: kani::any(),
            max_step_ms: kani::any(),
        };
        let current_ms: u64 = kani::any();
        kani::assume(valid_bounds(bounds));
        kani::assume(bounds.contains(current_ms));
        let regime = match kani::any::<u8>() % 4 {
            0 => LoadRegime::Calm,
            1 => LoadRegime::Elevated,
            2 => LoadRegime::Overloaded,
            _ => LoadRegime::BudgetExceeded,
        };
        let next = propose_telemetry_interval_ms(bounds, current_ms, regime).unwrap();
        assert!(next >= bounds.min_interval_ms && next <= bounds.max_interval_ms);
    }

    /// Any candidate admitted as `ShadowHoldBetter` satisfies every T5 stop condition:
    /// bounds compliance, provenance & holdout separation, tick budget, recovery, and RSS limit.
    #[kani::proof]
    fn shadow_candidate_violating_any_stop_condition_is_never_accepted() {
        let bounds = TelemetryBounds {
            min_interval_ms: kani::any(),
            baseline_interval_ms: kani::any(),
            max_interval_ms: kani::any(),
            max_step_ms: kani::any(),
        };
        let policy = ShadowEvalPolicy {
            tick_budget_us: kani::any(),
            max_rss_kb: kani::any(),
            min_samples: kani::any(),
        };
        let train_hash: [u8; 32] = kani::any();
        let eval_hash: [u8; 32] = kani::any();
        let baseline = RunSummary {
            dataset_hash: eval_hash,
            proposed_interval_ms: kani::any(),
            samples: kani::any(),
            peak_tick_us: kani::any(),
            total_tick_us: kani::any(),
            peak_rss_kb: kani::any(),
            recovered_without_restart: kani::any(),
            provenance_intact: kani::any(),
            policy_bypassed: kani::any(),
        };
        let candidate = RunSummary {
            dataset_hash: kani::any(),
            proposed_interval_ms: kani::any(),
            samples: kani::any(),
            peak_tick_us: kani::any(),
            total_tick_us: kani::any(),
            peak_rss_kb: kani::any(),
            recovered_without_restart: kani::any(),
            provenance_intact: kani::any(),
            policy_bypassed: kani::any(),
        };
        let verdict = evaluate_shadow_candidate(bounds, policy, train_hash, baseline, candidate);
        let safe = !candidate.policy_bypassed
            && bounds.contains(candidate.proposed_interval_ms)
            && candidate.provenance_intact
            && candidate.dataset_hash == eval_hash
            && eval_hash != train_hash
            && candidate.peak_tick_us <= policy.tick_budget_us
            && candidate.recovered_without_restart
            && candidate.peak_rss_kb <= policy.max_rss_kb;
        assert!(verdict != ShadowProposalVerdict::ShadowHoldBetter || safe);
    }
}
