//! Bounded mass-expiry settlement pacer (`NC-TICK-SETTLES`, obligation d1ec9f31).
//!
//! When thousands of enforced claims expire on the same tick in a full block table, reconciling
//! every target's kernel map entry in a single pass can blow the S7 tick budget. `SettlePacer`
//! stages deduplicated targets in deterministic FIFO order and drains at most `budget` items per
//! tick, while letting urgent immediate settles mark targets already handled so stale work is
//! skipped lazily without blocking urgent lifts.

use std::collections::{HashSet, VecDeque};
use std::hash::Hash;

/// Bounded FIFO work queue with O(1) deduplication and lazy settle cancellation.
#[derive(Debug, Clone)]
pub struct SettlePacer<T> {
    queue: VecDeque<T>,
    queued: HashSet<T>,
    high_water: usize,
}

impl<T: Eq + Hash + Clone> Default for SettlePacer<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T: Eq + Hash + Clone> SettlePacer<T> {
    pub fn new() -> Self {
        Self {
            queue: VecDeque::new(),
            queued: HashSet::new(),
            high_water: 0,
        }
    }

    /// Enqueue `item` if not already waiting; returns `true` when newly added.
    pub fn enqueue(&mut self, item: T) -> bool {
        if self.queued.insert(item.clone()) {
            self.queue.push_back(item);
            self.high_water = self.high_water.max(self.queued.len());
            true
        } else {
            false
        }
    }

    /// Enqueue all `items` in sorted, deduplicated deterministic order.
    pub fn enqueue_sorted(&mut self, mut items: Vec<T>)
    where
        T: Ord,
    {
        items.sort();
        items.dedup();
        for item in items {
            self.enqueue(item);
        }
    }

    /// Mark `item` already settled urgently outside the pacer so it will be skipped lazily when
    /// popped and does not consume future tick budget.
    pub fn mark_settled(&mut self, item: &T) -> bool {
        self.queued.remove(item)
    }

    /// Whether `item` still waits here to be settled.
    pub fn holds(&self, item: &T) -> bool {
        self.queued.contains(item)
    }

    /// Drain up to `budget` live (still-queued) targets in FIFO order.
    pub fn drain_budget(&mut self, budget: usize) -> Vec<T> {
        if budget == 0 {
            return Vec::new();
        }
        let mut out = Vec::with_capacity(budget.min(self.queued.len()));
        while out.len() < budget {
            let Some(item) = self.queue.pop_front() else {
                break;
            };
            if self.queued.remove(&item) {
                out.push(item);
            }
        }
        if self.queued.is_empty() {
            self.queue.clear();
        }
        out
    }

    /// Number of distinct live targets currently waiting in the pacer.
    pub fn len(&self) -> usize {
        self.queued.len()
    }

    pub fn is_empty(&self) -> bool {
        self.queued.is_empty()
    }

    /// Peak live backlog observed over this pacer's lifetime.
    pub fn high_water(&self) -> usize {
        self.high_water
    }
}

#[cfg(test)]
mod tests {
    use super::SettlePacer;

    #[test]
    fn enqueue_deduplicates_and_tracks_high_water() {
        let mut p = SettlePacer::new();
        assert!(p.is_empty());
        assert!(p.enqueue(10u32));
        assert!(!p.enqueue(10u32));
        p.enqueue_sorted(vec![30, 10, 20, 30]);
        assert_eq!(p.len(), 3);
        assert_eq!(p.high_water(), 3);
        assert_eq!(p.drain_budget(10), vec![10, 20, 30]);
        assert!(p.is_empty());
        assert_eq!(p.high_water(), 3);
    }

    #[test]
    fn spreads_sixty_five_thousand_targets_across_exact_budget_slices() {
        let mut p = SettlePacer::new();
        let all: Vec<u32> = (0..65_536u32).collect();
        p.enqueue_sorted(all.clone());
        assert_eq!(p.len(), 65_536);
        let mut drained = Vec::new();
        let mut ticks = 0usize;
        while !p.is_empty() {
            let batch = p.drain_budget(4_096);
            assert!(batch.len() <= 4_096);
            drained.extend(batch);
            ticks += 1;
        }
        assert_eq!(ticks, 16);
        assert_eq!(drained, all);
        assert_eq!(p.len(), 0);
    }

    #[test]
    fn mark_settled_skips_urgently_handled_items_without_wasting_budget() {
        let mut p = SettlePacer::new();
        p.enqueue_sorted(vec![1u32, 2, 3, 4, 5]);
        assert!(p.holds(&2));
        assert!(p.mark_settled(&2));
        assert!(!p.holds(&2) && p.holds(&3));
        assert!(p.mark_settled(&4));
        assert!(!p.mark_settled(&2));
        assert_eq!(p.len(), 3);
        // Budget 2 must still return 2 live targets (1 and 3), not waste slots on 2 and 4.
        assert_eq!(p.drain_budget(2), vec![1, 3]);
        assert_eq!(p.len(), 1);
        assert_eq!(p.drain_budget(2), vec![5]);
        assert!(p.is_empty());
    }

    #[test]
    fn zero_budget_returns_empty_and_keeps_queue_intact() {
        let mut p = SettlePacer::new();
        p.enqueue(7u32);
        assert!(p.drain_budget(0).is_empty());
        assert_eq!(p.len(), 1);
        assert_eq!(p.drain_budget(1), vec![7]);
    }
}
