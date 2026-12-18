// Copyright © 2026 Contributors to the Cloud Hypervisor project
//
// SPDX-License-Identifier: Apache-2.0
//

use std::time::{Duration, Instant};

use log::warn;
use serde::{Deserialize, Serialize};

use crate::TokenBucket;

/// Runtime state of a [`crate::RateLimiter`] that must survive snapshot and migration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RateLimiterState {
    pub(crate) bandwidth: Option<TokenBucketState>,
    pub(crate) ops: Option<TokenBucketState>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct TokenBucketState {
    one_time_burst: u64,
    budget: u64,
    elapsed_ns: u64,
    sustained: Option<(i128, u128)>,
    peak: Option<(i128, u128)>,
    credit: Option<(i128, u128)>,
    starved_ns: Option<u64>,
}
impl TokenBucket {
    pub(crate) fn save_state(&self) -> TokenBucketState {
        let elapsed_ns = self.last_update.elapsed().as_nanos();
        let burst = self.burst.as_deref();
        TokenBucketState {
            one_time_burst: self.one_time_burst,
            budget: self.budget,
            elapsed_ns: elapsed_ns.min(u128::from(u64::MAX)) as u64,
            sustained: burst.map(|b| (b.sustained.level, b.sustained.remainder)),
            peak: burst.map(|b| (b.peak.level, b.peak.remainder)),
            credit: burst.and_then(|b| b.credit.as_ref().map(|c| (c.level, c.remainder))),
            starved_ns: burst.and_then(|b| b.starved_ns),
        }
    }

    pub(crate) fn restore_state(&mut self, state: &TokenBucketState) {
        match (self.burst.as_deref_mut(), state.sustained, state.peak) {
            (Some(burst), Some(sustained), Some(peak))
                if burst.credit.is_some() == state.credit.is_some() =>
            {
                (burst.sustained.level, burst.sustained.remainder) = sustained;
                (burst.peak.level, burst.peak.remainder) = peak;
                if let (Some(credit), Some(saved)) = (burst.credit.as_mut(), state.credit) {
                    (credit.level, credit.remainder) = saved;
                }
                burst.starved_ns = state.starved_ns;
            }
            (None, None, None) => {
                (self.one_time_burst, self.budget) = (state.one_time_burst, state.budget);
            }
            // The limiter configuration in the snapshot was edited to another shape.
            _ => {
                warn!("Ignoring saved rate limiter state that does not match its configuration");
                return;
            }
        }
        // Keep the clock paused across snapshot and migration.
        self.last_update = Instant::now()
            .checked_sub(Duration::from_nanos(state.elapsed_ns))
            .unwrap_or_else(Instant::now);
    }
}
#[cfg(test)]
mod tests {
    use crate::{BucketReduction, TokenBucket};

    #[test]
    fn test_restore_preserves_one_time_burst() {
        let new_bucket = || TokenBucket::new(8192, 4096, 600_000_000).unwrap();
        let mut bucket = new_bucket();
        assert_eq!(bucket.reduce(4096), BucketReduction::Success);
        let state = bucket.save_state();
        let mut restored = new_bucket();
        restored.restore_state(&state);
        assert_eq!(restored.reduce(8192), BucketReduction::Success);
        assert_eq!(restored.reduce(1), BucketReduction::Failure);
    }
    #[test]
    fn test_restore_preserves_burst_state() {
        use crate::BucketReduction::{Failure, OverConsumption, Success};

        let bucket = || TokenBucket::new_with_burst(1, 60_000, 100, 2, 120).unwrap();
        let mut original = bucket();
        assert!(matches!(original.reduce(150), OverConsumption(_)));
        let state = original.save_state();
        let mut restored = bucket();
        restored.restore_state(&state);
        assert_eq!(restored.reduce(60), Failure);
        assert_eq!(bucket().reduce(60), Success);
    }
}
