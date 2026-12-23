//! Egress budget watchdog with 70% alert, 90% throttle, and 100% deny-non-allowlisted thresholds.

use std::num::NonZeroU32;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};

use iroh_relay::server::ClientRateLimit;

/// Default throttled steady rate (`64 KiB/s`) applied at >= 90% monthly egress budget.
pub const THROTTLE_RATE_BYTES_PER_SEC: u32 = 64 * 1024;

/// Default throttled burst (`128 KiB`) applied at >= 90% monthly egress budget.
pub const THROTTLE_BURST_BYTES: u32 = 128 * 1024;

/// Operating stage of the relay egress budget circuit-breaker.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum BudgetStage {
    /// Below 70% of monthly egress cap.
    Normal = 0,
    /// Between 70% and <90% of monthly egress cap (operator alert emitted).
    Alert = 1,
    /// Between 90% and <100% of monthly egress cap (rate limit tightened to 64 KiB/s).
    Throttle = 2,
    /// At or above 100% of monthly egress cap (deny new non-allowlisted bootstrap clients).
    Exhausted = 3,
}

impl BudgetStage {
    fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Normal,
            1 => Self::Alert,
            2 => Self::Throttle,
            _ => Self::Exhausted,
        }
    }
}

/// Configuration for [`BudgetTracker`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BudgetConfig {
    /// Monthly egress cap in bytes (0 disables enforcement and stays `Normal`).
    pub monthly_limit_bytes: u64,
    /// Per-client steady RX limit (bytes/s) applied when stage reaches `Throttle` (>= 90%).
    pub throttle_bytes_per_sec: u32,
    /// Per-client burst limit (bytes) applied when stage reaches `Throttle` (>= 90%).
    pub throttle_burst_bytes: u32,
}

impl Default for BudgetConfig {
    fn default() -> Self {
        Self {
            // 180 GiB default headroom below GCP Standard Tier 200 GiB/mo free allowance.
            monthly_limit_bytes: 180 * 1024 * 1024 * 1024,
            throttle_bytes_per_sec: THROTTLE_RATE_BYTES_PER_SEC,
            throttle_burst_bytes: THROTTLE_BURST_BYTES,
        }
    }
}

/// Result of updating observed egress bytes on [`BudgetTracker`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BudgetUpdate {
    /// Previous circuit-breaker stage.
    pub previous: BudgetStage,
    /// Current circuit-breaker stage.
    pub current: BudgetStage,
    /// Total observed egress bytes.
    pub observed_bytes: u64,
    /// Integer percentage (`0..=100+`) of monthly cap consumed.
    pub percent_used: u64,
}

/// Lock-free tracker evaluating relay egress against 70% / 90% / 100% thresholds.
#[derive(Debug)]
pub struct BudgetTracker {
    config: BudgetConfig,
    observed_bytes: AtomicU64,
    stage: AtomicU8,
}

impl BudgetTracker {
    /// Creates a new tracker initialized at `BudgetStage::Normal`.
    pub fn new(config: BudgetConfig) -> Self {
        Self {
            config,
            observed_bytes: AtomicU64::new(0),
            stage: AtomicU8::new(BudgetStage::Normal as u8),
        }
    }

    /// Returns the configured monthly cap and throttle limits.
    pub const fn config(&self) -> BudgetConfig {
        self.config
    }

    /// Returns the current circuit-breaker stage.
    pub fn stage(&self) -> BudgetStage {
        BudgetStage::from_u8(self.stage.load(Ordering::Acquire))
    }

    /// Returns the latest observed egress byte count.
    pub fn observed_bytes(&self) -> u64 {
        self.observed_bytes.load(Ordering::Acquire)
    }

    /// Builds the tightened [`ClientRateLimit`] applied at >= 90% budget consumption.
    pub fn throttle_rate_limit(&self) -> Option<ClientRateLimit> {
        let rate = NonZeroU32::new(self.config.throttle_bytes_per_sec)?;
        let mut limit = ClientRateLimit::new(rate);
        limit.max_burst_bytes = NonZeroU32::new(self.config.throttle_burst_bytes);
        Some(limit)
    }

    /// Evaluates a new cumulative egress byte count and updates the active stage monotonically.
    ///
    /// Uses `fetch_max` on both observed bytes and stage so transient NIC counter resets or
    /// concurrent polls can never regress a triggered `Throttle`/`Exhausted` circuit breaker.
    pub fn update_observed_bytes(&self, total_bytes: u64) -> BudgetUpdate {
        let prev_observed = self.observed_bytes.fetch_max(total_bytes, Ordering::AcqRel);
        let monotonic_bytes = prev_observed.max(total_bytes);
        let limit = self.config.monthly_limit_bytes;
        let (candidate_stage, percent_used) = if limit == 0 {
            (BudgetStage::Normal, 0)
        } else {
            let total_128 = u128::from(monotonic_bytes);
            let limit_128 = u128::from(limit);
            let pct_128 = total_128.saturating_mul(100) / limit_128;
            let pct = u64::try_from(pct_128).unwrap_or(u64::MAX);
            let stage = if total_128 >= limit_128 {
                BudgetStage::Exhausted
            } else if total_128.saturating_mul(100) >= limit_128.saturating_mul(90) {
                BudgetStage::Throttle
            } else if total_128.saturating_mul(100) >= limit_128.saturating_mul(70) {
                BudgetStage::Alert
            } else {
                BudgetStage::Normal
            };
            (stage, pct)
        };

        let prev_raw = self
            .stage
            .fetch_max(candidate_stage as u8, Ordering::AcqRel);
        let previous = BudgetStage::from_u8(prev_raw);
        let current = previous.max(candidate_stage);
        BudgetUpdate {
            previous,
            current,
            observed_bytes: monotonic_bytes,
            percent_used,
        }
    }
}

/// Reads Linux NIC `tx_bytes` from `/sys/class/net/<iface>/statistics/tx_bytes` if available.
pub fn read_nic_tx_bytes(iface: &str) -> Option<u64> {
    if iface.is_empty()
        || iface.contains('/')
        || iface.contains("..")
        || !iface
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
    {
        return None;
    }
    let path = format!("/sys/class/net/{iface}/statistics/tx_bytes");
    let raw = std::fs::read_to_string(path).ok()?;
    raw.trim().parse::<u64>().ok()
}
