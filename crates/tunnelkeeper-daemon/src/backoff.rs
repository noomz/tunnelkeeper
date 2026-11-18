//! Reconnect backoff (§C.arch, V4): 2, 4, 8, 16, 32 s, then 60 s, each ±20 %
//! jitter. A network change resets the counter and the clock and retries at
//! once. After 15 min of failed attempts counted only while a network is up,
//! the Tunnel fails `reconnect_exhausted`.

use std::time::Duration;

use tokio::time::Instant;

pub const SCHEDULE_S: [u64; 6] = [2, 4, 8, 16, 32, 60];
pub const JITTER: f64 = 0.2;
pub const BUDGET: Duration = Duration::from_secs(15 * 60);

#[derive(Debug, Clone, Default)]
pub struct Backoff {
    /// Failed attempts since the last reset.
    attempt: u32,
    /// The clock runs from the first failure until a success.
    running: bool,
    /// Network-up time spent failing, up to `up_since`.
    spent: Duration,
    /// Start of the current network-up stretch.
    up_since: Option<Instant>,
}

impl Backoff {
    pub fn attempt(&self) -> u32 {
        self.attempt
    }

    /// A transport failure at `now`. `jitter` in [-1, 1] scales the ±20 %.
    /// Returns the wait before the next attempt, or `None` once the budget is spent.
    pub fn fail(&mut self, now: Instant, network_up: bool, jitter: f64) -> Option<Duration> {
        if self.running {
            self.accrue(now, network_up);
        } else {
            self.running = true;
            self.spent = Duration::ZERO;
            self.up_since = network_up.then_some(now);
        }
        if self.spent >= BUDGET {
            return None;
        }
        let step = (self.attempt as usize).min(SCHEDULE_S.len() - 1);
        self.attempt += 1;
        let scale = 1.0 + JITTER * jitter.clamp(-1.0, 1.0);
        Some(Duration::from_secs_f64(SCHEDULE_S[step] as f64 * scale))
    }

    /// Network changed (uplink gone, back, or moved): counter and clock reset.
    pub fn network_changed(&mut self, now: Instant, network_up: bool) {
        let running = self.running;
        *self = Self::default();
        if running {
            self.running = true;
            self.up_since = network_up.then_some(now);
        }
    }

    /// The Tunnel came up.
    pub fn succeed(&mut self) {
        *self = Self::default();
    }

    fn accrue(&mut self, now: Instant, network_up: bool) {
        if let Some(since) = self.up_since {
            self.spent += now.saturating_duration_since(since);
        }
        self.up_since = network_up.then_some(now);
    }
}

/// Jitter source in [-1, 1]: a small xorshift PRNG, so the Daemon needs no
/// `rand` crate. Not for anything secret.
#[derive(Debug, Clone)]
pub struct Jitter(u64);

impl Jitter {
    pub fn new(seed: u64) -> Self {
        Self(seed | 1)
    }

    pub fn sample(&mut self) -> f64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        (x >> 11) as f64 / (1u64 << 53) as f64 * 2.0 - 1.0
    }
}
