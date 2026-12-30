//! When to try again what failed.

use std::time::Duration;
use tokio::time::Instant;

/// How long to wait before each further attempt.
pub(crate) const RETRIES: [Duration; 4] = [
    Duration::from_secs(1),
    Duration::from_secs(10),
    Duration::from_secs(60),
    Duration::from_secs(600),
];

/// The further attempts at something that failed. They run on a timer,
/// because nothing may happen on disk to prompt another look: a provider
/// that failed to answer changes no source.
#[derive(Debug, Default)]
pub(crate) struct Attempts {
    spent: usize,
    due: Option<Instant>,
}

impl Attempts {
    pub(crate) fn due(&self) -> Option<Instant> {
        self.due
    }

    /// Schedules the next attempt, if one is left. An attempt that is
    /// already scheduled is kept.
    pub(crate) fn schedule(&mut self) {
        if self.due.is_none() {
            self.due = RETRIES.get(self.spent).map(|delay| Instant::now() + *delay);
        }
    }

    pub(crate) fn spend(&mut self) {
        self.due = None;
        self.spent += 1;
    }

    pub(crate) fn exhausted(&self) -> bool {
        self.due.is_none() && self.spent >= RETRIES.len()
    }
}
