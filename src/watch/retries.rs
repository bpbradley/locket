//! When to go back to work a handler could not finish.

use std::time::Duration;
use tokio::time::{self, Instant};

/// How long to wait before each further attempt.
const DELAYS: [Duration; 4] = [
    Duration::from_secs(1),
    Duration::from_secs(10),
    Duration::from_secs(60),
    Duration::from_secs(600),
];

/// The further attempts at whatever is unfinished. They run on a timer,
/// because nothing may happen on disk to prompt another look: a provider
/// that failed to answer changes no source.
#[derive(Debug, Default)]
pub(super) struct Retries {
    made: usize,
    due: Option<Instant>,
}

impl Retries {
    /// Completes when the next attempt is due, and never if there is none.
    pub(super) async fn next(&self) {
        match self.due {
            Some(due) => time::sleep_until(due).await,
            None => std::future::pending().await,
        }
    }

    /// Grants every attempt anew. One that is already due sooner stays, so
    /// changes that keep coming cannot put it off.
    pub(super) fn restart(&mut self) {
        let first = Instant::now() + DELAYS[0];
        self.made = 0;
        self.due = Some(self.due.map_or(first, |due| due.min(first)));
    }

    /// Moves on to the attempt after the one just made. Returns whether
    /// there is one.
    pub(super) fn advance(&mut self) -> bool {
        self.made += 1;
        self.due = DELAYS.get(self.made).map(|delay| Instant::now() + *delay);
        self.due.is_some()
    }

    pub(super) fn stop(&mut self) {
        *self = Self::default();
    }
}
