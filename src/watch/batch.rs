//! What one burst of reports touched.

use super::reached;
use crate::events::{Changes, FsEvent, FsEventRegistry};
use std::time::Duration;
use tokio::time::Instant;

/// Collects reports until none has come for a while.
pub(super) struct Batch {
    quiet: Duration,
    events: FsEventRegistry,
    /// When the batch is complete, unless another report comes first. There
    /// is no such time while nothing is collected.
    complete_at: Option<Instant>,
}

impl Batch {
    pub(super) fn new(quiet: Duration) -> Self {
        Self {
            quiet,
            events: FsEventRegistry::new(),
            complete_at: None,
        }
    }

    pub(super) fn add(&mut self, event: FsEvent) {
        self.events.register(event);
        self.complete_at = Some(Instant::now() + self.quiet);
    }

    pub(super) fn is_empty(&self) -> bool {
        self.complete_at.is_none()
    }

    /// Completes when the batch does, and never while it is empty.
    pub(super) async fn complete(&self) {
        reached(self.complete_at).await;
    }

    /// Hands over the batch and starts an empty one.
    pub(super) fn take(&mut self) -> Changes {
        self.complete_at = None;
        self.events.drain()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn every_report_starts_the_quiet_period_over() {
        let mut batch = Batch::new(Duration::from_secs(5));
        let started = Instant::now();
        batch.add(FsEvent::Overflow);
        tokio::time::advance(Duration::from_secs(3)).await;
        batch.add(FsEvent::Overflow);

        batch.complete().await;
        assert_eq!(started.elapsed().as_secs(), 8);
    }
}
