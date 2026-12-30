//! Filesystem watching with debouncing and event coalescing.
//!
//! This module providers a generic filesystem watcher, which can be used in various contexts.
//! It handles the complexity of "debouncing" (waiting for a quiet period)
//! and "coalescing" (collecting everything a burst of events touched)
//! to prevent the secret manager from thrashing or performing redundant updates.
//! Implementers provide a `EventHandler` trait to specify which paths to watch
//! and how to handle the resulting events.

mod registered;
mod reports;

use crate::events::{EventHandler, FsEventRegistry};
use notify::{Config, RecommendedWatcher, Watcher};
use registered::Registered;
use reports::{REPORTED, ROOM, Reports, channel};
use serde::{Deserialize, Serialize};
use std::time::Duration;
use std::{path::PathBuf, str::FromStr};
use thiserror::Error;
use tokio::time::{self, Instant};
use tracing::{debug, info};

#[derive(Debug, Error)]
pub enum WatchError {
    #[error("filesystem watcher disconnected unexpectedly")]
    Disconnected,

    #[error("notify error: {0}")]
    Notify(#[from] notify::Error),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("source path missing: {0}")]
    SourceMissing(PathBuf),

    #[error(transparent)]
    Handler(#[from] crate::events::HandlerError),
}

enum ControlFlow {
    Continue,
    Break,
}

/// A Filesystem watcher that manages the lifecycle of event collection, debouncing, and flushing.
pub struct FsWatcher<H: EventHandler> {
    handler: H,
    debounce: Duration,
    events: FsEventRegistry,
}

impl<H: EventHandler> FsWatcher<H> {
    /// Create a new FsWatcher.
    ///
    /// * `debounce`: The quiet period required before flushing events.
    /// * `handler`: The logic to execute when events occur.
    pub fn new(debounce: impl Into<Duration>, handler: H) -> Self {
        Self {
            handler,
            debounce: debounce.into(),
            events: FsEventRegistry::new(),
        }
    }

    /// Run the watcher loop until `shutdown` resolves.
    ///
    /// This blocks the current task. It will:
    /// 1. Register the watches the handler asks for.
    /// 2. Buffer incoming events.
    /// 3. Wait for the `debounce` duration to pass without new events.
    /// 4. Flush the coalesced events to `handler.handle()`.
    /// 5. Call `handler.retry()` whenever the time it asked for has come.
    ///
    /// # Errors
    /// Returns `WatchError` if the underlying `notify` watcher fails or paths are missing.
    pub async fn run(mut self) -> Result<H, WatchError> {
        let (inbox, mut reports) = channel(ROOM);
        // A directory reached through a link would be reported under the
        // link's name, and nothing beneath a tree is read through a link.
        let config = Config::default()
            .with_follow_symlinks(false)
            .with_event_kinds(REPORTED);
        let monitor = RecommendedWatcher::new(move |report| inbox.leave(report), config)?;
        let mut registered = Registered::new(monitor, &self.handler.watches())?;
        if let Some(error) = reports.failure() {
            return Err(error.into());
        }

        loop {
            debug!("waiting for fs event");
            let exit = self.handler.wait();
            let retry = reached(self.handler.retry_at());

            let event = tokio::select! {
                res = exit => {
                    match res {
                        Ok(_) => {
                            info!("handler exit signal received");
                            break;
                        }
                        Err(e) => return Err(WatchError::Handler(e)),
                    }
                }
                report = reports.next() => {
                    match report {
                        Some(event) => event,
                        None => return Err(WatchError::Disconnected),
                    }
                }
                () = retry => {
                    self.handler.retry().await?;
                    continue;
                }
            };

            self.events.register(event);

            // Enter debounce loop to coalesce rapid successive events
            match self.debounce_loop(&mut reports).await? {
                ControlFlow::Continue => {
                    self.flush_events(&mut registered).await?;
                }
                ControlFlow::Break => {
                    info!("exiting watcher loop.");
                    break;
                }
            }
        }
        Ok(self.handler)
    }

    /// Debounce loop to wait for a quiet period before processing events so as not to overwhelm the handler
    async fn debounce_loop(&mut self, reports: &mut Reports) -> Result<ControlFlow, WatchError> {
        debug!("Debouncing events for {:?}", self.debounce);
        let deadline = Instant::now() + self.debounce;

        // Use sleep_until for precise deadline handling
        let sleep = time::sleep_until(deadline);
        tokio::pin!(sleep);

        loop {
            tokio::select! {
                // Timeout reached. No new events in debounce period.
                _ = &mut sleep => {
                    return Ok(ControlFlow::Continue);
                }
                res = self.handler.wait() => {
                    match res {
                        Ok(_) => {
                            info!("handler exit signal received during debounce.");
                            return Ok(ControlFlow::Break);
                        }
                        Err(e) => return Err(WatchError::Handler(e)),
                    }
                }
                // New event received before timeout.
                report = reports.next() => {
                    match report {
                        Some(event) => {
                            self.events.register(event);
                            sleep.as_mut().reset(Instant::now() + self.debounce);
                        }
                        None => return Err(WatchError::Disconnected),
                    }
                }
            }
        }
    }

    /// Flush the registered events to the handler for processing
    async fn flush_events(
        &mut self,
        registered: &mut Registered<RecommendedWatcher>,
    ) -> Result<(), WatchError> {
        if self.events.is_empty() {
            return Ok(());
        }

        let changes = self.events.drain();
        debug!(
            count = changes.touched().count(),
            everything = changes.everything(),
            "processing batched fs events"
        );

        registered.renew(&changes);
        self.handler.handle(&changes).await?;
        Ok(())
    }
}

/// Never completes without a deadline.
async fn reached(deadline: Option<Instant>) {
    match deadline {
        Some(deadline) => time::sleep_until(deadline).await,
        None => std::future::pending().await,
    }
}

/// Debounce duration wrapper to support human-readable parsing and sane defaults for watcher
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[serde(try_from = "String")]
pub struct DebounceDuration(pub Duration);

impl TryFrom<String> for DebounceDuration {
    type Error = String;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        s.parse()
            .map_err(|e: humantime::DurationError| e.to_string())
    }
}

/// Defaults to milliseconds if no unit specified, otherwise uses humantime parsing.
impl FromStr for DebounceDuration {
    type Err = humantime::DurationError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        /* Defaults to millseconds if no unit specified */
        if let Ok(ms) = s.parse::<u64>() {
            return Ok(DebounceDuration(Duration::from_millis(ms)));
        }
        let duration = humantime::parse_duration(s)?;
        Ok(DebounceDuration(duration))
    }
}

impl Serialize for DebounceDuration {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.collect_str(self)
    }
}

impl std::fmt::Display for DebounceDuration {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", humantime::format_duration(self.0))
    }
}

impl From<DebounceDuration> for Duration {
    fn from(val: DebounceDuration) -> Self {
        val.0
    }
}

impl Default for DebounceDuration {
    fn default() -> Self {
        DebounceDuration(Duration::from_millis(500))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::{Changes, HandlerError, StoppableHandler, Watches};
    use async_trait::async_trait;
    use futures::future::BoxFuture;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio_util::sync::CancellationToken;

    /// Asks to be called back twice in quick succession, then stops the
    /// loop while its third call is an hour away.
    struct CalledBack {
        calls: Arc<AtomicUsize>,
        stop: CancellationToken,
    }

    #[async_trait]
    impl EventHandler for CalledBack {
        fn watches(&self) -> Watches {
            Watches::default()
        }

        async fn handle(&mut self, _: &Changes) -> Result<(), HandlerError> {
            Ok(())
        }

        fn wait(&self) -> BoxFuture<'static, Result<(), HandlerError>> {
            Box::pin(std::future::pending())
        }

        fn retry_at(&self) -> Option<Instant> {
            let wait = if self.calls.load(Ordering::SeqCst) < 2 {
                Duration::from_millis(5)
            } else {
                Duration::from_secs(3600)
            };
            Some(Instant::now() + wait)
        }

        async fn retry(&mut self) -> Result<(), HandlerError> {
            if self.calls.fetch_add(1, Ordering::SeqCst) == 1 {
                self.stop.cancel();
            }
            Ok(())
        }
    }

    #[tokio::test]
    async fn a_handler_is_called_back_when_it_asks_and_can_be_stopped_while_it_waits() {
        let (calls, stop) = (Arc::new(AtomicUsize::new(0)), CancellationToken::new());
        let handler = CalledBack {
            calls: calls.clone(),
            stop: stop.clone(),
        };
        let watcher = FsWatcher::new(Duration::ZERO, StoppableHandler::new(handler, stop));

        let stopped = time::timeout(Duration::from_secs(5), watcher.run())
            .await
            .expect("an hour's wait does not hold up the stop");

        assert!(stopped.is_ok());
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }
}
