//! Filesystem watching with debouncing and event coalescing.
//!
//! This module providers a generic filesystem watcher, which can be used in various contexts.
//! It handles the complexity of "debouncing" (waiting for a quiet period)
//! and "coalescing" (collecting everything a burst of events touched)
//! to prevent the secret manager from thrashing or performing redundant updates.
//! Implementers provide a `EventHandler` trait to specify which paths to watch
//! and how to handle the resulting events.

mod monitor;
mod reports;
mod retries;

use crate::events::{EventHandler, FsEventRegistry, Handled};
use monitor::Monitor;
use retries::Retries;
use serde::{Deserialize, Serialize};
use std::time::Duration;
use std::{path::PathBuf, str::FromStr};
use thiserror::Error;
use tokio::time::{self, Instant};
use tracing::{debug, error, info};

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
    retries: Retries,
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
            retries: Retries::default(),
        }
    }

    /// Run the watcher loop until `shutdown` resolves.
    ///
    /// This blocks the current task. It will:
    /// 1. Register the watches the handler asks for.
    /// 2. Buffer incoming events.
    /// 3. Wait for the `debounce` duration to pass without new events.
    /// 4. Flush the coalesced events to `handler.handle()`.
    /// 5. Call `handler.retry()` a few times while the handler is unfinished.
    ///
    /// # Errors
    /// Returns `WatchError` if the underlying `notify` watcher fails or paths are missing.
    pub async fn run(mut self) -> Result<H, WatchError> {
        let mut monitor = Monitor::new(&self.handler.watches())?;
        if self.handler.unfinished() {
            self.retries.restart();
        }

        loop {
            debug!("waiting for fs event");
            let exit = self.handler.wait();

            // A stop comes before any more work, and steady reports do not
            // hold up an attempt that is due.
            let event = tokio::select! {
                biased;
                res = exit => {
                    match res {
                        Ok(_) => {
                            info!("handler exit signal received");
                            break;
                        }
                        Err(e) => return Err(WatchError::Handler(e)),
                    }
                }
                () = self.retries.next() => {
                    self.retry().await?;
                    continue;
                }
                report = monitor.next() => {
                    match report {
                        Some(event) => event,
                        None => return Err(WatchError::Disconnected),
                    }
                }
            };

            self.events.register(event);

            // Enter debounce loop to coalesce rapid successive events
            match self.debounce_loop(&mut monitor).await? {
                ControlFlow::Continue => {
                    self.flush_events(&mut monitor).await?;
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
    async fn debounce_loop(&mut self, monitor: &mut Monitor) -> Result<ControlFlow, WatchError> {
        debug!("Debouncing events for {:?}", self.debounce);
        let deadline = Instant::now() + self.debounce;

        // Use sleep_until for precise deadline handling
        let sleep = time::sleep_until(deadline);
        tokio::pin!(sleep);

        loop {
            tokio::select! {
                biased;
                res = self.handler.wait() => {
                    match res {
                        Ok(_) => {
                            info!("handler exit signal received during debounce.");
                            return Ok(ControlFlow::Break);
                        }
                        Err(e) => return Err(WatchError::Handler(e)),
                    }
                }
                // Steady reports can keep the quiet period from ending.
                () = self.retries.next() => self.retry().await?,
                // Timeout reached. No new events in debounce period.
                _ = &mut sleep => {
                    return Ok(ControlFlow::Continue);
                }
                // New event received before timeout.
                report = monitor.next() => {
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
    async fn flush_events(&mut self, monitor: &mut Monitor) -> Result<(), WatchError> {
        if self.events.is_empty() {
            return Ok(());
        }

        let changes = self.events.drain();
        debug!(
            count = changes.touched().count(),
            everything = changes.everything(),
            "processing batched fs events"
        );

        monitor.follow(&changes).await;
        match self.handler.handle(&changes).await? {
            Handled::Ignored => {}
            Handled::Acted if self.handler.unfinished() => self.retries.restart(),
            Handled::Acted => self.retries.stop(),
        }
        Ok(())
    }

    async fn retry(&mut self) -> Result<(), WatchError> {
        self.handler.retry().await?;
        if !self.handler.unfinished() {
            self.retries.stop();
        } else if !self.retries.advance() {
            error!("the last attempt failed too; nothing is tried again until a source changes");
        }
        Ok(())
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
    use crate::events::{Changes, FsEvent, HandlerError, StoppableHandler, Watches};
    use crate::path::AbsolutePath;
    use async_trait::async_trait;
    use std::sync::{Arc, Mutex};
    use tokio_util::sync::CancellationToken;

    /// Never finishes. Records when it was asked to try again.
    struct Stuck {
        reads: AbsolutePath,
        asked: Arc<Mutex<Vec<Instant>>>,
    }

    impl Stuck {
        fn new() -> (Self, Arc<Mutex<Vec<Instant>>>) {
            let asked = Arc::default();
            let stuck = Self {
                reads: AbsolutePath::new("/read"),
                asked: Arc::clone(&asked),
            };
            (stuck, asked)
        }
    }

    #[async_trait]
    impl EventHandler for Stuck {
        fn watches(&self) -> Watches {
            Watches::default()
        }

        async fn handle(&mut self, changes: &Changes) -> Result<Handled, HandlerError> {
            Ok(if changes.affects(|path| *path == self.reads) {
                Handled::Acted
            } else {
                Handled::Ignored
            })
        }

        fn unfinished(&self) -> bool {
            true
        }

        async fn retry(&mut self) -> Result<(), HandlerError> {
            self.asked.lock().unwrap().push(Instant::now());
            Ok(())
        }
    }

    #[tokio::test(start_paused = true)]
    async fn an_unfinished_handler_is_asked_a_few_times_and_can_be_stopped() {
        let ((handler, asked), stop) = (Stuck::new(), CancellationToken::new());
        let started = Instant::now();
        let watcher = FsWatcher::new(Duration::ZERO, StoppableHandler::new(handler, stop.clone()));

        let hour = async {
            time::sleep(Duration::from_secs(3600)).await;
            stop.cancel();
        };
        assert!(tokio::join!(watcher.run(), hour).0.is_ok());

        let asked = asked.lock().unwrap();
        let after = asked.iter().map(|at| (*at - started).as_secs());
        assert_eq!(after.collect::<Vec<_>>(), [1, 11, 71, 671]);
    }

    #[tokio::test(start_paused = true)]
    async fn an_attempt_does_not_wait_for_a_quiet_period_to_end() {
        let (handler, asked) = Stuck::new();
        let mut watcher = FsWatcher::new(Duration::from_secs(5), handler);
        let mut monitor = Monitor::new(&Watches::default()).unwrap();
        let started = Instant::now();
        watcher.retries.restart();

        watcher.debounce_loop(&mut monitor).await.unwrap();

        let asked = asked.lock().unwrap();
        let after = asked.iter().map(|at| (*at - started).as_secs());
        assert_eq!(after.collect::<Vec<_>>(), [1]);
    }

    #[tokio::test(start_paused = true)]
    async fn nothing_is_tried_again_after_a_stop() {
        // Both are ready at once, so one round could pass by luck.
        for _ in 0..20 {
            let ((handler, asked), stop) = (Stuck::new(), CancellationToken::new());
            let handler = StoppableHandler::new(handler, stop.clone());
            let mut watcher = FsWatcher::new(Duration::ZERO, handler);
            watcher.retries.restart();
            time::advance(Duration::from_secs(2)).await;
            stop.cancel();

            assert!(watcher.run().await.is_ok());
            assert!(asked.lock().unwrap().is_empty());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn only_a_batch_the_handler_acted_on_grants_further_attempts() {
        let mut watcher = FsWatcher::new(Duration::ZERO, Stuck::new().0);
        let mut monitor = Monitor::new(&Watches::default()).unwrap();
        watcher.retries.restart();
        while watcher.retries.advance() {}
        let due = async |watcher: &FsWatcher<Stuck>| {
            let soon = Duration::from_secs(1);
            time::timeout(soon, watcher.retries.next()).await.is_ok()
        };

        for (path, granted) in [("/unread", false), ("/read", true)] {
            let changed = FsEvent::Changed(AbsolutePath::new(path));
            watcher.events.register(changed);
            watcher.flush_events(&mut monitor).await.unwrap();
            assert_eq!(due(&watcher).await, granted, "{path}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn failures_that_keep_coming_do_not_put_an_attempt_off() {
        let mut retries = Retries::default();
        let started = Instant::now();
        retries.restart();
        for _ in 0..2 {
            time::advance(Duration::from_millis(600)).await;
            retries.restart();
        }

        retries.next().await;
        assert_eq!(started.elapsed().as_secs(), 1);
    }
}
