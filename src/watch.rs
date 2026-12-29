//! Filesystem watching with debouncing and event coalescing.
//!
//! This module providers a generic filesystem watcher, which can be used in various contexts.
//! It handles the complexity of "debouncing" (waiting for a quiet period)
//! and "coalescing" (collecting everything a burst of events touched)
//! to prevent the secret manager from thrashing or performing redundant updates.
//! Implementers provide a `EventHandler` trait to specify which paths to watch
//! and how to handle the resulting events.

use crate::events::{Changes, Depth, EventHandler, FsEvent, FsEventRegistry, Watches};
use crate::path::AbsolutePath;
use notify::{
    Config, Event, RecommendedWatcher, RecursiveMode, Result as NotifyResult, Watcher,
    event::{AccessKind, AccessMode, EventKind, ModifyKind},
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use std::{path::PathBuf, str::FromStr};
use thiserror::Error;
use tokio::sync::mpsc;
use tokio::time::{self, Instant};
use tracing::{debug, info, warn};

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

/// How many reports wait for the loop before further ones count as lost.
const QUEUE: usize = 1024;

/// Where the monitor's thread leaves its reports. That thread also answers
/// every request to watch a path, so it must never wait for room here. A
/// report that does not fit is dropped and remembered as lost.
struct Inbox {
    queue: mpsc::Sender<FsEvent>,
    lost: Arc<AtomicBool>,
}

/// The loop's end of an [`Inbox`].
struct Reports {
    queue: mpsc::Receiver<FsEvent>,
    lost: Arc<AtomicBool>,
}

fn queue(room: usize) -> (Inbox, Reports) {
    let (tx, rx) = mpsc::channel(room);
    let lost = Arc::new(AtomicBool::new(false));
    let inbox = Inbox {
        queue: tx,
        lost: lost.clone(),
    };
    (inbox, Reports { queue: rx, lost })
}

impl Inbox {
    /// Reports about metadata and reads never take up room.
    fn leave(&self, report: NotifyResult<Event>) {
        match report {
            Ok(event) => {
                for event in fs_events(&event) {
                    if self.queue.try_send(event).is_err() {
                        self.lose();
                    }
                }
            }
            Err(error) => warn!(?error, "notify internal error"),
        }
    }

    /// Report is lost. The loop may have emptied the queue since it
    /// was found full and be waiting on it, where the mark alone would go
    /// unseen until the next report. Whatever the queue holds once the mark
    /// is set wakes the loop, which then finds the mark.
    fn lose(&self) {
        self.lost.store(true, Ordering::SeqCst);
        let _ = self.queue.try_send(FsEvent::Overflow);
    }
}

impl Reports {
    /// The next report, or `None` once the monitor is gone. Reports that
    /// were dropped come out as one [`FsEvent::Overflow`].
    async fn next(&mut self) -> Option<FsEvent> {
        if self.lost.swap(false, Ordering::SeqCst) {
            return Some(FsEvent::Overflow);
        }
        self.queue.recv().await
    }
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
        let (inbox, mut reports) = queue(QUEUE);
        // A directory reached through a link would be reported under the
        // link's name, and nothing beneath a tree is read through a link.
        let config = Config::default().with_follow_symlinks(false);
        let mut watcher = RecommendedWatcher::new(move |report| inbox.leave(report), config)?;
        let watches = self.handler.watches();
        for (path, depth) in watches.targets() {
            if !path.exists() {
                return Err(WatchError::SourceMissing(path.to_path_buf()));
            }
            watcher.watch(path, mode(depth))?;
            info!(?path, ?depth, "watching for changes");
        }

        let refused: Vec<notify::Error> = watches
            .members()
            .filter_map(|file| watcher.watch(file, RecursiveMode::NonRecursive).err())
            .collect();
        if let Some(error) = refused.first() {
            warn!(
                files = refused.len(),
                %error,
                "could not watch every file of a directory source on its own; a write made through another name for such a file, like a single file mounted into a container, goes unseen"
            );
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
                    self.flush_events(&mut watcher, &watches).await?;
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
        monitor: &mut RecommendedWatcher,
        watches: &Watches,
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

        renew(monitor, watches, &changes);
        self.handler.handle(&changes).await?;
        Ok(())
    }
}

fn mode(depth: Depth) -> RecursiveMode {
    match depth {
        Depth::Shallow => RecursiveMode::NonRecursive,
        Depth::Recursive => RecursiveMode::Recursive,
    }
}

/// Registers again every watched path that `changes` names and that is
/// there now. The monitor follows what was at a path when it was
/// registered, so a file or directory put in its place is not watched
/// until then.
///
/// This comes before the handler looks at the batch, so nothing written
/// after its look goes unreported.
fn renew(monitor: &mut RecommendedWatcher, watches: &Watches, changes: &Changes) {
    let replaced =
        |path: &AbsolutePath| changes.affects(|touched| touched == path) && path.exists();
    let targets = watches.targets();
    let members = watches.members().map(|file| (file, Depth::Shallow));

    for (path, depth) in targets.chain(members).filter(|(path, _)| replaced(path)) {
        if let Err(error) = monitor.watch(path, mode(depth)) {
            warn!(?path, %error, "could not watch a replaced path again");
        }
    }
}

/// Never completes without a deadline.
async fn reached(deadline: Option<Instant>) {
    match deadline {
        Some(deadline) => time::sleep_until(deadline).await,
        None => std::future::pending().await,
    }
}

/// Translates one report of the monitor. Reports about metadata and reads
/// say nothing about content and are dropped.
///
/// A file closed after being open for writing counts as changed: content
/// written through a memory map is reported in no other way.
fn fs_events(event: &Event) -> Vec<FsEvent> {
    if event.need_rescan() {
        return vec![FsEvent::Overflow];
    }

    let changed = || {
        event
            .paths
            .iter()
            .map(|p| FsEvent::Changed(p.into()))
            .collect()
    };
    match &event.kind {
        EventKind::Any
        | EventKind::Create(_)
        | EventKind::Remove(_)
        | EventKind::Modify(ModifyKind::Any | ModifyKind::Data(_) | ModifyKind::Name(_))
        | EventKind::Access(AccessKind::Close(AccessMode::Write)) => changed(),
        _ => Vec::new(),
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
    use crate::events::{HandlerError, StoppableHandler};
    use async_trait::async_trait;
    use futures::future::BoxFuture;
    use notify::event::{CreateKind, Flag, MetadataKind, RenameMode};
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

    fn report(kind: EventKind, paths: &[&str]) -> Event {
        paths
            .iter()
            .fold(Event::new(kind), |event, path| event.add_path(path.into()))
    }

    #[tokio::test]
    async fn a_report_that_finds_no_room_is_dropped_and_counted_as_lost() {
        let (inbox, mut reports) = queue(1);
        let created = |path| Ok(report(EventKind::Create(CreateKind::File), &[path]));
        let opened = Ok(report(EventKind::Access(AccessKind::Any), &["/a"]));

        inbox.leave(opened);
        inbox.leave(created("/a"));
        inbox.leave(created("/b"));

        assert_eq!(reports.next().await, Some(FsEvent::Overflow));
        assert_eq!(
            reports.next().await,
            Some(FsEvent::Changed(AbsolutePath::new("/a")))
        );
    }

    #[tokio::test]
    async fn a_mark_left_while_the_loop_waits_wakes_it() {
        let (inbox, mut reports) = queue(1);
        let waiting = tokio::spawn(async move { reports.next().await });
        tokio::task::yield_now().await;

        inbox.lose();

        let woken = time::timeout(Duration::from_secs(5), waiting)
            .await
            .expect("the loop does not wait for another report");
        assert_eq!(woken.expect("the loop ran"), Some(FsEvent::Overflow));
    }

    #[test]
    fn reports_name_the_paths_to_look_at() {
        let path = AbsolutePath::new;

        assert_eq!(
            fs_events(&report(EventKind::Create(CreateKind::File), &["/a"])),
            [FsEvent::Changed(path("/a"))]
        );
        assert_eq!(
            fs_events(&report(
                EventKind::Modify(ModifyKind::Name(RenameMode::Both)),
                &["/a", "/b"]
            )),
            [FsEvent::Changed(path("/a")), FsEvent::Changed(path("/b"))]
        );
        assert_eq!(
            fs_events(&Event::new(EventKind::Other).set_flag(Flag::Rescan)),
            [FsEvent::Overflow]
        );
        assert_eq!(
            fs_events(&report(
                EventKind::Access(AccessKind::Close(AccessMode::Write)),
                &["/a"]
            )),
            [FsEvent::Changed(path("/a"))]
        );
        for unrelated_to_content in [
            EventKind::Modify(ModifyKind::Metadata(MetadataKind::Permissions)),
            EventKind::Access(AccessKind::Close(AccessMode::Read)),
            EventKind::Access(AccessKind::Open(AccessMode::Any)),
        ] {
            assert_eq!(fs_events(&report(unrelated_to_content, &["/a"])), []);
        }
    }
}
