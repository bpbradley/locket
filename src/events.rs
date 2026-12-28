//! Core interfaces for event handling.
//!
//! Defines a reactor pattern around a central event loop that:
//! 1. Monitors resources (Filesystem, Signals, etc.).
//! 2. Stabilizes volatile inputs (debouncing , coalescing...).
//! 3. Dispatches actionable events to registered [`EventHandler`]s.
//!
//! This decoupling allows event producers (like a filesystem watcher) to be agnostic about
//! event consumers (like a process manager or template renderer).

use crate::path::AbsolutePath;
#[cfg(any(feature = "exec", feature = "compose"))]
use crate::{env::EnvError, process::ProcessError};
use crate::{provider::ProviderError, secrets::SecretError};
use async_trait::async_trait;
use futures::future::BoxFuture;
use std::collections::BTreeSet;
use std::process::ExitStatus;
use thiserror::Error;
use tokio::signal::unix::{SignalKind, signal};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info};

mod watches;

pub use watches::{Depth, Watches};

/// A unified error type for the event loop.
///
/// Serves largely as a control plane for error propagation. It normalizes
/// domain-specific failures into a common format that the
/// event loop can reason about to decide whether to continue, retry, or abort.
#[derive(Debug, Error)]
pub enum HandlerError {
    #[cfg(any(feature = "exec", feature = "compose"))]
    #[error(transparent)]
    Env(#[from] EnvError),

    #[error(transparent)]
    Secret(#[from] SecretError),

    #[error(transparent)]
    Provider(#[from] ProviderError),

    #[cfg(any(feature = "exec", feature = "compose"))]
    #[error(transparent)]
    Process(#[from] ProcessError),

    #[error("Process I/O error")]
    Io(#[from] std::io::Error),

    #[error("Process exited with {0}")]
    Exited(ExitStatus),

    #[error("Process terminated by signal")]
    Signaled,

    #[error("Operation interrupted")]
    Interrupted,
}

impl HandlerError {
    /// Helper to convert an ExitStatus into a Result
    pub fn from_status(status: ExitStatus) -> Result<(), Self> {
        if status.success() {
            Ok(())
        } else {
            Err(Self::Exited(status))
        }
    }
}

/// The primary interface for components that participate in the event loop.
///
/// Implementors of this trait are reactors. They define the scope of
/// interest (`watches`) and the logic to execute when the state changes (`handle`).
#[async_trait]
pub trait EventHandler: Send + Sync {
    /// What this handler wants reports about.
    ///
    /// The event loop uses this to configure the underlying monitors (e.g., `inotify`).
    /// A watched directory reports more than the handler reads, so `handle`
    /// has to pick out the paths it cares about.
    fn watches(&self) -> Watches;

    /// Reacts to what one quiet period left behind.
    ///
    /// # Errors
    /// * **Ok(()):** The event was handled (successfully or not), and the reactor
    ///   remains in a valid state to process future events. Transient failures
    ///   should be logged internally and return `Ok`.
    /// * **Err(HandlerError):** The reactor has encountered a fatal, unrecoverable
    ///   state. The event loop should terminate.
    async fn handle(&mut self, changes: &Changes) -> Result<(), HandlerError>;

    /// A future that resolves when the event loop should exit.
    ///
    /// This allows the reactor to proactively control the application lifecycle,
    /// such as when a managed child process exits or a specific completion condition is met.
    ///
    /// The default implementation waits for OS termination signals (SIGINT/SIGTERM).
    fn wait(&self) -> BoxFuture<'static, Result<(), HandlerError>> {
        Box::pin(async move {
            wait_for_signal(false).await;
            Ok(())
        })
    }

    /// When the handler wants [`EventHandler::retry`] called, even if
    /// nothing changes on disk until then.
    fn retry_at(&self) -> Option<Instant> {
        None
    }

    /// Takes up work an earlier call left unfinished. The event loop waits
    /// for [`EventHandler::retry_at`] itself, so this never has to sleep.
    async fn retry(&mut self) -> Result<(), HandlerError> {
        Ok(())
    }

    /// Performs teardown and resource release.
    ///
    /// This hook allows the reactor to perform graceful shutdown operations (e.g.,
    /// sending SIGTERM to children, removing lockfiles) before the application exits.
    async fn cleanup(&mut self) {}
}

/// A wrapper that allows an EventHandler to be cancelled via a CancellationToken.
pub struct StoppableHandler<H> {
    inner: H,
    token: CancellationToken,
}

impl<H: EventHandler> StoppableHandler<H> {
    pub fn new(inner: H, token: CancellationToken) -> Self {
        Self { inner, token }
    }
}

#[async_trait]
impl<H: EventHandler> EventHandler for StoppableHandler<H> {
    fn watches(&self) -> Watches {
        self.inner.watches()
    }

    async fn handle(&mut self, changes: &Changes) -> Result<(), HandlerError> {
        self.inner.handle(changes).await
    }

    fn wait(&self) -> BoxFuture<'static, Result<(), HandlerError>> {
        let token = self.token.clone();
        let inner_wait = self.inner.wait();
        Box::pin(async move {
            tokio::select! {
                res = inner_wait => {
                    res
                }
                _ = token.cancelled() => {
                    Ok(())
                }
            }
        })
    }

    fn retry_at(&self) -> Option<Instant> {
        self.inner.retry_at()
    }

    async fn retry(&mut self) -> Result<(), HandlerError> {
        self.inner.retry().await
    }

    async fn cleanup(&mut self) {
        self.inner.cleanup().await
    }
}

/// One report from the filesystem monitor.
#[derive(Debug, Ord, PartialOrd, Eq, PartialEq, Clone)]
pub enum FsEvent {
    /// Something appeared, changed or went away at this path.
    Changed(AbsolutePath),
    /// Reports were lost, so anything may have changed.
    Overflow,
}

/// What one quiet period left behind. It says where to look, never what
/// is there now.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Changes {
    touched: BTreeSet<AbsolutePath>,
    everything: bool,
}

impl Changes {
    /// Every path a report named, both ends of every rename included.
    pub fn touched(&self) -> impl Iterator<Item = &AbsolutePath> {
        self.touched.iter()
    }

    /// Reports were lost, so the touched paths are not all there is.
    pub fn everything(&self) -> bool {
        self.everything
    }

    pub fn is_empty(&self) -> bool {
        !self.everything && self.touched.is_empty()
    }

    /// Whether anything may have happened at a path that satisfies `check`.
    pub fn affects(&self, check: impl Fn(&AbsolutePath) -> bool) -> bool {
        self.everything || self.touched.iter().any(check)
    }
}

impl FromIterator<FsEvent> for Changes {
    fn from_iter<I: IntoIterator<Item = FsEvent>>(events: I) -> Self {
        let mut registry = FsEventRegistry::new();
        events
            .into_iter()
            .for_each(|event| registry.register(event));
        registry.drain()
    }
}

/// Collects the reports of one quiet period into [`Changes`].
#[derive(Debug, Default)]
pub struct FsEventRegistry {
    touched: BTreeSet<AbsolutePath>,
    overflowed: bool,
}

impl FsEventRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&mut self, event: FsEvent) {
        match event {
            FsEvent::Changed(path) => {
                self.touched.insert(path);
            }
            FsEvent::Overflow => self.overflowed = true,
        }
    }

    /// Hands over everything collected and starts the next period empty.
    pub fn drain(&mut self) -> Changes {
        let collected = std::mem::take(self);
        if collected.overflowed {
            return Changes {
                everything: true,
                ..Changes::default()
            };
        }
        Changes {
            touched: collected.touched,
            everything: false,
        }
    }

    /// Returns true if nothing is waiting to be handed over.
    pub fn is_empty(&self) -> bool {
        !self.overflowed && self.touched.is_empty()
    }
}

/// Listens for shutdown signals.
///
/// when `interactive` is true, ignore SIGINT/SIGQUIT which should be handled by interactive process. Exits only on SIGTERM.
pub async fn wait_for_signal(interactive: bool) {
    // SIGTERM always triggers shutdown
    let mut sigterm = signal(SignalKind::terminate()).expect("failed to install SIGTERM handler");

    if interactive {
        // Ignore TTY signals.
        // The child process shares the TTY and receives these signals directly from the kernel.
        // We must stay alive to manage the child's lifecycle unless explicitly terminated.
        let mut sigint = signal(SignalKind::interrupt()).expect("failed to install SIGINT handler");
        let mut sigquit = signal(SignalKind::quit()).expect("failed to install SIGQUIT handler");

        loop {
            tokio::select! {
                _ = sigterm.recv() => {
                    info!("Received SIGTERM, shutting down...");
                    return;
                }
                _ = sigint.recv() => {
                    debug!("Received SIGINT. Ignored in interactive mode.");
                }
                _ = sigquit.recv() => {
                    debug!("Received SIGQUIT. Ignored in interactive mode.");
                }
            }
        }
    } else {
        // Service Mode: Any termination signal signals a shutdown
        let mut sigint = signal(SignalKind::interrupt()).expect("failed to install SIGINT handler");
        let mut sigquit = signal(SignalKind::quit()).expect("failed to install SIGQUIT handler");

        tokio::select! {
            _ = sigterm.recv() => info!("Received SIGTERM, shutting down..."),
            _ = sigint.recv() => info!("Received SIGINT, shutting down..."),
            _ = sigquit.recv() => info!("Received SIGQUIT, shutting down..."),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn path(raw: &str) -> AbsolutePath {
        AbsolutePath::new(raw)
    }

    fn changed(raw: &str) -> FsEvent {
        FsEvent::Changed(path(raw))
    }

    fn touched(changes: &Changes) -> Vec<AbsolutePath> {
        changes.touched().cloned().collect()
    }

    #[test]
    fn a_path_stays_touched_whatever_happened_to_it_later() {
        let changes = Changes::from_iter([changed("/a"), changed("/b"), changed("/a")]);
        assert_eq!(touched(&changes), [path("/a"), path("/b")]);
    }

    #[test]
    fn lost_reports_leave_nothing_to_rely_on() {
        let mut registry = FsEventRegistry::new();
        for event in [changed("/a"), FsEvent::Overflow, changed("/b")] {
            registry.register(event);
        }

        let changes = registry.drain();

        assert!(changes.everything());
        assert!(changes.affects(|_| false));
        assert!(registry.is_empty());
    }
}
