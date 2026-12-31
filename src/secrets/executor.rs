//! Carries out a change set.
//!
//! The only part of injection that reads sources, asks the provider or
//! changes the output. Each input is read and resolved once, then written
//! to every destination.

use crate::path::PhysicalPath;
use crate::provider::ProviderError;
use crate::secrets::config::InjectFailurePolicy;
use crate::secrets::registry::{ChangeSet, Done, Materialization, Outcome, Published, Removal};
use crate::secrets::resolve::{Resolution, Resolver, Snapshot, Text};
use crate::secrets::route::Input;
use crate::secrets::{MemSize, SecretError};
use crate::source;
use crate::write::{self, FileWriter, WriterError};
use secrecy::SecretString;
use std::fmt;
use tokio::task::{JoinError, spawn_blocking};
use tracing::{debug, warn};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum OnFailure {
    Stop,
    Continue,
}

#[derive(Debug, Default)]
pub(super) struct Report {
    pub(super) outcomes: Vec<Outcome>,
    pub(super) failure: Option<SecretError>,
}

impl Report {
    fn fail(&mut self, on_failure: OnFailure, subject: impl fmt::Display, error: SecretError) {
        match on_failure {
            OnFailure::Stop => {
                self.failure.get_or_insert(error);
            }
            // An event is handled after the fact, so its file can be gone
            // again. The removal arrives as an event of its own.
            OnFailure::Continue if matches!(error, SecretError::SourceMissing(_)) => {
                debug!(%subject, "source vanished before it was read")
            }
            OnFailure::Continue
                if matches!(error, SecretError::Provider(ProviderError::Interrupted)) =>
            {
                debug!(%subject, "stopped before the provider answered")
            }
            OnFailure::Continue => warn!(%subject, %error, "injection failed; continuing"),
        }
    }
}

pub(super) struct Executor {
    resolver: Resolver,
    writer: FileWriter,
    policy: InjectFailurePolicy,
    limit: MemSize,
}

impl Executor {
    pub(super) fn new(
        resolver: Resolver,
        writer: FileWriter,
        policy: InjectFailurePolicy,
        limit: MemSize,
    ) -> Self {
        Self {
            resolver,
            writer,
            policy,
            limit,
        }
    }

    pub(super) async fn run(&self, changes: ChangeSet, on_failure: OnFailure) -> Report {
        let mut report = Report::default();
        let stuck = self.remove(changes.removals, on_failure, &mut report).await;

        for (input, targets) in changes.materializations {
            if report.failure.is_some() {
                break;
            }
            let (deferred, ready): (Vec<_>, Vec<_>) = targets
                .into_iter()
                .partition(|target| target.after.iter().any(|place| stuck.contains(place)));
            report
                .outcomes
                .extend(deferred.into_iter().map(|t| t.outcome(Done::Deferred)));
            if !ready.is_empty() {
                self.publish(input, ready, on_failure, &mut report).await;
            }
        }
        report
    }

    /// Returns the places that are still occupied afterwards.
    async fn remove(
        &self,
        removals: Vec<Removal>,
        on_failure: OnFailure,
        report: &mut Report,
    ) -> Vec<PhysicalPath> {
        if removals.is_empty() {
            return Vec::new();
        }
        let removed = spawn_blocking(move || {
            removals
                .into_iter()
                .map(|removal| {
                    let result = write::remove(removal.placement.dest.confined(), &removal.keep);
                    (removal, result)
                })
                .collect::<Vec<_>>()
        })
        .await;

        let mut stuck = Vec::new();
        match removed {
            Ok(removed) => {
                for (removal, result) in removed {
                    match result {
                        Ok(()) => {
                            debug!(dst = ?removal.placement.dest.path(), "removed an output");
                            report.outcomes.push(removal.outcome(Done::Removed));
                        }
                        Err(e) => {
                            let dest = &removal.placement.dest;
                            report.fail(on_failure, dest.path(), e.into());
                            stuck.push(dest.place().clone());
                            report.outcomes.push(removal.outcome(Done::RemovalFailed));
                        }
                    }
                }
            }
            Err(e) => report.fail(on_failure, "removing outputs", e.into()),
        }
        stuck
    }

    async fn publish(
        &self,
        input: Input,
        targets: Vec<Materialization>,
        on_failure: OnFailure,
        report: &mut Report,
    ) {
        let (text, how) = match self.content(&input).await {
            Ok(content) => content,
            Err(e) => {
                report
                    .outcomes
                    .extend(targets.into_iter().map(|t| t.outcome(Done::Failed)));
                report.fail(on_failure, &input, e);
                return;
            }
        };

        match self.write(text, targets).await {
            Ok(written) => {
                for (target, result) in written {
                    match result {
                        Ok(()) => report.outcomes.push(target.outcome(Done::Published(how))),
                        Err(e) => {
                            report.fail(on_failure, target.placement.dest.path(), e.into());
                            report.outcomes.push(target.outcome(Done::Failed));
                        }
                    }
                }
            }
            Err(e) => report.fail(on_failure, &input, e.into()),
        }
    }

    /// Under passthrough a provider failure yields the snapshot just read,
    /// unresolved. No other failure yields raw content, and the source is
    /// never read a second time.
    async fn content(&self, input: &Input) -> Result<(Text, Published), SecretError> {
        let snapshot = Snapshot {
            input: input.clone(),
            text: self.read(input).await?,
        };

        match self.resolver.resolve(&snapshot).await {
            Resolution::Rendered(rendered) => Ok((Text::Secret(rendered), Published::Materialized)),
            Resolution::Verbatim => Ok((snapshot.text, Published::Materialized)),
            // Nobody waited for the answer, so the provider has not failed.
            Resolution::Failed(e @ ProviderError::Interrupted) => Err(e.into()),
            Resolution::Failed(e) if self.policy == InjectFailurePolicy::Passthrough => {
                warn!(
                    src = %input,
                    error = %e,
                    "provider resolution failed; policy=passthrough, publishing the source unresolved"
                );
                Ok((snapshot.text, Published::Passthrough))
            }
            Resolution::Failed(e) => Err(e.into()),
        }
    }

    async fn read(&self, input: &Input) -> Result<Text, SecretError> {
        match input {
            Input::Inline(inline) => Ok(Text::Inline(inline.text().clone())),
            Input::Disk(path) => {
                let (path, limit) = (path.clone(), self.limit);
                let content =
                    spawn_blocking(move || source::read(&path, limit).map(SecretString::from))
                        .await??;
                Ok(Text::Secret(content))
            }
        }
    }

    /// The text is dropped, and wiped if it was read or rendered, after the
    /// last write.
    async fn write(
        &self,
        text: Text,
        targets: Vec<Materialization>,
    ) -> Result<Vec<(Materialization, Result<(), WriterError>)>, JoinError> {
        let writer = self.writer.clone();
        spawn_blocking(move || {
            targets
                .into_iter()
                .map(|target| {
                    let dest = target.placement.dest.confined();
                    let result = writer.atomic_write(dest, text.expose().as_bytes());
                    (target, result)
                })
                .collect()
        })
        .await
    }
}
