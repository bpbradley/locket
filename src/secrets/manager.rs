//! Secret file management.
//!
//! [`InjectionPlan`] validates a configuration. [`SecretFileManager`] keeps
//! its outputs in line with its sources.

use crate::events::{Changes, EventHandler, HandlerError, Watches};
use crate::path::{AbsolutePath, CanonicalPath};
use crate::provider::SecretsProvider;
use crate::secrets::SecretError;
use crate::secrets::config::{InjectFailurePolicy, SecretManagerConfig};
use crate::secrets::executor::{Executor, OnFailure};
use crate::secrets::footprint::Footprint;
use crate::secrets::registry::{Blocker, Conflict, Registry};
use crate::secrets::resolve::Resolver;
use crate::secrets::route::{Route, RouteTable};
use crate::source::Survey;
use async_trait::async_trait;
use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;
use tokio::time::Instant;
use tracing::{error, warn};

/// The bindings of a configuration, checked against each other and against
/// the other files the command reads.
pub(crate) struct InjectionPlan {
    config: SecretManagerConfig,
    registry: Registry,
}

impl InjectionPlan {
    /// `also_read` are the files the command reads for another purpose. No
    /// binding may write over them, so every command has to name them, even
    /// when there are none.
    ///
    /// Reads the configured sources, but needs no provider and writes
    /// nothing.
    pub(crate) fn new<'a>(
        config: SecretManagerConfig,
        also_read: impl IntoIterator<Item = &'a CanonicalPath>,
    ) -> Result<Self, SecretError> {
        let routes = RouteTable::lower(&config.secrets, &config.out)?;

        let mut footprint = Footprint::default();
        // Only template directories conflict with the unused output root,
        // so without any there is no reason to look it up.
        if routes
            .iter()
            .any(|route| matches!(route, Route::Tree { .. }))
        {
            footprint.reserve(&config.out)?;
        }
        for route in routes.iter() {
            match route {
                Route::Tree { source, dest } => {
                    footprint.read_tree(source)?;
                    footprint.write_tree(dest.place())?;
                }
                Route::File { source, .. } => footprint.read_file(source)?,
                Route::Inline { .. } => {}
            }
        }

        let mut registry = Registry::new(routes);
        for source in sources(registry.routes()) {
            let survey = Survey::of(source);
            for hidden in survey.unseen() {
                warn!(path = ?hidden, "could not look for templates here; skipping");
            }
            registry.observe(&survey);
        }
        for place in registry.claimed() {
            footprint.write_file(&place)?;
        }

        for file in also_read {
            footprint.read_file(file)?;
        }

        Self { config, registry }.unconflicted()
    }

    /// A plan is only valid when every claim can publish.
    fn unconflicted(self) -> Result<Self, SecretError> {
        match self.registry.conflicts().into_iter().next() {
            Some(conflict) => Err(conflict.into()),
            None => Ok(self),
        }
    }
}

fn sources(routes: &RouteTable) -> Vec<AbsolutePath> {
    routes
        .sources()
        .into_iter()
        .map(|source| source.clone().into())
        .collect()
}

/// How long to wait before each further attempt at what failed: a removal,
/// or a write. Once they are used up, the output stays as it is until one
/// of the sources changes.
pub(super) const RETRIES: [Duration; 4] = [
    Duration::from_secs(1),
    Duration::from_secs(10),
    Duration::from_secs(60),
    Duration::from_secs(600),
];

/// Spaces out the further attempts at removals and writes that failed.
/// They run on a timer, because nothing may happen on disk to prompt
/// another look: a provider that failed to answer changes no source.
#[derive(Debug, Default)]
struct Backoff {
    /// The files the attempts are for.
    stuck: BTreeSet<AbsolutePath>,
    spent: usize,
    due: Option<Instant>,
}

impl Backoff {
    /// Takes the files that are still not as they should be. One that was
    /// not among them before starts the attempts over, so every failure
    /// gets all of them. Otherwise an attempt that is already scheduled is
    /// kept.
    fn follow(&mut self, stuck: BTreeSet<AbsolutePath>) {
        if stuck.is_empty() {
            *self = Self::default();
            return;
        }
        if !stuck.is_subset(&self.stuck) {
            self.spent = 0;
            self.due = None;
        }
        self.stuck = stuck;
        if self.due.is_none() {
            self.due = RETRIES.get(self.spent).map(|delay| Instant::now() + *delay);
        }
    }

    /// Drops every file that is not among `waiting`. One whose source has
    /// changed since is no longer, so if it fails again it counts as new.
    fn retain(&mut self, waiting: &BTreeSet<AbsolutePath>) {
        self.stuck.retain(|path| waiting.contains(path));
    }

    fn spend(&mut self) {
        self.due = None;
        self.spent += 1;
    }

    fn exhausted(&self) -> bool {
        self.due.is_none() && self.spent >= RETRIES.len()
    }
}

/// Keeps the outputs of a configuration in line with its sources: the
/// registry plans, the executor carries out, the registry records.
pub struct SecretFileManager {
    config: SecretManagerConfig,
    registry: Registry,
    executor: Executor,
    backoff: Backoff,
}

impl SecretFileManager {
    pub fn new(
        config: SecretManagerConfig,
        provider: Arc<dyn SecretsProvider>,
    ) -> Result<Self, SecretError> {
        let plan = InjectionPlan::new(config, [])?;
        Ok(Self::from_plan(plan, provider))
    }

    pub(crate) fn from_plan(plan: InjectionPlan, provider: Arc<dyn SecretsProvider>) -> Self {
        let executor = Executor::new(
            Resolver::new(provider),
            plan.config.writer.clone(),
            plan.config.inject_failure_policy,
            plan.config.max_file_size.get(),
        );
        Self {
            config: plan.config,
            registry: plan.registry,
            executor,
            backoff: Backoff::default(),
        }
    }

    pub fn config(&self) -> &SecretManagerConfig {
        &self.config
    }

    pub fn sources(&self) -> Vec<AbsolutePath> {
        sources(self.registry.routes())
    }

    /// Resolves and writes every output, changed or not. `ignore` logs a
    /// failure and carries on, any other policy stops at the first one.
    pub async fn inject_all(&mut self) -> Result<(), SecretError> {
        self.registry.renew();
        self.reconcile(match self.config.inject_failure_policy {
            InjectFailurePolicy::Ignore => OnFailure::Continue,
            InjectFailurePolicy::Error | InjectFailurePolicy::Passthrough => OnFailure::Stop,
        })
        .await
    }

    async fn reconcile(&mut self, on_failure: OnFailure) -> Result<(), SecretError> {
        let changes = self.registry.plan();
        changes.conflicts.iter().for_each(report);

        let report = self.executor.run(changes, on_failure).await;
        for outcome in &report.outcomes {
            self.registry.record(outcome);
        }

        self.backoff.follow(self.stuck());
        report.failure.map_or(Ok(()), Err)
    }

    /// The files that wait for a further attempt.
    fn stuck(&self) -> BTreeSet<AbsolutePath> {
        let unsettled = self.registry.unsettled();
        self.registry.leftovers().chain(unsettled).collect()
    }
}

fn report(conflict: &Conflict) {
    let blocker: &dyn std::fmt::Display = match &conflict.blocker {
        Blocker::Claim(input) => input,
        Blocker::Tree(source) => source,
    };
    warn!(
        source = %conflict.blocked.input,
        destination = ?conflict.dest,
        held_by = %blocker,
        "destination is already taken; the source stays unpublished until it is free"
    );
}

/// An event only says where to look. What is published follows from the
/// disk.
#[async_trait]
impl EventHandler for SecretFileManager {
    fn watches(&self) -> Watches {
        let mut watches = Watches::default();
        for route in self.registry.routes().iter() {
            match route {
                Route::Tree { source, .. } => watches.tree(source.clone()),
                Route::File { source, .. } => watches.file(source.clone()),
                Route::Inline { .. } => {}
            }
        }
        watches
    }

    async fn handle(&mut self, changes: &Changes) -> Result<(), HandlerError> {
        let changed: Vec<AbsolutePath> = if changes.everything() {
            self.registry.renew();
            self.sources()
        } else {
            let routes = self.registry.routes();
            let affected: Vec<AbsolutePath> = changes
                .touched()
                .flat_map(|path| routes.affected_by(path.clone()))
                .collect();
            // A watched directory also reports files that no route reads.
            if affected.is_empty() {
                return Ok(());
            }
            affected
        };

        let surveys = tokio::task::spawn_blocking(move || {
            changed.into_iter().map(Survey::of).collect::<Vec<_>>()
        })
        .await;
        let surveys = match surveys {
            Ok(surveys) => surveys,
            Err(e) => {
                warn!(error = %e, "could not look at the changed sources");
                return Ok(());
            }
        };

        for survey in &surveys {
            for hidden in survey.unseen() {
                warn!(path = ?hidden, "could not look for templates here; keeping what is published");
            }
            self.registry.observe(survey);
        }
        self.backoff.retain(&self.stuck());

        // Failures are logged as they happen. None of them ends the watch.
        let _ = self.reconcile(OnFailure::Continue).await;
        Ok(())
    }

    fn retry_at(&self) -> Option<Instant> {
        self.backoff.due
    }

    async fn retry(&mut self) -> Result<(), HandlerError> {
        self.backoff.spend();
        self.registry.retry();
        let _ = self.reconcile(OnFailure::Continue).await;

        if self.backoff.exhausted() {
            let attempts = RETRIES.len();
            for path in self.registry.leftovers() {
                error!(
                    ?path,
                    attempts,
                    "could not remove an output; it stays until one of the sources changes"
                );
            }
            for path in self.registry.unsettled() {
                error!(
                    ?path,
                    attempts,
                    "could not bring an output up to date; it stays as it is until its source changes"
                );
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secrets::MemSize;
    use std::str::FromStr;

    #[test]
    fn structure_rejects_absolute_dest_inside_mapped_source() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("templates");
        std::fs::create_dir(&dir).unwrap();

        let inside = format!("{}/generated={{{{ bao://x }}}}", dir.display());
        let config = SecretManagerConfig {
            secrets: [format!("mapped/=@{}/", dir.display()), inside]
                .iter()
                .map(|s| s.parse().unwrap())
                .collect(),
            out: AbsolutePath::new("/out"),
            ..SecretManagerConfig::default()
        };

        assert!(matches!(
            InjectionPlan::new(config, []),
            Err(SecretError::Loop { .. })
        ));
    }

    #[test]
    fn test_size_parsing() {
        assert_eq!(MemSize::from_str("100").unwrap().bytes, 100);
        assert_eq!(MemSize::from_str("1k").unwrap().bytes, 1024);
        assert_eq!(MemSize::from_str("10M").unwrap().bytes, 10 * 1024 * 1024);
    }
}
