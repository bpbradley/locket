//! Secret file management.
//!
//! [`InjectionPlan`] validates a configuration. [`SecretFileManager`] keeps
//! its outputs in line with its sources.

use crate::events::{Changes, EventHandler, HandlerError, Watches};
use crate::path::{AbsolutePath, ConfinedPath};
use crate::provider::SecretsProvider;
use crate::secrets::SecretError;
use crate::secrets::config::{InjectFailurePolicy, SecretManagerConfig};
use crate::secrets::executor::{Executor, OnFailure};
use crate::secrets::footprint::Footprint;
use crate::secrets::registry::{Conflict, Registry, Rival};
use crate::secrets::resolve::Resolver;
use crate::secrets::route::{Destination, Origin, Routes};
use crate::source::Survey;
use async_trait::async_trait;
use std::sync::Arc;
use std::time::Duration;
use tokio::time::Instant;
use tracing::{error, warn};

/// Building a plan reads the configured sources but needs no provider and
/// writes nothing.
pub(crate) struct InjectionPlan {
    config: SecretManagerConfig,
    registry: Registry,
    footprint: Footprint,
}

impl InjectionPlan {
    pub(crate) fn new(config: SecretManagerConfig) -> Result<Self, SecretError> {
        let routes = Routes::lower(&config.secrets, &config.out)?;

        let mut footprint = Footprint::default();
        // Only template directories conflict with the unused output root,
        // so without any there is no reason to look it up.
        if routes
            .iter()
            .any(|route| matches!(route.origin(), Origin::Tree(_)))
        {
            footprint.reserve(&config.out)?;
        }
        for route in routes.iter() {
            match route.origin() {
                Origin::Tree(source) => {
                    footprint.read_tree(source)?;
                    footprint.write_tree(route.dest().place())?;
                }
                Origin::File(source) => footprint.read_file(source)?,
                Origin::Inline(_) => {}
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

        Self {
            config,
            registry,
            footprint,
        }
        .unconflicted()
    }

    /// Rejects the plan if it writes over `inputs`, files the same
    /// invocation reads for another purpose.
    #[cfg(feature = "exec")]
    pub(crate) fn protect<'a>(
        mut self,
        inputs: impl IntoIterator<Item = &'a crate::path::CanonicalPath>,
    ) -> Result<Self, SecretError> {
        for input in inputs {
            self.footprint.read_file(input)?;
        }
        Ok(self)
    }

    /// Rejects the plan if `file`, which the same invocation writes for
    /// `purpose`, would land on one of the plan's inputs or outputs.
    pub(crate) fn claim(
        mut self,
        file: &AbsolutePath,
        purpose: &'static str,
    ) -> Result<Self, SecretError> {
        let dest = Destination::new(ConfinedPath::beside(file.clone()))?;
        self.footprint.write_file(dest.place())?;
        self.registry.reserve(dest.place().clone(), purpose);
        self.unconflicted()
    }

    /// A plan is only valid when every claim can publish.
    fn unconflicted(self) -> Result<Self, SecretError> {
        match self.registry.conflicts().into_iter().next() {
            Some(conflict) => Err(conflict.into()),
            None => Ok(self),
        }
    }
}

fn sources(routes: &Routes) -> Vec<AbsolutePath> {
    routes
        .sources()
        .into_iter()
        .map(|source| source.clone().into())
        .collect()
}

/// How long to wait before each further attempt at a removal that failed.
/// Once they are used up, the file stays until one of the sources changes.
pub(super) const REMOVAL_RETRIES: [Duration; 4] = [
    Duration::from_secs(1),
    Duration::from_secs(10),
    Duration::from_secs(60),
    Duration::from_secs(600),
];

/// Spaces out the further attempts at removals that failed. They run on a
/// timer, because nothing may happen on disk to prompt another look.
#[derive(Debug, Default)]
struct Backoff {
    spent: usize,
    due: Option<Instant>,
}

impl Backoff {
    /// Keeps an attempt that is already scheduled.
    fn schedule(&mut self) {
        if self.due.is_none() {
            self.due = REMOVAL_RETRIES
                .get(self.spent)
                .map(|delay| Instant::now() + *delay);
        }
    }

    fn spend(&mut self) {
        self.due = None;
        self.spent += 1;
    }

    fn exhausted(&self) -> bool {
        self.due.is_none() && self.spent >= REMOVAL_RETRIES.len()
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
        Ok(Self::from_plan(InjectionPlan::new(config)?, provider))
    }

    pub(crate) fn from_plan(plan: InjectionPlan, provider: Arc<dyn SecretsProvider>) -> Self {
        let executor = Executor::new(
            Resolver::new(provider),
            plan.config.writer.clone(),
            plan.config.inject_failure_policy,
            plan.config.max_file_size,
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

        if self.registry.leftovers().next().is_some() {
            self.backoff.schedule();
        } else {
            self.backoff = Backoff::default();
        }
        report.failure.map_or(Ok(()), Err)
    }
}

fn report(conflict: &Conflict) {
    let rival: &dyn std::fmt::Display = match &conflict.rival {
        Rival::Claim(input) => input,
        Rival::Tree(source) => source,
        Rival::Reserved(purpose) => purpose,
    };
    warn!(
        source = %conflict.contender.input,
        destination = ?conflict.dest,
        held_by = %rival,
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
            match route.origin() {
                Origin::Tree(dir) => watches.tree(dir.clone()),
                Origin::File(file) => watches.file(file),
                Origin::Inline(_) => {}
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

        // Failures are logged as they happen. None of them ends the watch.
        let _ = self.reconcile(OnFailure::Continue).await;
        Ok(())
    }

    fn retry_at(&self) -> Option<Instant> {
        self.backoff.due
    }

    async fn retry(&mut self) -> Result<(), HandlerError> {
        self.backoff.spend();
        let _ = self.reconcile(OnFailure::Continue).await;

        if self.backoff.exhausted() {
            for path in self.registry.leftovers() {
                error!(
                    ?path,
                    attempts = REMOVAL_RETRIES.len(),
                    "could not remove an output; it stays until one of the sources changes"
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
            InjectionPlan::new(config),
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
