//! Secret file management.
//!
//! [`InjectionPlan`] validates a configuration. [`SecretFileManager`] keeps
//! its outputs in line with its sources.

use crate::events::{Changes, EventHandler, Handled, HandlerError, Watches};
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
use std::sync::Arc;
use tracing::warn;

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

/// Keeps the outputs of a configuration in line with its sources: the
/// registry plans, the executor carries out, the registry records.
pub struct SecretFileManager {
    config: SecretManagerConfig,
    registry: Registry,
    executor: Executor,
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

    /// Failures are logged as they happen. None of them ends the watch.
    async fn catch_up(&mut self) {
        let _ = self.reconcile(OnFailure::Continue).await;
    }

    async fn reconcile(&mut self, on_failure: OnFailure) -> Result<(), SecretError> {
        let changes = self.registry.plan();
        changes.conflicts.iter().for_each(report);

        let report = self.executor.run(changes, on_failure).await;
        for outcome in &report.outcomes {
            self.registry.record(outcome);
        }
        report.failure.map_or(Ok(()), Err)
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

    async fn handle(&mut self, changes: &Changes) -> Result<Handled, HandlerError> {
        let changed: Vec<AbsolutePath> = if changes.everything() {
            self.registry.renew();
            self.sources()
        } else {
            let routes = self.registry.routes();
            let affected: Vec<AbsolutePath> = changes
                .outermost()
                .flat_map(|path| routes.affected_by(path.clone()))
                .collect();
            // A watched directory also reports files that no route reads.
            if affected.is_empty() {
                return Ok(Handled::Ignored);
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
                return Ok(Handled::Acted);
            }
        };

        for survey in &surveys {
            for hidden in survey.unseen() {
                warn!(path = ?hidden, "could not look for templates here; keeping what is published");
            }
            self.registry.observe(survey);
        }

        self.catch_up().await;
        Ok(Handled::Acted)
    }

    fn unfinished(&self) -> bool {
        self.registry.unfinished()
    }

    async fn retry(&mut self) -> Result<(), HandlerError> {
        self.catch_up().await;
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
