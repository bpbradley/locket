use crate::cmd::config::exec::ExecConfig;
use crate::{
    binding::EnvSecret,
    env::{EnvManager, EnvPlan},
    error::LocketError,
    events::{self, Changes, EventHandler, HandlerError, StoppableHandler, Watches},
    process::ProcessManager,
    provider::{Interruptible, SecretsProvider},
    secrets::{InjectionPlan, SecretError, SecretFileManager, SecretManagerConfig},
    watch::FsWatcher,
};
use futures::future::BoxFuture;
use std::sync::Arc;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info};

pub async fn exec(config: ExecConfig) -> Result<(), LocketError> {
    config.logger.init()?;
    info!(
        "Starting locket v{} `exec` service ",
        env!("CARGO_PKG_VERSION")
    );
    debug!("effective config: {:#?}", config);

    run(config).await
}

/// Nothing on disk has changed when this fails.
async fn plan(
    manager: SecretManagerConfig,
    env: Vec<EnvSecret>,
) -> Result<(InjectionPlan, EnvPlan), LocketError> {
    tokio::task::spawn_blocking(move || {
        let env = EnvPlan::new(env)?;
        let plan = InjectionPlan::new(manager, env.files())?;
        Ok((plan, env))
    })
    .await
    .map_err(SecretError::Task)?
}

pub(super) async fn run(config: ExecConfig) -> Result<(), LocketError> {
    let max_file_size = config.manager.max_file_size.get();
    let (plan, env) = plan(config.manager, config.env).await?;

    let stop = CancellationToken::new();
    let provider = Interruptible::new(config.provider.build().await?, stop.clone());
    let provider: Arc<dyn SecretsProvider> = Arc::new(provider);

    let env_manager = EnvManager::new(env, provider.clone()).with_limit(max_file_size);

    let interactive = config.interactive.unwrap_or(!config.watch);
    let command = config.cmd;
    let mut process = ProcessManager::new(env_manager, command, interactive, config.timeout);

    let mut files = SecretFileManager::from_plan(plan, provider);

    // Initial Start
    info!("resolving environment and starting process...");
    files.inject_all().await?;
    process.start().await?;

    events::cancel_on_signal(stop.clone(), interactive);
    let mut handler = StoppableHandler::new(ExecOrchestrator::new(process, files), stop);

    // Execution Mode Branch
    if config.watch {
        let watcher = FsWatcher::new(config.debounce, handler);
        // Watcher gives ownership of the handler back when it exits
        // so we can clean up properly.
        handler = watcher.run().await?;
        handler.cleanup().await;
        info!("watch loop terminated gracefully");
        Ok(())
    } else {
        let result = handler.wait().await;
        handler.cleanup().await;
        result.map_err(LocketError::from)
    }
}

struct ExecOrchestrator {
    process: ProcessManager,
    files: SecretFileManager,
}

impl ExecOrchestrator {
    pub fn new(process: ProcessManager, files: SecretFileManager) -> Self {
        Self { process, files }
    }
}

#[async_trait::async_trait]
impl EventHandler for ExecOrchestrator {
    fn watches(&self) -> Watches {
        let mut watches = self.files.watches();
        watches.merge(self.process.watches());
        watches
    }

    /// Each handler picks the paths it reads out of the batch.
    async fn handle(&mut self, changes: &Changes) -> Result<(), HandlerError> {
        self.files.handle(changes).await?;
        self.process.handle(changes).await
    }

    fn wait(&self) -> BoxFuture<'static, Result<(), HandlerError>> {
        // Lifecycle is dictated by the child process, not the files.
        self.process.wait()
    }

    fn retry_at(&self) -> Option<Instant> {
        let (files, process) = (self.files.retry_at(), self.process.retry_at());
        files.into_iter().chain(process).min()
    }

    /// Called at the earlier of two times, so only for whoever is due.
    async fn retry(&mut self) -> Result<(), HandlerError> {
        if is_due(&self.files) {
            self.files.retry().await?;
        }
        if is_due(&self.process) {
            self.process.retry().await?;
        }
        Ok(())
    }

    async fn cleanup(&mut self) {
        self.process.cleanup().await;
    }
}

fn is_due(handler: &impl EventHandler) -> bool {
    handler.retry_at().is_some_and(|at| at <= Instant::now())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::FsEvent;
    use crate::path::AbsolutePath;
    use crate::process::ShellCommand;
    use crate::testing::{Fixture, MockProvider, wait_for_content};
    use std::time::Duration;

    #[tokio::test]
    async fn an_environment_that_could_not_be_reloaded_is_tried_again_when_it_is_due() {
        let fx = Fixture::new();
        let env_file = fx.write("app.env", "FOO=1\n");
        let starts = fx.root().join("starts");
        let provider = Arc::new(MockProvider::new([("test:user", "admin")]));

        let plan = EnvPlan::new(vec![format!("@{}", env_file.display()).parse().unwrap()]).unwrap();
        let record_start = format!("echo \"$FOO\" >> {}; exec sleep 30", starts.display());
        let mut process = ProcessManager::new(
            EnvManager::new(plan, provider.clone()),
            ShellCommand::new("sh".into(), vec!["-c".into(), record_start]),
            false,
            Duration::from_secs(5),
        );
        process.start().await.unwrap();
        wait_for_content(&starts, Some("1\n")).await;
        let files = SecretFileManager::new(fx.config(&[]), provider.clone()).unwrap();
        let mut handler = ExecOrchestrator::new(process, files);

        provider.set_outage(true);
        std::fs::write(&env_file, "FOO=test:user\n").unwrap();
        let changed = Changes::from_iter([FsEvent::Changed(AbsolutePath::new(&env_file))]);
        handler.handle(&changed).await.unwrap();
        provider.set_outage(false);
        let due = handler.retry_at().expect("a further attempt is made");

        handler.retry().await.unwrap();
        assert_eq!(provider.fetch_calls(), 1, "nothing is due yet");

        tokio::time::sleep_until(due).await;
        handler.retry().await.unwrap();
        wait_for_content(&starts, Some("1\nadmin\n")).await;
        assert_eq!(handler.retry_at(), None);
        handler.cleanup().await;
    }
}
