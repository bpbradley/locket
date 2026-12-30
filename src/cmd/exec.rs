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
        self.files.retry_at()
    }

    async fn retry(&mut self) -> Result<(), HandlerError> {
        self.files.retry().await
    }

    async fn cleanup(&mut self) {
        self.process.cleanup().await;
    }
}
