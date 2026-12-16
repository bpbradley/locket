use crate::cmd::config::exec::ExecConfig;
use crate::{
    binding::EnvSecret,
    env::{EnvManager, EnvPlan},
    error::LocketError,
    events::{EventHandler, FsEvent, HandlerError},
    path::AbsolutePath,
    process::ProcessManager,
    secrets::{InjectionPlan, SecretError, SecretFileManager, SecretManagerConfig},
    watch::FsWatcher,
};
use futures::future::BoxFuture;
use std::collections::HashSet;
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
async fn preflight(
    manager: SecretManagerConfig,
    env: Vec<EnvSecret>,
) -> Result<(InjectionPlan, EnvPlan), LocketError> {
    tokio::task::spawn_blocking(move || {
        let env = EnvPlan::new(env)?;
        let plan = InjectionPlan::new(manager)?.protect(env.files())?;
        Ok((plan, env))
    })
    .await
    .map_err(SecretError::Task)?
}

pub(super) async fn run(config: ExecConfig) -> Result<(), LocketError> {
    let mut env_secrets = config.env_overrides;
    env_secrets.extend(config.env_files);

    let max_file_size = config.manager.max_file_size;
    let (plan, env) = preflight(config.manager, env_secrets).await?;

    let provider = config.provider.build().await?;

    let env_manager = EnvManager::new(env, provider.clone()).with_limit(max_file_size);

    let interactive = config.interactive.unwrap_or(!config.watch);
    let command = config.cmd;
    let mut process = ProcessManager::new(env_manager, command, interactive, config.timeout);

    let files = SecretFileManager::from_plan(plan, provider);

    // Initial Start
    info!("resolving environment and starting process...");
    files.inject_all().await?;
    process.start().await?;

    let mut handler = ExecOrchestrator::new(process, files);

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
    process_paths: HashSet<AbsolutePath>,
}

impl ExecOrchestrator {
    pub fn new(process: ProcessManager, files: SecretFileManager) -> Self {
        let process_paths = process.paths().into_iter().collect();
        Self {
            process,
            files,
            process_paths,
        }
    }
}

#[async_trait::async_trait]
impl EventHandler for ExecOrchestrator {
    fn paths(&self) -> Vec<AbsolutePath> {
        let mut p = self.files.paths();
        p.extend(self.process.paths());
        p
    }

    async fn handle(&mut self, events: Vec<FsEvent>) -> Result<(), HandlerError> {
        let proc_events: Vec<FsEvent> = events
            .iter()
            .filter(|e| e.affects(|p| self.process_paths.contains(p)))
            .cloned()
            .collect();

        // SecretFileManager will ignore paths it does not manage.
        // so it's best to just pass all events
        self.files.handle(events).await?;

        // Handle Process Restarts
        if !proc_events.is_empty() {
            self.process.handle(proc_events).await?;
        }

        Ok(())
    }

    fn wait(&self) -> BoxFuture<'static, Result<(), HandlerError>> {
        // Lifecycle is dictated by the child process, not the files.
        self.process.wait()
    }

    async fn cleanup(&mut self) {
        self.process.cleanup().await;
    }
}
