use crate::{
    cmd::config::inject::{InjectConfig, InjectMode},
    error::LocketError,
    events,
    health::StatusFile,
    secrets::{InjectionPlan, SecretError, SecretFileManager, SecretManagerConfig},
    watch::FsWatcher,
};
use tracing::{debug, error, info};

pub async fn inject(config: InjectConfig) -> Result<(), LocketError> {
    config.logger.init()?;
    info!(
        "Starting locket v{} `run` service ",
        env!("CARGO_PKG_VERSION")
    );
    debug!("effective config: {:#?}", config);

    run(config).await
}

/// Checks everything the invocation reads and writes against each other.
/// Nothing on disk has changed when this fails.
async fn preflight(
    manager: SecretManagerConfig,
    status: Option<StatusFile>,
) -> Result<InjectionPlan, SecretError> {
    tokio::task::spawn_blocking(move || {
        let plan = InjectionPlan::new(manager)?;
        match status {
            Some(status) => plan.claim(status.path(), "status file"),
            None => Ok(plan),
        }
    })
    .await?
}

pub(super) async fn run(config: InjectConfig) -> Result<(), LocketError> {
    let plan = preflight(config.manager, config.status_file.clone()).await?;

    if let Some(status) = &config.status_file {
        debug!("clearing existing status file at startup");
        status.clear().unwrap_or_else(|e| {
            error!(error=%e, "failed to clear status file on startup");
        });
    }

    let provider = config.provider.build().await?;

    let mut manager = SecretFileManager::from_plan(plan, provider);

    manager.inject_all().await?;

    if let Some(status) = &config.status_file {
        debug!("injection complete; creating status file");
        status.mark_ready().map_err(SecretError::Write)?;
    }

    match config.mode {
        InjectMode::OneShot => Ok(()),
        InjectMode::Park => {
            info!("parking... (ctrl-c to exit)");
            events::wait_for_signal(false).await;

            info!("shutdown complete");
            Ok(())
        }
        InjectMode::Watch => {
            let watcher = FsWatcher::new(config.debounce, manager);
            watcher.run().await?;
            Ok(())
        }
    }
}
