use crate::{
    cmd::config::inject::{InjectConfig, InjectMode},
    error::LocketError,
    events::{self, StoppableHandler},
    health::StatusFile,
    provider::Interruptible,
    secrets::{InjectionPlan, SecretError, SecretFileManager, SecretManagerConfig},
    watch::FsWatcher,
};
use std::sync::Arc;
use tokio_util::sync::CancellationToken;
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

/// `inject` only publishes files, so a configuration that binds none is a
/// mistake. Left alone it would write nothing and still report ready.
fn bound(manager: SecretManagerConfig) -> Result<SecretManagerConfig, SecretError> {
    if manager.secrets.is_empty() {
        return Err(SecretError::NoBindings);
    }
    Ok(manager)
}

fn withdraw(status: &StatusFile) {
    if let Err(e) = status.retract() {
        error!(error = %e, "failed to clear the status file of an earlier run");
    }
}

pub(super) async fn run(config: InjectConfig) -> Result<(), LocketError> {
    // Before anything can fail, so a start that fails never looks ready.
    if let Some(status) = &config.status_file {
        withdraw(status);
    }

    let manager = bound(config.manager)?;
    let plan = tokio::task::spawn_blocking(move || InjectionPlan::new(manager, []))
        .await
        .map_err(SecretError::Task)??;

    let stop = CancellationToken::new();
    let provider = Interruptible::new(config.provider.build().await?, stop.clone());

    let mut manager = SecretFileManager::from_plan(plan, Arc::new(provider));

    manager.inject_all().await?;

    if let Some(status) = &config.status_file {
        debug!("injection complete; creating status file");
        status.mark_ready()?;
    }

    match config.mode {
        InjectMode::OneShot => Ok(()),
        InjectMode::Park => {
            info!("parking... (ctrl-c to exit)");
            events::cancel_on_signal(stop.clone(), false);
            stop.cancelled().await;

            info!("shutdown complete");
            Ok(())
        }
        InjectMode::Watch => {
            events::cancel_on_signal(stop.clone(), false);
            let handler = StoppableHandler::new(manager, stop);
            let watcher = FsWatcher::new(config.debounce, handler);
            watcher.run().await?;
            Ok(())
        }
    }
}
