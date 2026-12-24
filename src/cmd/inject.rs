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

    let provider = config.provider.build().await?;

    let mut manager = SecretFileManager::from_plan(plan, provider);

    manager.inject_all().await?;

    if let Some(status) = &config.status_file {
        debug!("injection complete; creating status file");
        status.mark_ready()?;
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
