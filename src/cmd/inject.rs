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

/// Nothing on disk has changed when this fails, except that the status
/// file of an earlier run is withdrawn so a failed start never looks ready.
/// It is left alone only when its own path is unsafe.
async fn preflight(
    manager: SecretManagerConfig,
    status: Option<StatusFile>,
) -> Result<InjectionPlan, SecretError> {
    tokio::task::spawn_blocking(move || {
        let plan = bound(manager).and_then(InjectionPlan::new);
        let Some(status) = status else {
            return plan;
        };
        let plan = match plan {
            Ok(plan) => plan.claim(status.path(), "status file")?,
            Err(e) => {
                withdraw(&status);
                return Err(e);
            }
        };
        withdraw(&status);
        Ok(plan)
    })
    .await?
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
    let plan = preflight(config.manager, config.status_file.clone()).await?;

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
