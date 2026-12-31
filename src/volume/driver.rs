//! The calls Docker makes on a volume plugin, and the wrapper that keeps
//! one running after its caller stopped waiting.

use super::error::PluginError;
use super::types::{DockerOptions, MountId, VolumeName};
use async_trait::async_trait;
use std::future::Future;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::oneshot;
use tokio_util::task::TaskTracker;
use tracing::{error, warn};

#[async_trait]
pub trait VolumeDriver: Send + Sync {
    async fn create(&self, name: VolumeName, opts: DockerOptions) -> Result<(), PluginError>;
    async fn remove(&self, name: &VolumeName) -> Result<(), PluginError>;
    async fn mount(&self, name: &VolumeName, id: &MountId) -> Result<PathBuf, PluginError>;
    async fn unmount(&self, name: &VolumeName, id: &MountId) -> Result<(), PluginError>;
    async fn path(&self, name: &VolumeName) -> Result<PathBuf, PluginError>;
    async fn list(&self) -> Result<Vec<super::api::VolumeInfo>, PluginError>;
    async fn get(&self, name: &VolumeName) -> Result<Option<super::api::VolumeInfo>, PluginError>;
}

/// A driver whose calls cannot be cancelled by dropping them.
///
/// Docker closes the connection when it stops waiting, which drops the
/// call. A call that changes a volume takes several steps: dropped half
/// way, it would leave the volume between two states with nothing to
/// finish the step. Each such call runs here in a task of its own. Calls
/// that only read are passed on as they are.
pub(super) struct Uncancellable<D: ?Sized> {
    driver: Arc<D>,
    /// The calls that are still running.
    calls: TaskTracker,
}

impl<D: ?Sized> Uncancellable<D> {
    pub(super) fn new(driver: Arc<D>) -> Self {
        Self {
            driver,
            calls: TaskTracker::new(),
        }
    }

    /// Waits until no call is running. A call still running when the
    /// process exits stops half way like one that was dropped.
    pub(super) async fn settled(&self) {
        self.calls.close();
        self.calls.wait().await;
    }

    async fn in_own_task<T, F>(&self, call: F) -> Result<T, PluginError>
    where
        F: Future<Output = Result<T, PluginError>> + Send + 'static,
        T: Send + 'static,
    {
        self.calls
            .spawn(call)
            .await
            .map_err(|e| PluginError::Internal(format!("the call did not finish: {e}")))?
    }
}

impl<D: ?Sized> Clone for Uncancellable<D> {
    fn clone(&self) -> Self {
        Self {
            driver: self.driver.clone(),
            calls: self.calls.clone(),
        }
    }
}

#[async_trait]
impl<D: VolumeDriver + ?Sized + 'static> VolumeDriver for Uncancellable<D> {
    async fn create(&self, name: VolumeName, opts: DockerOptions) -> Result<(), PluginError> {
        let driver = self.driver.clone();
        self.in_own_task(async move { driver.create(name, opts).await })
            .await
    }

    async fn remove(&self, name: &VolumeName) -> Result<(), PluginError> {
        let (driver, name) = (self.driver.clone(), name.clone());
        self.in_own_task(async move { driver.remove(&name).await })
            .await
    }

    /// Docker counts a mount it stopped waiting for as failed and never
    /// asks for its release, so a mount whose answer nobody takes is
    /// released here.
    async fn mount(&self, name: &VolumeName, id: &MountId) -> Result<PathBuf, PluginError> {
        let (driver, name, id) = (self.driver.clone(), name.clone(), id.clone());
        let (answer, waiting) = oneshot::channel();

        self.calls.spawn(async move {
            let mounted = driver.mount(&name, &id).await;
            if let Err(Ok(_)) = answer.send(mounted) {
                warn!(volume=%name, "Nobody waits for this mount any more. Releasing it");
                if let Err(e) = driver.unmount(&name, &id).await {
                    error!(volume=%name, "Failed to release the mount: {}", e);
                }
            }
        });

        waiting
            .await
            .map_err(|_| PluginError::Internal("the mount did not finish".into()))?
    }

    async fn unmount(&self, name: &VolumeName, id: &MountId) -> Result<(), PluginError> {
        let (driver, name, id) = (self.driver.clone(), name.clone(), id.clone());
        self.in_own_task(async move { driver.unmount(&name, &id).await })
            .await
    }

    async fn path(&self, name: &VolumeName) -> Result<PathBuf, PluginError> {
        self.driver.path(name).await
    }

    async fn list(&self) -> Result<Vec<super::api::VolumeInfo>, PluginError> {
        self.driver.list().await
    }

    async fn get(&self, name: &VolumeName) -> Result<Option<super::api::VolumeInfo>, PluginError> {
        self.driver.get(name).await
    }
}
