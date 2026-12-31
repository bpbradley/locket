//! Kernel-facing mount operations for volumes.

use super::config::MountConfig;
use super::error::PluginError;
use crate::error::LocketError;
use crate::path::AbsolutePath;
use crate::write::FsOwner;
use async_trait::async_trait;
use nix::errno::Errno;
use nix::mount::{MntFlags, MsFlags, mount, umount2};
use nix::unistd::chown;
use std::os::unix::fs::MetadataExt;
use tracing::{info, warn};

#[async_trait]
pub(super) trait Mounter: Send + Sync {
    /// Mounts a fresh filesystem at `target`, creating the directory.
    async fn mount(&self, target: &AbsolutePath, config: &MountConfig) -> Result<(), PluginError>;

    async fn chown(&self, target: &AbsolutePath, owner: FsOwner) -> Result<(), PluginError>;

    /// Releases every mount layered at `target` and removes the directory.
    async fn unmount(&self, target: &AbsolutePath) -> Result<(), PluginError>;

    async fn is_mounted(&self, target: &AbsolutePath) -> bool;
}

pub(super) struct TmpfsMounter;

const TMPFS: &str = "tmpfs";

async fn blocking<T, F>(task: F) -> Result<T, PluginError>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    tokio::task::spawn_blocking(task)
        .await
        .map_err(|e| PluginError::Internal(format!("Join error: {e}")))
}

/// The size is given in plain bytes: the kernel takes `k`, `m` and `g`
/// after the number and refuses anything else
pub(super) fn tmpfs_options(config: &MountConfig) -> String {
    format!("size={},mode={}", config.size.get().bytes, config.mode)
}

#[async_trait]
impl Mounter for TmpfsMounter {
    async fn mount(&self, target: &AbsolutePath, config: &MountConfig) -> Result<(), PluginError> {
        if !tokio::fs::try_exists(target).await.unwrap_or(false) {
            tokio::fs::create_dir_all(target)
                .await
                .map_err(LocketError::Io)?;
        }

        let target = target.clone();
        let flags: MsFlags = config.flags.clone().into();
        let data = tmpfs_options(config);

        blocking(move || {
            mount(
                Some(TMPFS),
                target.as_path(),
                Some(TMPFS),
                flags,
                Some(data.as_str()),
            )
        })
        .await?
        .map_err(|e| PluginError::Internal(format!("Mount failed: {e}")))
    }

    async fn chown(&self, target: &AbsolutePath, owner: FsOwner) -> Result<(), PluginError> {
        let target = target.clone();
        let (uid, gid) = owner.as_nix();

        blocking(move || chown(target.as_path(), Some(uid), Some(gid)))
            .await?
            .map_err(|e| PluginError::Internal(format!("Chown failed: {e}")))
    }

    async fn unmount(&self, target: &AbsolutePath) -> Result<(), PluginError> {
        let path = target.clone();

        // A target can carry several stacked mounts. Unwind them all:
        // EINVAL reports that nothing is mounted there any more.
        blocking(move || {
            let mut layers = 0;
            loop {
                match umount2(path.as_path(), MntFlags::empty()) {
                    Ok(()) => layers += 1,
                    Err(Errno::EINVAL) => {
                        if layers > 0 {
                            info!("Volume unmounted with {layers} layers.");
                        }
                        return Ok(());
                    }
                    Err(e) => return Err(e),
                }
            }
        })
        .await?
        .map_err(|e| PluginError::Internal(format!("Unmount failed: {e}")))?;

        if tokio::fs::try_exists(target).await.unwrap_or(false)
            && let Err(e) = tokio::fs::remove_dir(target).await
        {
            warn!("Failed to remove directory {:?}: {}", target, e);
        }

        Ok(())
    }

    async fn is_mounted(&self, target: &AbsolutePath) -> bool {
        let path = target.clone();

        // A tmpfs mount lives on a different device than its parent
        // directory. This stops holding if bind mounts are ever supported.
        blocking(move || {
            let Ok(own) = std::fs::metadata(path.as_path()) else {
                return false;
            };
            let Some(parent) = path.as_path().parent() else {
                return true;
            };
            std::fs::metadata(parent).is_ok_and(|parent| own.dev() != parent.dev())
        })
        .await
        .unwrap_or(false)
    }
}
