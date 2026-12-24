//! The volumes known to the plugin and their runtime state.

use super::{
    api::VolumeInfo,
    config::{VolumeArgs, VolumeSpec},
    driver::VolumeDriver,
    error::PluginError,
    mount::{Mounter, TmpfsMounter},
    providers::{ProviderSource, SharedProviders},
    types::{DockerOptions, MountId, VolumeName},
};
use crate::{
    config::Overlay,
    error::LocketError,
    events::StoppableHandler,
    path::{AbsolutePath, CanonicalPath},
    secrets::{InjectionPlan, SecretError, SecretFileManager},
    watch::FsWatcher,
};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{Mutex, RwLock, watch};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::{error, info, warn};

const WATCH_DEBOUNCE: Duration = Duration::from_millis(500);

/// The persisted identity of a volume. Driver options are kept exactly as
/// Docker supplied them, so options the current parser rejects survive a
/// restart and the volume can still be listed, retried and removed.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct VolumeRecord {
    name: VolumeName,
    created_at: DateTime<Utc>,
    options: DockerOptions,
    /// The mounts Docker has not released yet. Saved so that a restart
    /// neither cuts off a container nor keeps a mount that nobody uses.
    #[serde(default)]
    consumers: BTreeSet<MountId>,
}

struct WatcherHandle {
    task: JoinHandle<()>,
    token: CancellationToken,
}

impl WatcherHandle {
    async fn stop(self) {
        self.token.cancel();
        let _ = self.task.await;
    }
}

struct ActiveResources {
    watcher: Option<WatcherHandle>,
}

/// Whether a volume's secrets are being served. Says nothing about whether
/// a filesystem is mounted: a mount can outlive the plugin process.
enum VolumeLifecycle {
    Idle,
    Provisioning(watch::Sender<()>),
    Ready(ActiveResources),
}

struct Volume {
    record: VolumeRecord,
    mountpoint: AbsolutePath,
    state: VolumeLifecycle,
}

impl Volume {
    fn to_info(&self) -> VolumeInfo {
        VolumeInfo {
            name: self.record.name.to_string(),
            mountpoint: self.mountpoint.display().to_string(),
            created_at: self.record.created_at.to_rfc3339(),
        }
    }
}

pub struct VolumeRegistry {
    state_file: AbsolutePath,
    runtime_dir: CanonicalPath,
    defaults: VolumeArgs,
    mounter: Arc<dyn Mounter>,
    providers: Arc<dyn ProviderSource>,
    volumes: RwLock<HashMap<VolumeName, Arc<RwLock<Volume>>>>,
    /// Held while the state file is written, so that saves never interleave.
    saving: Mutex<()>,
}

impl VolumeRegistry {
    pub async fn new(
        state_dir: AbsolutePath,
        runtime_dir: AbsolutePath,
        defaults: VolumeArgs,
    ) -> Result<Self, LocketError> {
        Self::with_backends(
            state_dir,
            runtime_dir,
            defaults,
            Arc::new(TmpfsMounter),
            Arc::new(SharedProviders::default()),
        )
        .await
    }

    pub(super) async fn with_backends(
        state_dir: AbsolutePath,
        runtime_dir: AbsolutePath,
        defaults: VolumeArgs,
        mounter: Arc<dyn Mounter>,
        providers: Arc<dyn ProviderSource>,
    ) -> Result<Self, LocketError> {
        if let Err(e) = tokio::fs::create_dir_all(&runtime_dir).await {
            warn!("Failed to create runtime dir {:?}: {}", runtime_dir, e);
        }

        let registry = Self {
            state_file: state_dir.join("state.json"),
            runtime_dir: runtime_dir.canonicalize()?,
            defaults,
            mounter,
            providers,
            volumes: RwLock::new(HashMap::new()),
            saving: Mutex::new(()),
        };
        registry.load().await;
        Ok(registry)
    }

    fn mountpoint(&self, name: &VolumeName) -> AbsolutePath {
        self.runtime_dir.join(name.as_str())
    }

    fn settings(&self, options: &DockerOptions) -> Result<VolumeSpec, PluginError> {
        let invalid = |e: LocketError| PluginError::Validation(e.to_string());
        let args = VolumeArgs::try_from(options).map_err(invalid)?;
        self.defaults
            .clone()
            .overlay(args)
            .try_into()
            .map_err(invalid)
    }

    async fn plan(
        spec: &VolumeSpec,
        mountpoint: &AbsolutePath,
    ) -> Result<InjectionPlan, PluginError> {
        Self::try_plan(spec, mountpoint)
            .await?
            .map_err(|e| PluginError::Validation(e.to_string()))
    }

    /// A source that is absent now may exist by mount time, so absence is
    /// determined at provisioning time.
    async fn accept(spec: &VolumeSpec, mountpoint: &AbsolutePath) -> Result<(), PluginError> {
        match Self::try_plan(spec, mountpoint).await? {
            Ok(_) => Ok(()),
            Err(SecretError::SourceMissing(path)) => {
                warn!(?path, "volume source does not exist yet");
                Ok(())
            }
            Err(e) => Err(PluginError::Validation(e.to_string())),
        }
    }

    async fn try_plan(
        spec: &VolumeSpec,
        mountpoint: &AbsolutePath,
    ) -> Result<Result<InjectionPlan, SecretError>, PluginError> {
        let config = spec.manager_config(mountpoint.clone());
        tokio::task::spawn_blocking(move || InjectionPlan::new(config, []))
            .await
            .map_err(|e| PluginError::Internal(format!("Join error: {e}")))
    }

    async fn saved_records(&self) -> Vec<VolumeRecord> {
        let data = match tokio::fs::read_to_string(&self.state_file).await {
            Ok(data) => data,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Vec::new(),
            Err(e) => {
                error!(path=?self.state_file, "Failed to read saved volumes: {}", e);
                return Vec::new();
            }
        };

        serde_json::from_str(&data).unwrap_or_else(|e| {
            error!(path=?self.state_file, "Failed to parse saved volumes: {}", e);
            Vec::new()
        })
    }

    async fn load(&self) {
        let mut volumes = self.volumes.write().await;

        for record in self.saved_records().await {
            let mut volume = Volume {
                mountpoint: self.mountpoint(&record.name),
                record,
                state: VolumeLifecycle::Idle,
            };
            let name = &volume.record.name;

            let valid = match self.settings(&volume.record.options) {
                Ok(_) => true,
                Err(e) => {
                    warn!(volume=%name, "Saved options are invalid. The volume cannot be mounted until they validate: {}", e);
                    false
                }
            };

            if !self.mounter.is_mounted(&volume.mountpoint).await {
                // Without a mount there is nothing left to consume.
                volume.record.consumers.clear();
            } else if volume.record.consumers.is_empty() {
                info!(volume=%name, "Releasing a mount that no container uses");
                if let Err(e) = self.mounter.unmount(&volume.mountpoint).await {
                    warn!(volume=%name, "Failed to release unused mount: {}", e);
                }
            } else if valid {
                info!(volume=%name, "Recovered existing mount");
                match self.provision(&volume).await {
                    Ok(resources) => volume.state = VolumeLifecycle::Ready(resources),
                    Err(e) => warn!(volume=%name, "Failed to resume recovered mount: {}", e),
                }
            } else {
                warn!(volume=%name, "Leaving existing mount as it is");
            }

            volumes.insert(name.clone(), Arc::new(RwLock::new(volume)));
        }
    }

    async fn persist(&self) -> Result<(), PluginError> {
        let _saving = self.saving.lock().await;
        let lock = self.volumes.read().await;
        let mut list = Vec::with_capacity(lock.len());
        for v in lock.values() {
            list.push(v.read().await.record.clone());
        }
        drop(lock);

        let json = serde_json::to_string_pretty(&list).map_err(PluginError::Json)?;

        let tmp = self.state_file.with_extension("tmp");
        tokio::fs::write(&tmp, json).await?;
        tokio::fs::rename(&tmp, &self.state_file).await?;
        Ok(())
    }

    async fn find(&self, name: &VolumeName) -> Result<Arc<RwLock<Volume>>, PluginError> {
        self.volumes
            .read()
            .await
            .get(name)
            .cloned()
            .ok_or(PluginError::NotFound)
    }

    /// A mount acquired by this attempt is released again if a later step
    /// fails. A mount that was already present is left alone, since containers
    /// may be using it.
    async fn provision(&self, vol: &Volume) -> Result<ActiveResources, PluginError> {
        let spec = self.settings(&vol.record.options)?;
        let plan = Self::plan(&spec, &vol.mountpoint).await?;

        info!(volume=%vol.record.name, "Provisioning volume resources");

        let newly_mounted = !self.mounter.is_mounted(&vol.mountpoint).await;
        if newly_mounted {
            self.mounter.mount(&vol.mountpoint, &spec.mount).await?;
        }

        let served = self
            .serve(&spec, plan, &vol.mountpoint, newly_mounted)
            .await;

        match served {
            Err(cause) if newly_mounted => match self.mounter.unmount(&vol.mountpoint).await {
                Ok(()) => Err(cause),
                Err(cleanup) => Err(PluginError::Rollback {
                    cause: Box::new(cause),
                    cleanup: Box::new(cleanup),
                }),
            },
            served => served,
        }
    }

    async fn serve(
        &self,
        spec: &VolumeSpec,
        plan: InjectionPlan,
        mountpoint: &AbsolutePath,
        newly_mounted: bool,
    ) -> Result<ActiveResources, PluginError> {
        if newly_mounted && let Some(owner) = spec.writer.get_user() {
            self.mounter.chown(mountpoint, *owner).await?;
        }

        let provider = self.providers.provider(&spec.provider).await?;
        let mut manager = SecretFileManager::from_plan(plan, provider);

        manager.inject_all().await.map_err(LocketError::Secret)?;

        let watcher = spec.watch.then(|| {
            let token = CancellationToken::new();
            let handler = StoppableHandler::new(manager, token.clone());
            let watcher = FsWatcher::new(WATCH_DEBOUNCE, handler);

            let task = tokio::spawn(async move {
                if let Err(e) = watcher.run().await {
                    error!("Watcher failed: {}", e);
                }
            });
            WatcherHandle { task, token }
        });

        Ok(ActiveResources { watcher })
    }

    /// Records `id` as a consumer, provisioning the volume if nothing
    /// serves it yet.
    async fn attach(&self, name: &VolumeName, id: &MountId) -> Result<PathBuf, PluginError> {
        let vol_arc = self.find(name).await?;

        loop {
            let mut vol = vol_arc.write().await;

            match &vol.state {
                VolumeLifecycle::Ready(_) => {}

                VolumeLifecycle::Provisioning(tx) => {
                    let mut rx = tx.subscribe();
                    drop(vol);
                    let _ = rx.changed().await;
                    continue;
                }

                VolumeLifecycle::Idle => {
                    let (tx, _) = watch::channel(());
                    vol.state = VolumeLifecycle::Provisioning(tx);

                    // Replacing the state drops the channel on either
                    // outcome, which wakes every waiter.
                    match self.provision(&vol).await {
                        Ok(resources) => vol.state = VolumeLifecycle::Ready(resources),
                        Err(e) => {
                            vol.state = VolumeLifecycle::Idle;
                            return Err(e);
                        }
                    }
                }
            }

            vol.record.consumers.insert(id.clone());
            return Ok(vol.mountpoint.to_path_buf());
        }
    }

    /// Forgets the consumer `id` and releases the volume when it was the
    /// last one.
    async fn detach(&self, name: &VolumeName, id: &MountId) -> Result<(), PluginError> {
        let vol_arc = self.find(name).await?;
        let mut vol = vol_arc.write().await;

        vol.record.consumers.remove(id);
        if !vol.record.consumers.is_empty() {
            return Ok(());
        }
        self.release(&mut vol).await
    }

    /// Stops serving `vol` and unmounts it.
    async fn release(&self, vol: &mut Volume) -> Result<(), PluginError> {
        if let VolumeLifecycle::Ready(active) =
            std::mem::replace(&mut vol.state, VolumeLifecycle::Idle)
            && let Some(watcher) = active.watcher
        {
            watcher.stop().await;
        }

        if self.mounter.is_mounted(&vol.mountpoint).await {
            info!(volume=%vol.record.name, "Releasing volume mount");
            self.mounter.unmount(&vol.mountpoint).await?;
        }
        Ok(())
    }
}

#[async_trait]
impl VolumeDriver for VolumeRegistry {
    async fn create(&self, name: VolumeName, opts: DockerOptions) -> Result<(), PluginError> {
        let mountpoint = self.mountpoint(&name);
        let spec = self.settings(&opts)?;
        Self::accept(&spec, &mountpoint).await?;

        let mut lock = self.volumes.write().await;
        if lock.contains_key(&name) {
            return Ok(());
        }

        let volume = Volume {
            record: VolumeRecord {
                name: name.clone(),
                created_at: Utc::now(),
                options: opts,
                consumers: BTreeSet::new(),
            },
            mountpoint,
            state: VolumeLifecycle::Idle,
        };
        lock.insert(name, Arc::new(RwLock::new(volume)));
        drop(lock);

        self.persist().await
    }

    async fn remove(&self, name: &VolumeName) -> Result<(), PluginError> {
        let vol_arc = self.find(name).await?;

        {
            let mut vol = vol_arc.write().await;
            if matches!(vol.state, VolumeLifecycle::Provisioning(_)) {
                return Err(PluginError::InUse);
            }

            // Docker removes a volume only once no container uses it, so a
            // consumer still on record never sent its unmount.
            if !vol.record.consumers.is_empty() {
                warn!(volume=%vol.record.name, "Removing a volume whose mounts were never released");
                vol.record.consumers.clear();
            }
            self.release(&mut vol).await?;
        }

        self.volumes.write().await.remove(name);

        self.persist().await
    }

    async fn mount(&self, name: &VolumeName, id: &MountId) -> Result<PathBuf, PluginError> {
        let path = self.attach(name, id).await?;

        // A consumer that is not on record would lose its mount at the next
        // start, so the mount only succeeds once it is saved.
        if let Err(e) = self.persist().await {
            if let Err(cleanup) = self.detach(name, id).await {
                error!(volume=%name, "Failed to release unsaved mount: {}", cleanup);
            }
            return Err(e);
        }
        Ok(path)
    }

    async fn unmount(&self, name: &VolumeName, id: &MountId) -> Result<(), PluginError> {
        let released = self.detach(name, id).await;
        if let Err(e) = self.persist().await {
            error!(volume=%name, "Failed to save released mount: {}", e);
        }
        released
    }

    async fn path(&self, name: &VolumeName) -> Result<PathBuf, PluginError> {
        let vol_arc = self.find(name).await?;
        let vol = vol_arc.read().await;
        Ok(vol.mountpoint.to_path_buf())
    }

    async fn get(&self, name: &VolumeName) -> Result<Option<VolumeInfo>, PluginError> {
        match self.find(name).await {
            Ok(vol_arc) => Ok(Some(vol_arc.read().await.to_info())),
            Err(PluginError::NotFound) => Ok(None),
            Err(e) => Err(e),
        }
    }

    async fn list(&self) -> Result<Vec<VolumeInfo>, PluginError> {
        let lock = self.volumes.read().await;
        let mut infos = Vec::with_capacity(lock.len());
        for vol_arc in lock.values() {
            infos.push(vol_arc.read().await.to_info());
        }
        Ok(infos)
    }
}
