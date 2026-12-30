//! Volume lifecycle, exercised through the driver interface with the
//! kernel mount and the provider replaced by in-process fakes.

mod exit;
mod mounts;
mod options;

use super::api::CreateRequest;
use super::config::{MountConfig, VolumeArgs};
use super::driver::{Uncancellable, VolumeDriver};
use super::error::PluginError;
use super::mount::{Mounter, tmpfs_options};
use super::providers::{Breaker, ProviderSource, TimeLimited};
use super::registry::VolumeRegistry;
use super::types::{DockerOptions, MountId, VolumeName};
use crate::error::LocketError;
use crate::path::AbsolutePath;
use crate::provider::{
    ProviderArgs, ProviderError, ReferenceParser, SecretReference, SecretsProvider,
};
use crate::secrets::{NonZeroMemSize, SecretError};
use crate::testing::{Fixture, MockProvider, tree};
use crate::write::FsOwner;
use async_trait::async_trait;
use secrecy::SecretString;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Tracks which directories count as mounted. It outlives a registry, the
/// way kernel mounts outlive the plugin process.
#[derive(Default)]
struct FakeMounter {
    mounted: Mutex<HashSet<PathBuf>>,
    mounts: AtomicUsize,
    capacity: Mutex<Option<NonZeroMemSize>>,
    fail_chown: AtomicBool,
    fail_unmount: AtomicBool,
}

impl FakeMounter {
    fn mounts(&self) -> usize {
        self.mounts.load(Ordering::SeqCst)
    }

    fn capacity(&self) -> Option<NonZeroMemSize> {
        *self.capacity.lock().unwrap()
    }

    fn holds(&self, target: &Path) -> bool {
        self.mounted.lock().unwrap().contains(target)
    }

    /// Marks `target` as mounted by an earlier plugin run.
    fn leave_mounted(&self, target: &Path) {
        std::fs::create_dir_all(target).unwrap();
        self.mounted.lock().unwrap().insert(target.to_path_buf());
    }
}

#[async_trait]
impl Mounter for FakeMounter {
    async fn mount(&self, target: &AbsolutePath, config: &MountConfig) -> Result<(), PluginError> {
        self.mounts.fetch_add(1, Ordering::SeqCst);
        *self.capacity.lock().unwrap() = Some(config.size);
        self.leave_mounted(target);
        Ok(())
    }

    async fn chown(&self, _: &AbsolutePath, _: FsOwner) -> Result<(), PluginError> {
        match self.fail_chown.load(Ordering::SeqCst) {
            true => Err(PluginError::Internal("chown refused".into())),
            false => Ok(()),
        }
    }

    async fn unmount(&self, target: &AbsolutePath) -> Result<(), PluginError> {
        if self.fail_unmount.load(Ordering::SeqCst) {
            return Err(PluginError::Internal("target is busy".into()));
        }
        self.mounted.lock().unwrap().remove(target.as_path());
        let _ = std::fs::remove_dir_all(target);
        Ok(())
    }

    async fn is_mounted(&self, target: &AbsolutePath) -> bool {
        self.holds(target)
    }
}

struct FakeProviders {
    provider: Arc<MockProvider>,
    requests: AtomicUsize,
    unavailable: AtomicBool,
    /// While set, a request for a provider waits.
    stalled: AtomicBool,
}

impl FakeProviders {
    fn requests(&self) -> usize {
        self.requests.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl ProviderSource for FakeProviders {
    async fn provider(&self, _: &ProviderArgs) -> Result<Arc<dyn SecretsProvider>, LocketError> {
        self.requests.fetch_add(1, Ordering::SeqCst);
        while self.stalled.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        if self.unavailable.load(Ordering::SeqCst) {
            return Err(ProviderError::Network("provider unavailable".into()).into());
        }
        Ok(self.provider.clone())
    }
}

/// A plugin host: state and runtime directories plus the fakes, which
/// persist across restarts of the registry.
struct Host {
    fx: Fixture,
    mounter: Arc<FakeMounter>,
    providers: Arc<FakeProviders>,
}

impl Host {
    fn new() -> Self {
        Self {
            fx: Fixture::new(),
            mounter: Arc::default(),
            providers: Arc::new(FakeProviders {
                provider: Arc::new(MockProvider::new([("test:key", "value")])),
                requests: AtomicUsize::new(0),
                unavailable: AtomicBool::new(false),
                stalled: AtomicBool::new(false),
            }),
        }
    }

    /// Starts the plugin over whatever an earlier start left behind.
    async fn start(&self) -> VolumeRegistry {
        self.start_with(self.providers.clone()).await
    }

    async fn start_with(&self, providers: Arc<dyn ProviderSource>) -> VolumeRegistry {
        VolumeRegistry::with_backends(
            AbsolutePath::new(self.fx.root().join("state")),
            AbsolutePath::new(self.fx.root().join("run")),
            VolumeArgs::default(),
            self.mounter.clone(),
            providers,
        )
        .await
        .unwrap()
    }

    fn mountpoint(&self, volume: &str) -> PathBuf {
        self.fx.root().join("run").join(volume)
    }

    fn options(&self, options: &[(&str, &str)]) -> DockerOptions {
        options
            .iter()
            .map(|(key, value)| (self.fx.expand(key), self.fx.expand(value)))
            .collect()
    }

    /// Writes the state file an earlier plugin version would have saved.
    fn save(&self, volumes: &[(&str, &[(&str, &str)])]) {
        let records: Vec<_> = volumes
            .iter()
            .map(|(volume, options)| {
                serde_json::json!({
                    "name": volume,
                    "created_at": "2025-01-01T00:00:00Z",
                    "options": self.options(options),
                })
            })
            .collect();
        self.fx
            .write("state/state.json", serde_json::to_vec(&records).unwrap());
    }

    fn saved_options(&self, volume: &str) -> serde_json::Value {
        let state = std::fs::read(self.fx.root().join("state/state.json")).unwrap();
        let records: Vec<serde_json::Value> = serde_json::from_slice(&state).unwrap();
        records
            .into_iter()
            .find(|record| record["name"] == volume)
            .map(|record| record["options"].clone())
            .unwrap_or_else(|| panic!("volume '{volume}' is not in the saved state"))
    }
}

fn name(volume: &str) -> VolumeName {
    VolumeName::new(volume).unwrap()
}

fn mount_id() -> MountId {
    MountId::new("container").unwrap()
}

async fn listed(registry: &VolumeRegistry) -> Vec<String> {
    let mut names: Vec<_> = registry
        .list()
        .await
        .unwrap()
        .into_iter()
        .map(|info| info.name)
        .collect();
    names.sort();
    names
}

const LEGACY: &[(&str, &str)] = &[(
    "secret.{root}/outside/sentinel",
    "{{ test:key }} inline-marker",
)];
