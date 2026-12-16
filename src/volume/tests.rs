//! Volume lifecycle, exercised through the driver interface with the
//! kernel mount and the provider replaced by in-process fakes.

use super::config::{MountConfig, VolumeArgs};
use super::driver::VolumeDriver;
use super::error::PluginError;
use super::mount::Mounter;
use super::providers::ProviderSource;
use super::registry::VolumeRegistry;
use super::types::{DockerOptions, MountId, VolumeName};
use crate::error::LocketError;
use crate::path::AbsolutePath;
use crate::provider::{ProviderArgs, ProviderError, SecretsProvider};
use crate::secrets::{MemSize, SecretError};
use crate::testing::{Fixture, MockProvider, tree};
use crate::write::FsOwner;
use async_trait::async_trait;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

/// Tracks which directories count as mounted. It outlives a registry, the
/// way kernel mounts outlive the plugin process.
#[derive(Default)]
struct FakeMounter {
    mounted: Mutex<HashSet<PathBuf>>,
    mounts: AtomicUsize,
    capacity: Mutex<Option<MemSize>>,
    fail_chown: AtomicBool,
    fail_unmount: AtomicBool,
}

impl FakeMounter {
    fn mounts(&self) -> usize {
        self.mounts.load(Ordering::SeqCst)
    }

    fn capacity(&self) -> Option<MemSize> {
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
        let fx = Fixture::new();
        std::fs::create_dir(fx.root().join("state")).unwrap();
        Self {
            fx,
            mounter: Arc::default(),
            providers: Arc::new(FakeProviders {
                provider: Arc::new(MockProvider::new([("test:key", "value")])),
                requests: AtomicUsize::new(0),
                unavailable: AtomicBool::new(false),
            }),
        }
    }

    /// Starts the plugin over whatever an earlier start left behind.
    async fn start(&self) -> VolumeRegistry {
        VolumeRegistry::with_backends(
            AbsolutePath::new(self.fx.root().join("state")),
            AbsolutePath::new(self.fx.root().join("run")),
            VolumeArgs::default(),
            self.mounter.clone(),
            self.providers.clone(),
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

#[tokio::test]
async fn bindings_materialize_inside_the_mountpoint() {
    let host = Host::new();
    host.fx.template("cert.pem", "cert {{ test:key }}");
    host.fx.template("token", "token {{ test:key }}");
    let registry = host.start().await;

    registry
        .create(
            name("app"),
            host.options(&[
                ("secret.db/password", "{{ test:key }}"),
                ("secret.certs/", "@{root}/templates/cert.pem"),
                ("secret", "@{root}/templates/token"),
            ]),
        )
        .await
        .unwrap();
    let mountpoint = registry.mount(&name("app"), &mount_id()).await.unwrap();

    assert_eq!(mountpoint, host.mountpoint("app"));
    assert_eq!(
        Fixture::tree(&mountpoint),
        tree([
            ("certs/cert.pem", "cert value"),
            ("db/password", "value"),
            ("token", "token value"),
        ])
    );
}

#[tokio::test]
async fn creation_rejects_options_that_cannot_be_provisioned_safely() {
    let host = Host::new();
    let sentinel = host.fx.write("outside/sentinel", "original");
    let registry = host.start().await;

    let rejected: [&[(&str, &str)]; 4] = [
        &[("secret.{root}/outside/sentinel", "replaced")],
        &[("secret.../../outside/sentinel", "replaced")],
        &[("secret.a/../../../outside/sentinel", "replaced")],
        // The volume would be written into the directory it reads from.
        &[("secret.all/", "@{root}")],
    ];
    for options in rejected {
        let result = registry.create(name("app"), host.options(options)).await;
        assert!(
            matches!(result, Err(PluginError::Validation(_))),
            "{options:?} should be rejected, got {result:?}"
        );
    }

    assert!(listed(&registry).await.is_empty());
    assert_eq!(std::fs::read_to_string(sentinel).unwrap(), "original");
    assert_eq!(host.mounter.mounts(), 0);
    assert_eq!(host.providers.requests(), 0);
}

#[tokio::test]
async fn a_source_that_does_not_exist_yet_fails_the_mount_not_the_creation() {
    let host = Host::new();
    let registry = host.start().await;
    let app = name("app");
    registry
        .create(
            app.clone(),
            host.options(&[("secret", "@{root}/templates/later")]),
        )
        .await
        .unwrap();

    let result = registry.mount(&app, &mount_id()).await;
    assert!(
        matches!(result, Err(PluginError::Validation(_))),
        "{result:?}"
    );
    assert!(!host.mounter.holds(&host.mountpoint("app")));

    host.fx.template("later", "arrived");
    let mountpoint = registry.mount(&app, &mount_id()).await.unwrap();
    assert_eq!(Fixture::tree(&mountpoint), tree([("later", "arrived")]));
}

#[tokio::test]
async fn restored_volume_with_invalid_options_is_kept_but_never_provisioned() {
    let host = Host::new();
    let sentinel = host.fx.write("outside/sentinel", "original");
    host.save(&[
        ("good", &[("secret.key", "{{ test:key }}")]),
        ("legacy", LEGACY),
    ]);
    let registry = host.start().await;

    assert_eq!(listed(&registry).await, ["good", "legacy"]);
    assert_eq!(host.providers.requests(), 0);

    let good = registry.mount(&name("good"), &mount_id()).await.unwrap();
    assert_eq!(Fixture::tree(&good), tree([("key", "value")]));

    let error = registry
        .mount(&name("legacy"), &mount_id())
        .await
        .expect_err("an absolute destination must not be provisioned")
        .to_string();
    assert!(!error.contains("inline-marker"), "{error}");
    assert_eq!(std::fs::read_to_string(&sentinel).unwrap(), "original");
    assert!(!host.mountpoint("legacy").exists());
    assert_eq!(host.mounter.mounts(), 1);
    assert_eq!(host.providers.requests(), 1);

    registry
        .create(name("extra"), DockerOptions::new())
        .await
        .unwrap();
    drop(registry);
    let registry = host.start().await;

    assert_eq!(listed(&registry).await, ["extra", "good", "legacy"]);
    assert_eq!(
        host.saved_options("legacy"),
        serde_json::to_value(host.options(LEGACY)).unwrap()
    );
}

#[tokio::test]
async fn a_mount_is_released_when_its_last_consumer_leaves_even_after_a_restart() {
    for resumes in [true, false] {
        let host = Host::new();
        let registry = host.start().await;
        let app = name("app");
        registry
            .create(
                app.clone(),
                host.options(&[("secret.key", "{{ test:key }}")]),
            )
            .await
            .unwrap();
        let [first, second] = ["first", "second"].map(|id| MountId::new(id).unwrap());
        registry.mount(&app, &first).await.unwrap();
        registry.mount(&app, &second).await.unwrap();
        let mountpoint = host.mountpoint("app");

        drop(registry);
        host.providers.unavailable.store(!resumes, Ordering::SeqCst);
        let registry = host.start().await;

        registry.unmount(&app, &first).await.unwrap();
        assert!(host.mounter.holds(&mountpoint), "resumes: {resumes}");
        registry.unmount(&app, &second).await.unwrap();
        assert!(!host.mounter.holds(&mountpoint), "resumes: {resumes}");
    }
}

#[tokio::test]
async fn a_mount_nobody_uses_is_released_at_start_and_on_removal() {
    let host = Host::new();
    host.save(&[("legacy", LEGACY)]);
    host.mounter.leave_mounted(&host.mountpoint("legacy"));
    let registry = host.start().await;

    assert!(!host.mounter.holds(&host.mountpoint("legacy")));
    assert_eq!(host.providers.requests(), 0);
    registry.remove(&name("legacy")).await.unwrap();

    // A consumer whose unmount never arrives keeps the mount until Docker
    // removes the volume, which it only does once nothing uses it.
    let app = name("app");
    registry
        .create(
            app.clone(),
            host.options(&[("secret.key", "{{ test:key }}")]),
        )
        .await
        .unwrap();
    registry.mount(&app, &mount_id()).await.unwrap();
    drop(registry);
    let registry = host.start().await;

    assert!(host.mounter.holds(&host.mountpoint("app")));
    registry.remove(&app).await.unwrap();
    assert!(!host.mounter.holds(&host.mountpoint("app")));

    drop(registry);
    assert!(listed(&host.start().await).await.is_empty());
}

#[tokio::test]
async fn volume_settings_reach_the_mount_and_the_injection() {
    let host = Host::new();
    host.fx.template("big", "seventeen bytes..");
    let registry = host.start().await;
    registry
        .create(
            name("app"),
            host.options(&[
                ("size", "2M"),
                ("max-file-size", "16"),
                ("secret.big", "@{root}/templates/big"),
            ]),
        )
        .await
        .unwrap();

    let result = registry.mount(&name("app"), &mount_id()).await;

    assert!(
        matches!(
            result,
            Err(PluginError::Locket(LocketError::Secret(
                SecretError::SourceTooLarge { limit: 16, .. }
            )))
        ),
        "{result:?}"
    );
    assert_eq!(host.mounter.capacity(), Some(MemSize::from_mb(2)));
}

#[tokio::test]
async fn failed_provisioning_releases_only_the_mount_it_acquired() {
    let host = Host::new();
    host.fx.template("late", "{{ test:absent }}");
    let registry = host.start().await;
    let owner = format!("{}:{}", nix::unistd::getuid(), nix::unistd::getgid());
    let app = name("app");
    registry
        .create(
            app.clone(),
            host.options(&[
                ("user", &owner),
                ("inject-failure-policy", "error"),
                ("secret.late", "@{root}/templates/late"),
            ]),
        )
        .await
        .unwrap();
    let mountpoint = host.mountpoint("app");
    let failure = || async {
        registry
            .mount(&app, &mount_id())
            .await
            .expect_err("provisioning must fail")
    };
    let on = |switch: &AtomicBool| switch.store(true, Ordering::SeqCst);
    let off = |switch: &AtomicBool| switch.store(false, Ordering::SeqCst);

    // Each of these fails after the mount was acquired.
    on(&host.mounter.fail_chown);
    assert!(failure().await.to_string().contains("chown refused"));
    assert!(!host.mounter.holds(&mountpoint));
    off(&host.mounter.fail_chown);

    on(&host.providers.unavailable);
    assert!(failure().await.to_string().contains("provider unavailable"));
    assert!(!host.mounter.holds(&mountpoint));
    off(&host.providers.unavailable);

    // With nothing else broken the initial injection fails, because the
    // template references a secret the provider does not have.
    let injection = failure().await;
    assert!(
        matches!(injection, PluginError::Locket(LocketError::Secret(_))),
        "{injection:?}"
    );
    assert!(!host.mounter.holds(&mountpoint));

    on(&host.mounter.fail_unmount);
    let unreleased = failure().await;
    assert!(
        matches!(unreleased, PluginError::Rollback { .. }),
        "a failed release must be reported: {unreleased}"
    );
    off(&host.mounter.fail_unmount);

    // A mount that predates the attempt may be in use and must survive.
    host.mounter.leave_mounted(&mountpoint);
    on(&host.providers.unavailable);
    failure().await;
    assert!(host.mounter.holds(&mountpoint));
    off(&host.providers.unavailable);
    failure().await;
    assert!(host.mounter.holds(&mountpoint));

    host.fx.template("late", "arrived");
    let served = registry.mount(&app, &mount_id()).await.unwrap();
    assert_eq!(Fixture::tree(&served), tree([("late", "arrived")]));
}
