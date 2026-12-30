//! When a volume is mounted, filled and released.

use super::*;

#[test]
fn a_volume_name_is_one_directory_name() {
    for outside in ["", ".", "..", "a/b", "/a", "a/", "a\0"] {
        assert!(VolumeName::new(outside).is_err(), "{outside:?}");
    }
    for inside in ["app", "app.v2", "...", ".hidden"] {
        assert!(VolumeName::new(inside).is_ok(), "{inside:?}");
    }
}

#[test]
fn a_size_is_handed_to_the_kernel_in_bytes() {
    let config = MountConfig {
        size: "512k".parse().unwrap(),
        ..MountConfig::default()
    };
    assert!(
        tmpfs_options(&config).starts_with("size=524288,"),
        "{}",
        tmpfs_options(&config)
    );
}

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
                ("secret.token", "@{root}/templates/token"),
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

    host.fx.template("late", "arrived");
    let served = registry.mount(&app, &mount_id()).await.unwrap();
    assert_eq!(Fixture::tree(&served), tree([("late", "arrived")]));

    // A mount with a consumer on record may be in use and must survive.
    // After a restart that could not serve it again, the volume is idle.
    drop(registry);
    let mounts = host.mounter.mounts();
    on(&host.providers.unavailable);
    let registry = host.start().await;
    registry
        .mount(&app, &mount_id())
        .await
        .expect_err("provisioning must fail");
    assert!(host.mounter.holds(&mountpoint));
    off(&host.providers.unavailable);

    let served = registry.mount(&app, &mount_id()).await.unwrap();
    assert_eq!(Fixture::tree(&served), tree([("late", "arrived")]));
    assert_eq!(host.mounter.mounts(), mounts);
}

#[tokio::test]
async fn a_mount_that_no_consumer_on_record_uses_is_never_served() {
    let host = Host::new();
    // Left by a volume of the same name whose record was lost.
    let mountpoint = host.mountpoint("app");
    host.mounter.leave_mounted(&mountpoint);
    std::fs::write(mountpoint.join("stale"), "of another volume").unwrap();
    let registry = host.start().await;
    let app = name("app");
    registry
        .create(
            app.clone(),
            host.options(&[("secret.key", "{{ test:key }}")]),
        )
        .await
        .unwrap();

    let served = registry.mount(&app, &mount_id()).await.unwrap();

    assert_eq!(Fixture::tree(&served), tree([("key", "value")]));
    assert_eq!(host.mounter.mounts(), 1);
}

#[tokio::test]
async fn a_mount_request_dropped_half_way_leaves_the_volume_usable() {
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

    // The plugin never drops a call. Should one end half way all the
    // same, the volume is not stuck.
    host.providers.stalled.store(true, Ordering::SeqCst);
    let dropped = tokio::time::timeout(
        std::time::Duration::from_millis(20),
        registry.mount(&app, &mount_id()),
    )
    .await;
    assert!(dropped.is_err());
    host.providers.stalled.store(false, Ordering::SeqCst);

    let mountpoint = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        registry.mount(&app, &mount_id()),
    )
    .await
    .expect("the volume is not stuck")
    .unwrap();
    assert_eq!(Fixture::tree(&mountpoint), tree([("key", "value")]));
    registry.remove(&app).await.unwrap();
}

#[tokio::test]
async fn a_provider_that_never_answers_fails_the_mount_after_a_time() {
    let host = Host::new();
    let limit = std::time::Duration::from_millis(20);
    let registry = host
        .start_with(Arc::new(TimeLimited::new(host.providers.clone(), limit)))
        .await;
    let app = name("app");
    registry
        .create(
            app.clone(),
            host.options(&[("secret.key", "{{ test:key }}")]),
        )
        .await
        .unwrap();

    host.providers.stalled.store(true, Ordering::SeqCst);
    let result = registry.mount(&app, &mount_id()).await;

    assert!(
        matches!(
            result,
            Err(PluginError::Locket(LocketError::Provider(
                ProviderError::TimedOut(_)
            )))
        ),
        "{result:?}"
    );
    assert!(!host.mounter.holds(&host.mountpoint("app")));
}

#[tokio::test]
async fn a_provider_that_gave_no_answer_is_not_asked_again_for_a_time() {
    #[derive(Default)]
    struct Silent {
        asked: AtomicUsize,
    }

    impl ReferenceParser for Silent {
        fn parse(&self, _: &str) -> Option<SecretReference> {
            None
        }
    }

    #[async_trait]
    impl SecretsProvider for Silent {
        async fn fetch_map(
            &self,
            _: &[SecretReference],
        ) -> Result<HashMap<SecretReference, SecretString>, ProviderError> {
            self.asked.fetch_add(1, Ordering::SeqCst);
            std::future::pending().await
        }
    }

    let silent = Arc::new(Silent::default());
    let limit = Duration::from_millis(20);
    let provider = Breaker::new(silent.clone(), limit);
    let timed_out =
        |answer: Result<_, ProviderError>| matches!(answer, Err(ProviderError::TimedOut(_)));

    assert!(timed_out(provider.fetch_map(&[]).await));

    // A mount asks once for every template. Only the first one waits.
    assert!(timed_out(provider.fetch_map(&[]).await));
    assert_eq!(silent.asked.load(Ordering::SeqCst), 1);

    tokio::time::sleep(limit).await;
    assert!(timed_out(provider.fetch_map(&[]).await));
    assert_eq!(silent.asked.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn an_id_holds_the_volume_until_it_has_released_every_mount_it_got() {
    let host = Host::new();
    let registry = host.start().await;
    let (app, id) = (name("app"), mount_id());
    registry
        .create(
            app.clone(),
            host.options(&[("secret.key", "{{ test:key }}")]),
        )
        .await
        .unwrap();

    // Docker mounts a volume a second time under the ID of a running
    // container to copy files out of it, and releases that mount after.
    registry.mount(&app, &id).await.unwrap();
    registry.mount(&app, &id).await.unwrap();
    drop(registry);

    let registry = host.start().await;
    registry.unmount(&app, &id).await.unwrap();
    assert!(host.mounter.holds(&host.mountpoint("app")));

    registry.unmount(&app, &id).await.unwrap();
    assert!(!host.mounter.holds(&host.mountpoint("app")));
}

#[tokio::test]
async fn a_mount_goes_on_after_docker_stops_waiting_and_is_then_released() {
    let host = Host::new();
    let driver = Uncancellable::new(Arc::new(host.start().await));
    let (app, id) = (name("app"), mount_id());
    driver
        .create(
            app.clone(),
            host.options(&[("secret.key", "{{ test:key }}")]),
        )
        .await
        .unwrap();

    // Docker closes the connection, which drops the call.
    host.providers.stalled.store(true, Ordering::SeqCst);
    let waited = tokio::time::timeout(Duration::from_millis(20), driver.mount(&app, &id)).await;
    assert!(waited.is_err());
    assert!(host.mounter.holds(&host.mountpoint("app")));
    host.providers.stalled.store(false, Ordering::SeqCst);

    tokio::time::timeout(Duration::from_secs(5), async {
        while host.mounter.holds(&host.mountpoint("app")) {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("the mount nobody waits for is released");
}

#[tokio::test]
async fn calls_still_running_can_be_waited_for() {
    let host = Host::new();
    let driver = Uncancellable::new(Arc::new(host.start().await));
    let (app, id) = (name("app"), mount_id());
    driver
        .create(
            app.clone(),
            host.options(&[("secret.key", "{{ test:key }}")]),
        )
        .await
        .unwrap();

    host.providers.stalled.store(true, Ordering::SeqCst);
    let waited = tokio::time::timeout(Duration::from_millis(20), driver.mount(&app, &id)).await;
    assert!(waited.is_err());
    host.providers.stalled.store(false, Ordering::SeqCst);

    // The plugin waits like this before it exits, so the mount nobody
    // waits for is released and not left on record.
    tokio::time::timeout(Duration::from_secs(5), driver.settled())
        .await
        .expect("the call ends");
    assert!(!host.mounter.holds(&host.mountpoint("app")));
}

#[tokio::test]
async fn a_volume_is_released_while_its_refresh_waits_for_the_provider() {
    let host = Host::new();
    let source = host.fx.write("key", "{{ test:key }}");
    let registry = host.start().await;
    let (app, id) = (name("app"), mount_id());
    let options = host.options(&[("secret.key", "@{root}/key"), ("watch", "true")]);
    registry.create(app.clone(), options).await.unwrap();
    registry.mount(&app, &id).await.unwrap();

    let provider = &host.providers.provider;
    provider.set_silent(true);
    // The watcher starts after the mount and may miss the first edit.
    for _ in 0..5 {
        std::fs::write(&source, "changed {{ test:key }}").unwrap();
        let asked = tokio::time::timeout(Duration::from_secs(1), provider.asked(2));
        if asked.await.is_ok() {
            break;
        }
    }
    assert_eq!(provider.fetch_calls(), 2, "the refresh asks the provider");

    tokio::time::timeout(Duration::from_secs(5), registry.unmount(&app, &id))
        .await
        .expect("the release does not wait for the provider")
        .unwrap();
    assert!(!host.mounter.holds(&host.mountpoint("app")));
}

#[tokio::test]
async fn a_failed_save_undoes_only_what_the_request_added() {
    let host = Host::new();
    let registry = host.start().await;
    let options = || host.options(&[("secret.key", "{{ test:key }}")]);
    let [used, fresh] = ["used", "fresh"].map(name);
    for volume in [&used, &fresh] {
        registry.create(volume.clone(), options()).await.unwrap();
    }
    registry.mount(&used, &mount_id()).await.unwrap();

    // A directory in the place of the state file makes every save fail.
    let state = host.fx.root().join("state/state.json");
    std::fs::remove_file(&state).unwrap();
    std::fs::create_dir(&state).unwrap();

    // A mount on record stays when a further one cannot be saved.
    assert!(registry.mount(&used, &mount_id()).await.is_err());
    assert!(host.mounter.holds(&host.mountpoint("used")));

    // A new consumer is not served, and its mount is released again.
    assert!(registry.mount(&fresh, &mount_id()).await.is_err());
    assert!(!host.mounter.holds(&host.mountpoint("fresh")));

    // A volume that cannot be saved is not created.
    assert!(registry.create(name("unsaved"), options()).await.is_err());
    assert_eq!(listed(&registry).await, ["fresh", "used"]);

    // A volume whose removal cannot be saved is still there to be removed.
    assert!(registry.remove(&fresh).await.is_err());
    assert_eq!(listed(&registry).await, ["fresh", "used"]);
}
