//! Volume options, at creation and when restored from saved state.

use super::*;
use std::os::unix::fs::PermissionsExt;

#[test]
fn a_create_request_can_come_without_options() {
    let options = |request: &str| {
        let request: CreateRequest = serde_json::from_str(request).unwrap();
        request.opts.into_inner()
    };

    assert!(options(r#"{"Name":"app","Opts":null}"#).is_empty());
    assert!(options(r#"{"Name":"app"}"#).is_empty());
    assert_eq!(
        options(r#"{"Name":"app","Opts":{"secret":"@/t"}}"#).len(),
        1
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
async fn a_secret_option_keeps_its_destination_and_its_source_apart() {
    let host = Host::new();
    host.fx.template("token", "{{ test:key }}");
    let registry = host.start().await;
    let app = name("app");
    registry
        .create(
            app.clone(),
            host.options(&[
                // Joined into one text, these would be read as a file
                // named `key=inline-marker` and as `a` holding `b=text`.
                ("secret.@key", "inline-marker"),
                ("secret.a=b", "text"),
                ("secret.from-disk", "@{root}/templates/token"),
            ]),
        )
        .await
        .unwrap();

    let mountpoint = registry.mount(&app, &mount_id()).await.unwrap();

    assert_eq!(
        Fixture::tree(&mountpoint),
        tree([
            ("@key", "inline-marker"),
            ("a=b", "text"),
            ("from-disk", "value"),
        ])
    );
}

#[tokio::test]
async fn an_option_is_a_value_or_named_entries_never_both() {
    let host = Host::new();
    let registry = host.start().await;

    let error = registry
        .create(
            name("app"),
            host.options(&[("secret", "a=inline-marker"), ("secret.b", "inline-marker")]),
        )
        .await
        .expect_err("one option cannot be both text and a table")
        .to_string();

    assert!(error.contains("'secret.<name>'"), "{error}");
    assert!(!error.contains("inline-marker"), "{error}");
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
    assert_eq!(host.mounter.capacity(), Some("2M".parse().unwrap()));
}

#[tokio::test]
async fn a_size_of_zero_is_refused() {
    let host = Host::new();
    let registry = host.start().await;

    // The kernel takes a filesystem size of zero to mean no limit, and a
    // file size limit of zero refuses every file.
    for option in ["size", "max-file-size"] {
        let result = registry
            .create(name("app"), host.options(&[(option, "0")]))
            .await;

        assert!(
            matches!(result, Err(PluginError::Validation(_))),
            "{option}: {result:?}"
        );
    }
}

#[tokio::test]
async fn saved_state_is_private_and_so_is_a_directory_made_for_it() {
    let host = Host::new();
    let registry = host.start().await;
    registry
        .create(name("app"), DockerOptions::new())
        .await
        .unwrap();

    let mode = |path: &str| {
        let metadata = std::fs::metadata(host.fx.root().join(path)).unwrap();
        metadata.permissions().mode() & 0o777
    };
    assert_eq!(mode("state"), 0o700);
    assert_eq!(mode("state/state.json"), 0o600);
}

#[tokio::test]
async fn unusable_saved_state_is_set_aside_and_never_overwritten() {
    let host = Host::new();
    host.fx.write("state/state.json", "[{ not json");
    let registry = host.start().await;

    assert!(listed(&registry).await.is_empty());
    registry
        .create(name("app"), DockerOptions::new())
        .await
        .unwrap();

    let state = host.fx.root().join("state");
    let aside: Vec<_> = std::fs::read_dir(&state)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.to_string_lossy().contains("state.json.corrupt-"))
        .collect();
    assert_eq!(aside.len(), 1, "{aside:?}");
    assert_eq!(std::fs::read_to_string(&aside[0]).unwrap(), "[{ not json");

    drop(registry);
    assert_eq!(listed(&host.start().await).await, ["app"]);
}
