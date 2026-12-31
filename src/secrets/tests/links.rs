//! Symbolic links among the sources and inside the output root.

use super::*;

#[tokio::test]
async fn a_linked_source_keeps_the_name_it_was_configured_with() {
    let fx = Fixture::new();
    fx.write("store/v3.pem", "{{ test:pass }}");
    fx.write("store/v7.crt", "certificate");
    for (target, link) in [
        ("store/v3.pem", "current.pem"),
        ("store/v7.crt", "current.crt"),
    ] {
        std::os::unix::fs::symlink(fx.root().join(target), fx.root().join(link)).unwrap();
    }

    inject(
        &fx,
        &["@{root}/current.pem", "certs/=@{root}/current.crt"],
        &provider(),
    )
    .await
    .unwrap();

    assert_eq!(
        fx.outputs(),
        tree([
            ("current.pem", "hunter2"),
            ("certs/current.crt", "certificate")
        ])
    );
}

#[tokio::test]
async fn a_link_inside_the_output_root_never_redirects_a_write() {
    let bindings = [
        "app/config=inline text",
        "app/=@{root}/templates/app/",
        "app/=@{root}/templates/app/config",
        "app/deeper/config=inline text",
        // An absolute path to a place inside the root is no way around.
        "{root}/out/app/config=inline text",
        "{root}/out/app/=@{root}/templates/app/",
    ];

    for binding in bindings {
        for policy in [
            InjectFailurePolicy::Error,
            InjectFailurePolicy::Passthrough,
            InjectFailurePolicy::Ignore,
        ] {
            let fx = redirected("app");
            let mut config = fx.config(&[binding]);
            config.inject_failure_policy = policy;

            let result = SecretFileManager::new(config, provider())
                .unwrap()
                .inject_all()
                .await;

            match policy {
                InjectFailurePolicy::Ignore => result.unwrap(),
                _ => assert!(
                    matches!(result, Err(SecretError::Write(_))),
                    "{binding} under {policy:?}: {result:?}"
                ),
            }
            assert_eq!(
                Fixture::tree(&fx.root().join("outside")),
                tree([("config", "original")]),
                "{binding} under {policy:?}"
            );
        }
    }
}

#[tokio::test]
async fn another_path_to_the_output_root_is_no_way_around_a_link_inside_it() {
    let bindings = [
        "{root}/alias/app/config=inline text",
        "{root}/alias/app/=@{root}/templates/app/",
        "{root}/alias/app/=@{root}/templates/app/config",
    ];

    for binding in bindings {
        let fx = redirected("app");
        std::os::unix::fs::symlink(fx.out(), fx.root().join("alias")).unwrap();

        let result = inject(&fx, &[binding], &provider()).await;

        assert!(
            matches!(result, Err(SecretError::Write(_))),
            "{binding}: {result:?}"
        );
        assert_eq!(
            Fixture::tree(&fx.root().join("outside")),
            tree([("config", "original")]),
            "{binding}"
        );
    }
}

#[tokio::test]
async fn a_link_at_the_destination_is_replaced_and_a_linked_root_is_followed() {
    let fx = redirected("config");
    inject(&fx, &["config=inline text"], &provider())
        .await
        .unwrap();
    assert!(
        fx.out()
            .join("config")
            .symlink_metadata()
            .unwrap()
            .is_file()
    );
    assert_eq!(
        Fixture::tree(&fx.root().join("outside")),
        tree([("config", "original")])
    );

    // The root is trusted as configured, so a link on the way to it is fine.
    let fx = Fixture::new();
    std::fs::create_dir(fx.root().join("real")).unwrap();
    std::os::unix::fs::symlink(fx.root().join("real"), fx.out()).unwrap();
    inject(&fx, &["app/key=inline text"], &provider())
        .await
        .unwrap();
    assert_eq!(
        Fixture::tree(&fx.root().join("real")),
        tree([("app/key", "inline text")])
    );
}

#[tokio::test]
async fn removal_and_moves_stay_inside_the_output_root_and_prune_only_their_own_directories() {
    let fx = Fixture::new();
    let config_tpl = fx.template("app/config", "{{ test:pass }}");
    let deep = fx.template("app/sub/deep/file", "deep");
    fx.template("other/kept", "kept");
    fx.write("outside/config", "original");
    let mut manager = SecretFileManager::new(
        fx.config(&[
            "app/=@{root}/templates/app/",
            "@{root}/templates/other/kept",
        ]),
        provider(),
    )
    .unwrap();
    manager.inject_all().await.unwrap();
    assert_eq!(
        fx.outputs(),
        tree([
            ("app/config", "hunter2"),
            ("app/sub/deep/file", "deep"),
            ("kept", "kept")
        ])
    );

    // Directories left empty are pruned up to the destination of the
    // binding, which stays even when it is empty.
    std::fs::remove_file(&deep).unwrap();
    manager.handle(&touched([&deep])).await.unwrap();
    assert!(!fx.out().join("app/sub").exists());

    // The destination directory is swapped for a link that leads outside.
    std::fs::remove_dir_all(fx.out().join("app")).unwrap();
    std::os::unix::fs::symlink(fx.root().join("outside"), fx.out().join("app")).unwrap();

    let moved = fx.root().join("templates/app/renamed");
    std::fs::rename(&config_tpl, &moved).unwrap();
    manager
        .handle(&touched([&config_tpl, &moved]))
        .await
        .unwrap();
    std::fs::remove_file(&moved).unwrap();
    manager.handle(&touched([&moved])).await.unwrap();

    assert_eq!(
        Fixture::tree(&fx.root().join("outside")),
        tree([("config", "original")])
    );
    assert!(fx.out().join("kept").exists());
}

#[tokio::test]
async fn a_configured_link_is_read_through_the_target_chosen_when_the_plan_was_built() {
    let cases = [
        ("@{root}/current", "current"),
        ("certs/=@{root}/current", "certs/current"),
        ("key=@{root}/current", "key"),
    ];

    for (binding, dest) in cases {
        let fx = Fixture::new();
        fx.write("v1", "one");
        fx.write("v2", "two");
        let link = fx.root().join("current");
        std::os::unix::fs::symlink(fx.root().join("v1"), &link).unwrap();
        let mut planned = SecretFileManager::new(fx.config(&[binding]), provider()).unwrap();

        std::fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink(fx.root().join("v2"), &link).unwrap();

        planned.inject_all().await.unwrap();
        assert_eq!(fx.outputs(), tree([(dest, "one")]), "{binding}");

        inject(&fx, &[binding], &provider()).await.unwrap();
        assert_eq!(fx.outputs(), tree([(dest, "two")]), "{binding}");
    }
}

#[tokio::test]
async fn links_inside_a_source_directory_are_never_published() {
    let fx = Fixture::new();
    let real = fx.template("app/real", "real");
    fx.write("outside/secret", "outside");
    let app = fx.root().join("templates/app");
    std::os::unix::fs::symlink(fx.root().join("outside/secret"), app.join("file-link")).unwrap();
    std::os::unix::fs::symlink(fx.root().join("outside"), app.join("dir-link")).unwrap();
    let mut manager =
        SecretFileManager::new(fx.config(&["app/=@{root}/templates/app/"]), provider()).unwrap();
    let published = tree([("app/real", "real")]);

    manager.inject_all().await.unwrap();
    assert_eq!(fx.outputs(), published);

    let links = ["file-link", "dir-link"].map(|link| app.join(link));
    manager.handle(&touched(&links)).await.unwrap();
    assert_eq!(fx.outputs(), published);

    // A directory above a tracked file that turns into a link is refused
    // too.
    let inner = fx.template("app/sub/inner", "inner");
    fx.write("outside/inner", "outside");
    manager.handle(&touched([&inner])).await.unwrap();
    let published = tree([("app/real", "real"), ("app/sub/inner", "inner")]);
    std::fs::rename(app.join("sub"), app.join("moved")).unwrap();
    std::os::unix::fs::symlink(fx.root().join("outside"), app.join("sub")).unwrap();
    assert!(matches!(
        manager.inject_all().await,
        Err(SecretError::NotRegularFile(path)) if path == inner
    ));
    assert_eq!(fx.outputs(), published);
    std::fs::remove_file(app.join("sub")).unwrap();
    std::fs::rename(app.join("moved"), app.join("sub")).unwrap();

    // A tracked file that turns into a link is refused, not followed.
    std::fs::remove_file(&real).unwrap();
    std::os::unix::fs::symlink(fx.root().join("outside/secret"), &real).unwrap();
    assert!(matches!(
        manager.inject_all().await,
        Err(SecretError::NotRegularFile(_))
    ));
    assert_eq!(fx.outputs(), published);
}
