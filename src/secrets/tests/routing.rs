//! Where each binding lands, and who keeps a destination that more than
//! one source claims.

use super::*;

#[tokio::test]
async fn bindings_materialize_at_their_destinations() {
    let fx = Fixture::new();
    fx.template("key.pem", "{{ test:pass }}");
    fx.template("cert.pem", "certificate");
    fx.template("app/config.yaml", "user: {{ test:user }}");
    fx.template("app/nested/deep.txt", "plain");
    let provider = provider();

    inject(
        &fx,
        &[
            "db/pass={{ test:pass }}",
            "csv=a,b,{{ test:user }}",
            "padded= kept as written  ",
            "{root}/abs/exact={{ test:user }}",
            "renamed=@{root}/templates/key.pem",
            "certs/=@{root}/templates/cert.pem",
            "tree=@{root}/templates/app",
        ],
        &provider,
    )
    .await
    .unwrap();

    assert_eq!(
        fx.outputs(),
        tree([
            ("db/pass", "hunter2"),
            ("csv", "a,b,admin"),
            ("padded", " kept as written  "),
            ("renamed", "hunter2"),
            ("certs/cert.pem", "certificate"),
            ("tree/config.yaml", "user: admin"),
            ("tree/nested/deep.txt", "plain"),
        ])
    );
    assert_eq!(
        std::fs::read_to_string(fx.root().join("abs/exact")).unwrap(),
        "admin"
    );
}

#[tokio::test]
async fn anonymous_sources_derive_their_destination() {
    let fx = Fixture::new();
    fx.template("single/key.pem", "{{ test:pass }}");
    fx.template("all/a.txt", "{{ test:user }}");
    fx.template("all/sub/b.txt", "b");
    let provider = provider();

    inject(
        &fx,
        &["@{root}/templates/single/key.pem", "@{root}/templates/all/"],
        &provider,
    )
    .await
    .unwrap();

    assert_eq!(
        fx.outputs(),
        tree([
            ("key.pem", "hunter2"),
            ("a.txt", "admin"),
            ("sub/b.txt", "b")
        ])
    );
}

#[tokio::test]
async fn file_binding_beats_directory_and_longest_prefix_wins() {
    let fx = Fixture::new();
    fx.template("common.txt", "common");
    fx.template("pinned.txt", "pinned");
    fx.template("secure/db.txt", "db");
    let provider = provider();

    inject(
        &fx,
        &[
            "general/=@{root}/templates/",
            "specific/=@{root}/templates/secure/",
            "exact=@{root}/templates/pinned.txt",
        ],
        &provider,
    )
    .await
    .unwrap();

    assert_eq!(
        fx.outputs(),
        tree([
            ("general/common.txt", "common"),
            ("specific/db.txt", "db"),
            ("exact", "pinned"),
        ])
    );
}

/// One template feeding two destinations, alongside its directory.
#[tokio::test]
async fn central_fixture() {
    const BINDINGS: [&str; 3] = [
        "@{root}/templates/",
        "db/pass=@{root}/templates/pass",
        "app/pass=@{root}/templates/pass",
    ];
    let fx = Fixture::new();
    fx.template("pass", "{{ test:pass }}");
    fx.template("other", "{{ test:user }}");
    let provider = provider();

    inject(&fx, &BINDINGS, &provider).await.unwrap();

    // The file bindings replace the directory binding for that file: there
    // is no third copy at `pass`.
    assert_eq!(
        fx.outputs(),
        tree([
            ("db/pass", "hunter2"),
            ("app/pass", "hunter2"),
            ("other", "admin"),
        ])
    );
    assert_eq!(provider.fetch_calls(), 2);

    let contested = [&BINDINGS[..], &["db/pass=other"]].concat();
    assert!(matches!(
        SecretFileManager::new(fx.config(&contested), provider.clone()),
        Err(SecretError::Collision { .. })
    ));
}

#[tokio::test]
async fn every_destination_of_a_source_follows_it() {
    let fx = Fixture::new();
    let key = fx.write("store/v1", "{{ test:pass }}");
    std::os::unix::fs::symlink(&key, fx.root().join("current")).unwrap();
    let conf = fx.template("conf", "{{ test:user }}");
    let provider = provider();
    let mut manager = SecretFileManager::new(
        fx.config(&[
            // Two names for one file.
            "key=@{root}/current",
            "keys/=@{root}/store/v1",
            "left/=@{root}/templates/",
            "right/=@{root}/templates/",
        ]),
        provider.clone(),
    )
    .unwrap();

    manager.inject_all().await.unwrap();
    assert_eq!(
        fx.outputs(),
        tree([
            ("key", "hunter2"),
            ("keys/v1", "hunter2"),
            ("left/conf", "admin"),
            ("right/conf", "admin"),
        ])
    );
    assert_eq!(provider.fetch_calls(), 2);

    std::fs::write(&key, "{{ test:user }}").unwrap();
    std::fs::remove_file(&conf).unwrap();
    manager.handle(&touched([&key, &conf])).await.unwrap();

    assert_eq!(fx.outputs(), tree([("key", "admin"), ("keys/v1", "admin")]));
    assert_eq!(provider.fetch_calls(), 3);
}

#[tokio::test]
async fn a_destination_that_cannot_be_written_does_not_hold_back_the_others() {
    let fx = redirected("app");
    let source = fx.root().join("templates/app/config");
    let bindings = [
        "app/config=@{root}/templates/app/config",
        "plain=@{root}/templates/app/config",
    ];
    let provider = provider();
    let mut manager = SecretFileManager::new(fx.config(&bindings), provider.clone()).unwrap();
    let plain = || std::fs::read_to_string(fx.out().join("plain")).ok();
    let outside = || Fixture::tree(&fx.root().join("outside"));

    assert!(matches!(
        manager.inject_all().await,
        Err(SecretError::Write(_))
    ));
    assert_eq!(plain().as_deref(), Some("hunter2"));
    assert_eq!(outside(), tree([("config", "original")]));
    assert_eq!(provider.fetch_calls(), 1);

    // The destination that failed still belongs to the source, so it is
    // written with the next change once the way is clear.
    std::fs::remove_file(fx.out().join("app")).unwrap();
    std::fs::write(&source, "{{ test:user }}").unwrap();
    manager.handle(&touched([&source])).await.unwrap();

    assert_eq!(
        fx.outputs(),
        tree([("app/config", "admin"), ("plain", "admin")])
    );
    assert_eq!(outside(), tree([("config", "original")]));
}

#[tokio::test]
async fn a_file_and_a_directory_never_meet_at_one_place() {
    let fx = Fixture::new();
    fx.template("tree/kept", "kept");
    let pinned = fx.template("pinned", "pinned");
    let mut manager = SecretFileManager::new(
        fx.config(&[
            "general/=@{root}/templates/tree/",
            "general/common/nested=@{root}/templates/pinned",
        ]),
        provider(),
    )
    .unwrap();
    manager.inject_all().await.unwrap();

    // The directory a removed file leaves empty makes way for a file.
    std::fs::remove_file(&pinned).unwrap();
    let common = fx.template("tree/common", "common");
    manager.handle(&touched([&pinned, &common])).await.unwrap();
    assert_eq!(
        fx.outputs(),
        tree([("general/common", "common"), ("general/kept", "kept")])
    );

    // The destination of a directory binding stays a directory even while
    // it is empty, so no file may be bound there.
    std::fs::create_dir(fx.root().join("templates/empty")).unwrap();
    fx.template("named/x", "file");
    let contested = fx.config(&["x/=@{root}/templates/empty/", "@{root}/templates/named/"]);
    assert!(matches!(
        SecretFileManager::new(contested, provider()),
        Err(SecretError::StructureConflict { .. })
    ));
}

#[tokio::test]
async fn a_destination_stays_with_its_owner_until_one_claim_is_left() {
    let fx = Fixture::new();
    let first = fx.template("a/name", "first");
    std::fs::create_dir(fx.root().join("templates/b")).unwrap();
    let mut manager = SecretFileManager::new(
        fx.config(&["x/=@{root}/templates/a/", "x/=@{root}/templates/b/"]),
        provider(),
    )
    .unwrap();
    manager.inject_all().await.unwrap();

    let second = fx.template("b/name", "second");
    manager.handle(&touched([&second])).await.unwrap();
    assert_eq!(fx.outputs(), tree([("x/name", "first")]));

    std::fs::remove_file(&first).unwrap();
    manager.handle(&touched([&first])).await.unwrap();
    assert_eq!(fx.outputs(), tree([("x/name", "second")]));
}
