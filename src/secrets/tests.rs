//! Injection behavior, exercised end to end through [`SecretFileManager`]
//! with a mock provider and a temporary template tree.

use super::{InjectFailurePolicy, InjectionPlan, MemSize, SecretError, SecretFileManager};
use crate::events::{Changes, EventHandler, FsEvent};
use crate::path::AbsolutePath;
use crate::provider::ProviderError;
use crate::testing::{Fixture, MockProvider, tree};
use std::path::Path;
use std::sync::Arc;

/// A batch that says to look at `paths`.
fn touched<P: AsRef<Path>>(paths: impl IntoIterator<Item = P>) -> Changes {
    paths
        .into_iter()
        .map(|path| FsEvent::Changed(AbsolutePath::new(path)))
        .collect()
}

fn provider() -> Arc<MockProvider> {
    Arc::new(MockProvider::new([
        ("test:user", "admin"),
        ("test:pass", "hunter2"),
    ]))
}

async fn inject(
    fx: &Fixture,
    bindings: &[&str],
    provider: &Arc<MockProvider>,
) -> Result<(), SecretError> {
    SecretFileManager::new(fx.config(bindings), provider.clone())?
        .inject_all()
        .await
}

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

#[tokio::test]
async fn each_template_costs_one_provider_call() {
    let fx = Fixture::new();
    fx.template("two_refs", "{{ test:user }}:{{ test:pass }}");
    fx.template("bare", "test:pass");
    fx.template("plain", "no references");
    let provider = provider();

    inject(&fx, &["@{root}/templates/"], &provider)
        .await
        .unwrap();

    assert_eq!(
        fx.outputs(),
        tree([
            ("two_refs", "admin:hunter2"),
            ("bare", "hunter2"),
            ("plain", "no references"),
        ])
    );
    assert_eq!(provider.fetch_calls(), 2);
    assert_eq!(provider.references_requested(), 3);
}

#[tokio::test]
async fn tags_the_provider_does_not_recognize_are_preserved() {
    let fx = Fixture::new();
    fx.template("mixed", "A: {{ op://real/secret }}\nB: {{ test:user }}");
    let provider = provider();

    inject(&fx, &["@{root}/templates/"], &provider)
        .await
        .unwrap();

    assert_eq!(
        fx.outputs(),
        tree([("mixed", "A: {{ op://real/secret }}\nB: admin")])
    );
}

#[tokio::test]
async fn missing_reference_aborts_under_the_error_policy() {
    let fx = Fixture::new();
    fx.template("config", "key: {{ test:missing }}");
    let mut config = fx.config(&["@{root}/templates/"]);
    config.inject_failure_policy = InjectFailurePolicy::Error;

    let result = SecretFileManager::new(config, provider())
        .unwrap()
        .inject_all()
        .await;

    assert!(matches!(
        result,
        Err(SecretError::Provider(ProviderError::NotFound(key))) if key == "test:missing"
    ));
    assert_eq!(fx.outputs(), tree([]));
}

#[tokio::test]
async fn provider_outage_follows_the_failure_policy() {
    let fx = Fixture::new();
    fx.template("config", "user: {{ test:user }}");
    let provider = provider();
    provider.set_outage(true);

    let run = |policy| {
        let mut config = fx.config(&["@{root}/templates/"]);
        config.inject_failure_policy = policy;
        let provider = provider.clone();
        async move { SecretFileManager::new(config, provider)?.inject_all().await }
    };

    assert!(matches!(
        run(InjectFailurePolicy::Error).await,
        Err(SecretError::Provider(ProviderError::Network(_)))
    ));
    assert_eq!(fx.outputs(), tree([]));

    run(InjectFailurePolicy::Ignore).await.unwrap();
    assert_eq!(fx.outputs(), tree([]));

    run(InjectFailurePolicy::Passthrough).await.unwrap();
    assert_eq!(fx.outputs(), tree([("config", "user: {{ test:user }}")]));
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
async fn outputs_that_would_overwrite_inputs_are_rejected_before_any_write() {
    type Expected = fn(&SecretError) -> bool;
    let overwrite: Expected = |e| matches!(e, SecretError::Overwrite { .. });
    let destructive: Expected = |e| matches!(e, SecretError::Destructive { .. });
    let feedback: Expected = |e| matches!(e, SecretError::Loop { .. });

    let fx = Fixture::new();
    fx.template("key", "{{ test:pass }}");
    fx.template("tree/nested", "nested");
    fx.write("managed/input", "{{ test:user }}");
    std::os::unix::fs::symlink(fx.root().join("templates"), fx.root().join("alias")).unwrap();
    let before = Fixture::tree(fx.root());

    let cases: [(&[&str], Expected); 7] = [
        (
            &[
                "result=@{root}/templates/key",
                "{root}/templates/key=replacement",
            ],
            overwrite,
        ),
        (
            &[
                "{root}/templates/key=replacement",
                "result=@{root}/templates/key",
            ],
            overwrite,
        ),
        (&["{root}/templates/key=@{root}/templates/key"], overwrite),
        (&["{root}/alias/key=@{root}/templates/key"], overwrite),
        (
            &["@{root}/templates/key", "{root}/templates/key=replacement"],
            overwrite,
        ),
        (
            // A file arriving in the tree later could map onto the input.
            &[
                "{root}/managed/=@{root}/templates/tree/",
                "result=@{root}/managed/input",
            ],
            destructive,
        ),
        (
            &[
                "tree/=@{root}/templates/tree/",
                "{root}/alias/tree/generated=text",
            ],
            feedback,
        ),
    ];

    for (bindings, expected) in cases {
        for policy in [
            InjectFailurePolicy::Error,
            InjectFailurePolicy::Passthrough,
            InjectFailurePolicy::Ignore,
        ] {
            let provider = provider();
            let config = fx.config(bindings).with_failure_policy(policy);

            let error = SecretFileManager::new(config, provider.clone())
                .err()
                .unwrap_or_else(|| panic!("{bindings:?} must be rejected under {policy}"));

            assert!(expected(&error), "{bindings:?}: unexpected {error:?}");
            assert_eq!(provider.fetch_calls(), 0);
            assert_eq!(Fixture::tree(fx.root()), before, "{bindings:?}");
        }
    }
}

#[tokio::test]
async fn output_beside_an_input_is_allowed() {
    let fx = Fixture::new();
    fx.template("key", "{{ test:pass }}");

    inject(
        &fx,
        &["{root}/templates/rendered=@{root}/templates/key"],
        &provider(),
    )
    .await
    .unwrap();

    assert_eq!(
        Fixture::tree(&fx.root().join("templates")),
        tree([("key", "{{ test:pass }}"), ("rendered", "hunter2")])
    );
}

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

/// Passthrough publishes an unresolved source when the provider fails. A
/// source that cannot be read is never published under any policy.
#[tokio::test]
async fn an_unreadable_source_is_never_published() {
    type Expected = fn(&SecretError) -> bool;

    let fx = Fixture::new();
    let provider = provider();
    let cases: [(&str, &[u8], bool, Expected); 3] = [
        ("large", &[b'x'; 33], false, |e| {
            matches!(
                e,
                SecretError::SourceTooLarge {
                    size: 33,
                    limit: 32,
                    ..
                }
            )
        }),
        ("binary", &[0xff, 0xfe], false, |e| {
            matches!(e, SecretError::InvalidUtf8(_))
        }),
        (
            "vanished",
            b"{{ test:pass }}",
            true,
            |e| matches!(e, SecretError::SourceMissing(path) if path.ends_with("templates/vanished")),
        ),
    ];

    for (name, content, vanishes, expected) in cases {
        for policy in [
            InjectFailurePolicy::Error,
            InjectFailurePolicy::Passthrough,
            InjectFailurePolicy::Ignore,
        ] {
            let source = fx.template(name, content);
            let mut config = fx.config(&[&format!("@{{root}}/templates/{name}")]);
            config.inject_failure_policy = policy;
            config.max_file_size = MemSize::new(32);
            let mut manager = SecretFileManager::new(config, provider.clone()).unwrap();
            if vanishes {
                std::fs::remove_file(&source).unwrap();
            }

            let result = manager.inject_all().await;

            match policy {
                InjectFailurePolicy::Ignore => result.unwrap(),
                _ => {
                    let error = result.unwrap_err();
                    assert!(expected(&error), "{name} under {policy:?}: {error}");
                }
            }
            assert_eq!(fx.outputs(), tree([]), "{name} under {policy:?}");
        }
    }
    assert_eq!(provider.fetch_calls(), 0);
}

#[test]
fn inline_text_stays_out_of_diagnostics() {
    const MARKER: &str = "inline-marker";
    let fx = Fixture::new();
    let config = fx.config(&[&format!("a={MARKER}"), &format!("a={MARKER}-again")]);

    let debug = format!("{config:#?}");
    let Err(error) = InjectionPlan::new(config) else {
        panic!("two bindings share a destination");
    };
    let report = format!("{error} {error:?}");

    assert!(!debug.contains(MARKER), "{debug}");
    assert!(!report.contains(MARKER), "{report}");
}

/// A fixture whose output root already holds a link that leads outside it.
fn redirected(link: &str) -> Fixture {
    let fx = Fixture::new();
    fx.template("app/config", "{{ test:pass }}");
    fx.write("outside/config", "original");
    std::fs::create_dir_all(fx.out()).unwrap();
    std::os::unix::fs::symlink(fx.root().join("outside"), fx.out().join(link)).unwrap();
    fx
}

#[tokio::test]
async fn a_link_inside_the_output_root_never_redirects_a_write() {
    let bindings = [
        "app/config=inline text",
        "app/=@{root}/templates/app/",
        "app/=@{root}/templates/app/config",
        "app/deeper/config=inline text",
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
        .handle(&Changes::from_iter([FsEvent::Moved {
            from: AbsolutePath::new(&config_tpl),
            to: AbsolutePath::new(&moved),
        }]))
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

/// A provider that fails, but only after the source it was asked about has
/// been rewritten.
struct RewritesThenFails(std::path::PathBuf);

impl crate::provider::ReferenceParser for RewritesThenFails {
    fn parse(&self, raw: &str) -> Option<crate::provider::SecretReference> {
        MockProvider::default().parse(raw)
    }
}

#[async_trait::async_trait]
impl crate::provider::SecretsProvider for RewritesThenFails {
    async fn fetch_map(
        &self,
        _: &[crate::provider::SecretReference],
    ) -> Result<
        std::collections::HashMap<crate::provider::SecretReference, secrecy::SecretString>,
        ProviderError,
    > {
        std::fs::write(&self.0, "rewritten: {{ test:user }}").unwrap();
        Err(ProviderError::RateLimit)
    }
}

#[tokio::test]
async fn passthrough_publishes_the_snapshot_that_failed_to_resolve() {
    let fx = Fixture::new();
    let source = fx.template("config", "user: {{ test:user }}");
    let config = fx
        .config(&["@{root}/templates/config", "copy=@{root}/templates/config"])
        .with_failure_policy(InjectFailurePolicy::Passthrough);

    SecretFileManager::new(config, Arc::new(RewritesThenFails(source)))
        .unwrap()
        .inject_all()
        .await
        .unwrap();

    assert_eq!(
        fx.outputs(),
        tree([
            ("config", "user: {{ test:user }}"),
            ("copy", "user: {{ test:user }}"),
        ])
    );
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

#[tokio::test]
async fn what_a_quiet_period_undid_is_still_looked_at() {
    let fx = Fixture::new();
    let first = fx.template("app/first", "{{ test:user }}");
    let second = fx.template("app/second", "{{ test:pass }}");
    let mut manager =
        SecretFileManager::new(fx.config(&["app/=@{root}/templates/app/"]), provider()).unwrap();
    manager.inject_all().await.unwrap();
    assert_eq!(
        fx.outputs(),
        tree([("app/first", "admin"), ("app/second", "hunter2")])
    );
    let changed = |path: &Path| FsEvent::Changed(AbsolutePath::new(path));

    std::fs::write(&first, "rewritten").unwrap();
    std::fs::remove_file(&first).unwrap();
    manager
        .handle(&Changes::from_iter([changed(&first), changed(&first)]))
        .await
        .unwrap();
    assert_eq!(fx.outputs(), tree([("app/second", "hunter2")]));

    let renamed = fx.root().join("templates/app/renamed");
    std::fs::rename(&second, &renamed).unwrap();
    std::fs::remove_file(&renamed).unwrap();
    let moved = FsEvent::Moved {
        from: AbsolutePath::new(&second),
        to: AbsolutePath::new(&renamed),
    };
    manager
        .handle(&Changes::from_iter([moved, changed(&renamed)]))
        .await
        .unwrap();
    assert!(fx.outputs().is_empty());
}

#[tokio::test]
async fn lost_events_are_made_up_for_by_looking_at_every_source() {
    let fx = Fixture::new();
    let edited = fx.template("app/edited", "{{ test:user }}");
    let removed = fx.template("app/removed", "plain");
    fx.template("key", "{{ test:user }}");
    let mut manager = SecretFileManager::new(
        fx.config(&["app/=@{root}/templates/app/", "@{root}/templates/key"]),
        provider(),
    )
    .unwrap();
    manager.inject_all().await.unwrap();

    std::fs::write(&edited, "{{ test:pass }}").unwrap();
    std::fs::remove_file(&removed).unwrap();
    fx.template("app/added", "added");
    manager
        .handle(&Changes::from_iter([FsEvent::Overflow]))
        .await
        .unwrap();

    assert_eq!(
        fx.outputs(),
        tree([
            ("app/added", "added"),
            ("app/edited", "hunter2"),
            ("key", "admin")
        ])
    );
}
