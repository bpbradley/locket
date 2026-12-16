//! Injection behavior, exercised end to end through [`SecretFileManager`]
//! with a mock provider and a temporary template tree.

use super::{InjectFailurePolicy, SecretError, SecretFileManager};
use crate::provider::ProviderError;
use crate::testing::{Fixture, MockProvider, tree};
use std::sync::Arc;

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
    let fx = Fixture::new();
    fx.template("pass", "{{ test:pass }}");
    let provider = provider();

    let result = inject(
        &fx,
        &[
            "@{root}/templates/",
            "db/pass=@{root}/templates/pass",
            "app/pass=@{root}/templates/pass",
        ],
        &provider,
    )
    .await;

    assert!(matches!(result, Err(SecretError::SourceConflict { .. })));
    assert_eq!(provider.fetch_calls(), 0);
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
