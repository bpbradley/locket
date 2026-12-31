//! Provider calls and what each failure policy does when one fails.

use super::*;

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
            config.max_file_size = "32".parse().unwrap();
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
