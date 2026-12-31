//! What a plan refuses before anything is written.

use super::*;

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

#[test]
fn inline_text_stays_out_of_diagnostics() {
    const MARKER: &str = "inline-marker";
    let fx = Fixture::new();
    let config = fx.config(&[&format!("a={MARKER}"), &format!("a={MARKER}-again")]);

    let debug = format!("{config:#?}");
    let Err(error) = InjectionPlan::new(config, []) else {
        panic!("two bindings share a destination");
    };
    let report = format!("{error} {error:?}");

    assert!(!debug.contains(MARKER), "{debug}");
    assert!(!report.contains(MARKER), "{report}");
}
