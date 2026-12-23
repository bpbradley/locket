//! What `inject` and `exec` check before they start.

use super::*;

#[tokio::test]
async fn status_file_cannot_land_on_an_input_or_an_output() {
    let fx = Fixture::new();
    let key = fx.template("key", "original");
    let previous = fx.write("out/result", "from an earlier run");
    let out = fx.expand("{root}/out");

    let on_input = inject(
        &[
            "--out",
            &out,
            "--status-file",
            &key.to_string_lossy(),
            "--secret",
            &fx.expand("result=@{root}/templates/key"),
        ],
        &[],
    )
    .unwrap();
    assert!(matches!(
        crate::cmd::inject::run(on_input).await,
        Err(LocketError::Secret(SecretError::Overwrite { .. }))
    ));

    let on_output = inject(
        &[
            "--out",
            &out,
            "--status-file",
            &previous.to_string_lossy(),
            "--secret",
            "result=text",
        ],
        &[],
    )
    .unwrap();
    assert!(matches!(
        crate::cmd::inject::run(on_output).await,
        Err(LocketError::Secret(SecretError::Collision { .. }))
    ));

    assert_eq!(std::fs::read_to_string(key).unwrap(), "original");
    assert_eq!(
        std::fs::read_to_string(previous).unwrap(),
        "from an earlier run"
    );
}

#[tokio::test]
async fn a_start_that_fails_is_not_ready_even_after_one_that_succeeded() {
    let fx = Fixture::new();
    let out = fx.expand("{root}/out");
    let status = crate::health::StatusFile::new(fx.root().join("run/ready").as_path().into());
    let status_path = status.to_string();
    let start = |bindings: &[&str]| {
        let flags = bindings.iter().flat_map(|binding| ["--secret", binding]);
        let args: Vec<&str> = ["--out", &out, "--status-file", &status_path]
            .into_iter()
            .chain(flags)
            .collect();
        crate::cmd::inject::run(inject(&args, &[]).unwrap())
    };

    // Two bindings for one file are rejected before anything is written.
    status.mark_ready().unwrap();
    assert!(matches!(
        start(&["a=one", "a=two"]).await,
        Err(LocketError::Secret(SecretError::Collision { .. }))
    ));
    assert!(!status.is_ready());

    // Nothing to publish is a mistake, not an empty success.
    status.mark_ready().unwrap();
    assert!(matches!(
        start(&[]).await,
        Err(LocketError::Secret(SecretError::NoBindings))
    ));
    assert!(!status.is_ready());

    // Valid bindings, but the provider cannot be started.
    status.mark_ready().unwrap();
    start(&["a={{ op://vault/item/field }}"]).await.unwrap_err();
    assert!(!status.is_ready());
    assert_eq!(fx.outputs(), crate::testing::tree([]));
}

#[cfg(feature = "exec")]
#[tokio::test]
async fn exec_never_overwrites_an_env_input_or_starts_the_child() {
    let fx = Fixture::new();
    let env_file = fx.write("app.env", "KEY=value");
    let started = fx.root().join("started");
    let overwrite = fx.expand("{root}/app.env=replacement");

    for env_input in [
        ["--env-file".to_string(), fx.expand("{root}/app.env")],
        ["--env".to_string(), fx.expand("NAME=@{root}/app.env")],
    ] {
        let config = exec(
            &[
                &env_input[0],
                &env_input[1],
                "--secret",
                &overwrite,
                "--",
                "touch",
                &started.to_string_lossy(),
            ],
            &[],
        )
        .unwrap();

        assert!(matches!(
            crate::cmd::exec::run(config).await,
            Err(LocketError::Secret(SecretError::Overwrite { .. }))
        ));
        assert_eq!(std::fs::read_to_string(&env_file).unwrap(), "KEY=value");
        assert!(!started.exists());
    }
}

#[cfg(feature = "exec")]
#[tokio::test]
async fn exec_requires_regular_files_for_every_env_input() {
    use crate::env::EnvError;

    let fx = Fixture::new();
    fx.write("directory/app.env", "KEY=value");
    nix::unistd::mkfifo(&fx.root().join("pipe"), nix::sys::stat::Mode::S_IRWXU).unwrap();
    let started = fx.root().join("started");

    for input in ["directory", "pipe"] {
        for [flag, value] in [
            ["--env-file", "{root}/{input}"],
            ["--env", "@{root}/{input}"],
            ["--env", "NAME=@{root}/{input}"],
        ] {
            let value = fx.expand(&value.replace("{input}", input));
            let config = exec(
                &[flag, &value, "--", "touch", &started.to_string_lossy()],
                &[],
            )
            .unwrap();

            let result = crate::cmd::exec::run(config).await;

            assert!(
                matches!(
                    result,
                    Err(LocketError::Env(EnvError::Secret(
                        SecretError::NotRegularFile(_) | SecretError::UnsupportedSource(_)
                    )))
                ),
                "{flag} {value}: {result:?}"
            );
            assert!(!started.exists());
        }
    }
}
