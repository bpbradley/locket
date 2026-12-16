//! Command-line parsing and configuration layering, exercised through the
//! real clap definitions.

use super::{Cli, Command, InjectConfig};
use crate::binding::{Binding, FileSecret, Source};
use crate::error::LocketError;
use crate::secrets::{SecretError, SecretFileManager};
use crate::testing::{EnvGuard, Fixture, MockProvider};
use clap::{CommandFactory, Parser};
use std::sync::Arc;

/// Sets `vars` and clears every other variable the command line reads, so
/// that nothing leaks into parsing from the shell that runs the tests.
fn isolated(vars: &[(&str, &str)]) -> EnvGuard {
    fn read_by(command: &clap::Command, names: &mut Vec<String>) {
        names.extend(
            command
                .get_arguments()
                .filter_map(|arg| arg.get_env())
                .map(|name| name.to_string_lossy().into_owned()),
        );
        for subcommand in command.get_subcommands() {
            read_by(subcommand, names);
        }
    }

    let mut names = Vec::new();
    read_by(&Cli::command(), &mut names);
    EnvGuard::new(vars, &names)
}

const PROVIDER: &[&str] = &["--provider", "op", "--op-token", "unused"];

fn parse(subcommand: &str, args: &[&str]) -> Result<Command, LocketError> {
    let argv = ["locket", subcommand]
        .into_iter()
        .chain(PROVIDER.iter().copied())
        .chain(args.iter().copied());
    Ok(Cli::try_parse_from(argv).map_err(|e| e.to_string())?.cmd)
}

fn inject(args: &[&str], env: &[(&str, &str)]) -> Result<InjectConfig, LocketError> {
    let _env = isolated(env);
    match parse("inject", args)? {
        Command::Inject(args) => args.load(),
        other => panic!("expected the inject subcommand, got {other:?}"),
    }
}

#[cfg(feature = "exec")]
fn exec(args: &[&str]) -> Result<super::ExecConfig, LocketError> {
    let _env = isolated(&[]);
    match parse("exec", args)? {
        Command::Exec(args) => args.load(),
        other => panic!("expected the exec subcommand, got {other:?}"),
    }
}

fn sources(secrets: &[FileSecret]) -> Vec<String> {
    secrets
        .iter()
        .map(|secret| match secret.binding() {
            Binding::Bound {
                src: Source::Inline(text),
                ..
            } => text.clone(),
            other => panic!("expected an inline binding, got {other:?}"),
        })
        .collect()
}

#[test]
fn repeated_flags_each_add_one_binding_and_keep_commas() {
    let config = inject(&["--secret", "list=a,b", "--secret", "other= c  "], &[]).unwrap();
    assert_eq!(sources(&config.manager.secrets), ["a,b", " c  "]);
}

#[test]
fn newline_splits_a_command_line_value() {
    let config = inject(&["--secret", "first=a\nsecond=b"], &[]).unwrap();
    assert_eq!(sources(&config.manager.secrets), ["a", "b"]);
}

#[test]
fn newline_splits_an_environment_list() {
    let config = inject(&[], &[("LOCKET_SECRETS", "first=a,b\nsecond=c")]).unwrap();
    assert_eq!(sources(&config.manager.secrets), ["a,b", "c"]);
}

#[test]
fn documented_toml_forms_parse_independently() {
    let fx = Fixture::new();
    fx.template("app/config", "content");

    let forms = [
        r#"
        secrets = [
            "db/db_pass={{ op://vault/db/pass }}",
            { dst = "app/", file = "{root}/templates/app" },
        ]
        "#,
        r#"
        [secrets]
        db_pass = "{{ op://vault/db/pass }}"
        "db/db_pass" = "{{ op://vault/db/pass }}"
        "#,
        r#"
        [[secrets]]
        dst = "db/db_pass"
        template = "{{ op://vault/db/pass }}"

        [[secrets]]
        dst = "app/"
        file = "{root}/templates/app"
        "#,
    ];

    for form in forms {
        let path = fx.write("locket.toml", fx.expand(form));
        let config = inject(&["--config", &path.to_string_lossy()], &[])
            .unwrap_or_else(|e| panic!("form must parse: {e}\n{form}"));
        assert_eq!(config.manager.secrets.len(), 2, "{form}");
    }
}

fn image_config(fx: &Fixture) -> String {
    let toml = include_str!("../../docker/locket.toml")
        .replace("@/templates/", "@{root}/templates/")
        .replace("/dev/shm/locket/ready", "{root}/ready");
    fx.write("image.toml", fx.expand(&toml))
        .to_string_lossy()
        .into_owned()
}

#[test]
fn image_default_root_binding_is_appended_to_user_bindings() {
    let fx = Fixture::new();
    let image = image_config(&fx);

    let alone = inject(&["--config", &image], &[]).unwrap();
    assert_eq!(
        alone.manager.secrets,
        [fx.binding("@{root}/templates/")],
        "the image routes its template directory by default"
    );

    let with_inline = inject(&["--config", &image, "--secret", "extra=inline"], &[]).unwrap();
    assert_eq!(
        with_inline.manager.secrets,
        [fx.binding("@{root}/templates/"), fx.binding("extra=inline")]
    );
}

#[test]
fn image_default_conflicts_with_an_explicit_root_binding() {
    let fx = Fixture::new();
    let image = image_config(&fx);
    let explicit_root = fx.expand("{root}/out/=@{root}/templates/");

    let config = inject(&["--config", &image, "--secret", &explicit_root], &[]).unwrap();
    assert_eq!(config.manager.secrets.len(), 2);

    let manager = SecretFileManager::new(config.manager, Arc::new(MockProvider::default()));
    assert!(matches!(manager, Err(SecretError::SourceConflict { .. })));
}

#[cfg(all(feature = "volume", target_os = "linux"))]
#[test]
fn volume_defaults_reject_destinations_outside_the_volume() {
    let volume = |args: &[&str], env: &[(&str, &str)]| {
        let _env = isolated(env);
        Cli::try_parse_from(["locket", "volume"].iter().chain(args).copied())
            .map(|cli| matches!(cli.cmd, Command::Volume(_)))
            .map_err(|e| e.to_string())
    };

    assert_eq!(volume(&["--secrets", "db/pass=text"], &[]), Ok(true));

    for dest in ["/etc/app/pass", "../pass"] {
        let binding = format!("{dest}=text");

        let flag = volume(&["--secrets", &binding], &[]).unwrap_err();
        assert!(flag.contains("invalid destination"), "{flag}");

        let env = volume(&[], &[("LOCKET_VOLUME_DEFAULT_SECRETS", &binding)]).unwrap_err();
        assert!(env.contains("invalid destination"), "{env}");
    }
}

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
        super::inject::run(on_input).await,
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
        super::inject::run(on_output).await,
        Err(LocketError::Secret(SecretError::Collision { .. }))
    ));

    assert_eq!(std::fs::read_to_string(key).unwrap(), "original");
    assert_eq!(
        std::fs::read_to_string(previous).unwrap(),
        "from an earlier run"
    );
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
        let config = exec(&[
            &env_input[0],
            &env_input[1],
            "--secret",
            &overwrite,
            "--",
            "touch",
            &started.to_string_lossy(),
        ])
        .unwrap();

        assert!(matches!(
            super::exec::run(config).await,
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
            let config = exec(&[flag, &value, "--", "touch", &started.to_string_lossy()]).unwrap();

            let result = super::exec::run(config).await;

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

#[test]
fn toml_errors_name_the_place_without_quoting_the_line() {
    let fx = Fixture::new();
    let config = fx.write(
        "locket.toml",
        "out = \"/run/secrets\"\nsecrets = [\"key=inline-marker\" \"other=text\"]\n",
    );

    let error = inject(&["--config", &config.to_string_lossy()], &[])
        .expect_err("the array is missing a comma")
        .to_string();

    assert!(error.contains("locket.toml"), "{error}");
    assert!(error.contains("line 2, column"), "{error}");
    assert!(!error.contains("inline-marker"), "{error}");
}
