//! Command-line parsing and configuration layering, exercised through the
//! real clap definitions.

use super::{Cli, Command, InjectConfig};
use crate::binding::{Binding, EnvSecret, FileSecret, Source};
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
fn exec(args: &[&str], env: &[(&str, &str)]) -> Result<super::ExecConfig, LocketError> {
    let _env = isolated(env);
    match parse("exec", args)? {
        Command::Exec(args) => args.load(),
        other => panic!("expected the exec subcommand, got {other:?}"),
    }
}

#[cfg(feature = "compose")]
fn compose_up(args: &[&str], env: &[(&str, &str)]) -> Result<Vec<EnvSecret>, LocketError> {
    use super::config::compose::ComposeCommand;

    let _env = isolated(env);
    let argv = ["locket", "compose", "--project-name", "project", "up"]
        .into_iter()
        .chain(PROVIDER.iter().copied())
        .chain(args.iter().copied())
        .chain(["service"]);
    match Cli::try_parse_from(argv).map_err(|e| e.to_string())?.cmd {
        Command::Compose(compose) => match compose.cmd {
            ComposeCommand::Up(up) => Ok(up.env.into()),
            other => panic!("expected `up`, got {other:?}"),
        },
        other => panic!("expected the compose subcommand, got {other:?}"),
    }
}

#[cfg(any(feature = "exec", feature = "compose"))]
fn spelled(inputs: &[EnvSecret]) -> Vec<String> {
    inputs
        .iter()
        .map(|input| match serde_json::to_value(input).unwrap() {
            serde_json::Value::String(text) => text,
            other => panic!("expected shorthand text, got {other}"),
        })
        .collect()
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
fn a_command_line_value_is_one_binding_however_many_lines_it_has() {
    let config = inject(&["--secret", "config=first\nother=second"], &[]).unwrap();
    assert_eq!(sources(&config.manager.secrets), ["first\nother=second"]);
}

#[test]
fn an_environment_list_holds_one_binding_per_line() {
    let listed = |list: &str| {
        inject(&[], &[("LOCKET_SECRETS", list)]).map(|config| sources(&config.manager.secrets))
    };

    assert_eq!(
        listed("config=first\nother=second").unwrap(),
        ["first", "second"]
    );
    assert_eq!(listed("a=1,2  \r\nb=3\r\n").unwrap(), ["1,2  ", "3"]);
    assert_eq!(listed("a=1\n").unwrap(), ["1"]);
    assert!(listed("").unwrap().is_empty());

    for broken in ["a=1\n\nb=2", "a=1\ninline-marker continues", "a=1\n\n"] {
        let error = listed(broken).unwrap_err().to_string();
        assert!(error.contains("line 2 of LOCKET_SECRETS"), "{error}");
        assert!(!error.contains("inline-marker"), "{error}");
    }
}

#[test]
fn a_rejected_value_is_named_by_its_flag_and_never_quoted() {
    let error = inject(&["--secret", "inline-marker"], &[])
        .unwrap_err()
        .to_string();

    assert!(error.contains("--secrets"), "{error}");
    assert!(error.contains("missing destination"), "{error}");
    assert!(!error.contains("inline-marker"), "{error}");

    // A line of a list can be the continuation of a longer value, so not
    // even its destination is shown.
    let list = [("LOCKET_SECRETS", "key=first line\nline-marker/../x=rest")];
    let error = inject(&[], &list).unwrap_err().to_string();

    assert!(error.contains("line 2 of LOCKET_SECRETS"), "{error}");
    assert!(error.contains("path cannot contain `..`"), "{error}");
    assert!(!error.contains("line-marker"), "{error}");
}

#[test]
fn help_names_a_list_variable_without_its_value() {
    let _env = isolated(&[("LOCKET_SECRETS", "key=inline-marker")]);
    let help = Cli::command()
        .find_subcommand_mut("inject")
        .expect("inject is a subcommand")
        .render_long_help()
        .to_string();

    assert!(help.contains("LOCKET_SECRETS"), "{help}");
    assert!(!help.contains("inline-marker"), "{help}");
}

#[cfg(all(feature = "exec", feature = "compose"))]
#[test]
fn environment_inputs_apply_in_one_order_for_exec_and_compose() {
    type Case<'a> = (&'a [&'a str], &'a [(&'a str, &'a str)], &'a [&'a str]);

    let cases: [Case; 7] = [
        // Command-line occurrences keep the order they were written in.
        (
            &[
                "--env-file",
                "a",
                "-e",
                "@b",
                "--env-file",
                "c",
                "-e",
                "K=v",
            ],
            &[],
            &["@a", "@b", "@c", "K=v"],
        ),
        // Between the two variables, files come first.
        (
            &[],
            &[("LOCKET_ENV", "@c\nK=v"), ("LOCKET_ENV_FILE", "a\nb\n")],
            &["@a", "@b", "@c", "K=v"],
        ),
        // The environment applies before the command line.
        (&["-e", "@b"], &[("LOCKET_ENV_FILE", "a")], &["@a", "@b"]),
        (&["--env-file", "b"], &[("LOCKET_ENV", "@a")], &["@a", "@b"]),
        // A flag written out replaces its own variable, not the other one.
        (
            &["-e", "@b"],
            &[("LOCKET_ENV", "@a"), ("LOCKET_ENV_FILE", "f")],
            &["@f", "@b"],
        ),
        (&["-e", "K=one\nL=two"], &[], &["K=one\nL=two"]),
        (&["--env", "K=v", "--env", "L=w"], &[], &["K=v", "L=w"]),
    ];

    for (args, env, expected) in cases {
        let exec = exec(&[args, &["--", "true"]].concat(), env).unwrap();
        assert_eq!(spelled(&exec.env), expected, "exec {args:?} {env:?}");

        let compose = compose_up(args, env).unwrap();
        assert_eq!(spelled(&compose), expected, "compose up {args:?} {env:?}");
    }

    let long_names = exec(
        &["--env-files", "a", "--env-overrides", "K=v", "--", "true"],
        &[],
    )
    .unwrap();
    assert_eq!(spelled(&long_names.env), ["@a", "K=v"]);
    assert_eq!(
        spelled(&compose_up(&["--env_file", "a"], &[]).unwrap()),
        ["@a"]
    );

    let error = compose_up(&[], &[("LOCKET_ENV_FILE", "a\n\nb")])
        .unwrap_err()
        .to_string();
    assert!(error.contains("line 2 of LOCKET_ENV_FILE"), "{error}");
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

    let list = |list: &str| volume(&[], &[("LOCKET_VOLUME_DEFAULT_SECRETS", list)]);
    assert_eq!(list("db/pass=text\r\ndb/user=text\n"), Ok(true));
    let empty_line = list("db/pass=text\n\ndb/user=text").unwrap_err();
    assert!(
        empty_line.contains("line 2 of LOCKET_VOLUME_DEFAULT_SECRETS"),
        "{empty_line}"
    );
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
            let config = exec(
                &[flag, &value, "--", "touch", &started.to_string_lossy()],
                &[],
            )
            .unwrap();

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

#[cfg(feature = "exec")]
#[test]
fn exec_configuration_keys_feed_the_same_ordered_list() {
    let fx = Fixture::new();
    let forms = [
        "env-file = \"a\"\nenv = [\"K=v\"]\n",
        "env-files = [\"a\"]\n[env]\nK = \"v\"\n",
        "[exec]\nenv-files = [\"a\"]\nenv-overrides = [\"K=v\"]\n",
    ];

    for form in forms {
        let path = fx.write("locket.toml", form);
        let config = exec(
            &[
                "--config",
                &path.to_string_lossy(),
                "-e",
                "@b",
                "--",
                "true",
            ],
            &[],
        )
        .unwrap_or_else(|e| panic!("form must parse: {e}\n{form}"));
        assert_eq!(spelled(&config.env), ["@a", "K=v", "@b"], "{form}");
    }
}

#[cfg(any(feature = "exec", feature = "compose"))]
async fn foo(inputs: Vec<EnvSecret>) -> String {
    use crate::env::{EnvManager, EnvPlan};
    use secrecy::ExposeSecret;

    let plan = EnvPlan::new(inputs).unwrap();
    let resolved = EnvManager::new(plan, Arc::new(MockProvider::default()))
        .resolve()
        .await
        .unwrap();
    resolved
        .iter()
        .find(|(key, _)| key.as_ref() == "FOO")
        .map(|(_, value)| value.expose_secret().to_string())
        .expect("FOO is defined")
}

#[cfg(all(feature = "exec", feature = "compose"))]
#[tokio::test]
async fn named_bindings_beat_dotenv_files_and_later_inputs_beat_earlier_ones() {
    type Case<'a> = (&'a [&'a str], &'a [(&'a str, &'a str)], &'a str);

    let fx = Fixture::new();
    for name in ["a", "b", "c"] {
        fx.write(name, format!("FOO={name}\n"));
    }
    let cases: [Case; 6] = [
        (
            &[
                "--env-file",
                "{root}/a",
                "-e",
                "@{root}/b",
                "--env-file",
                "{root}/c",
            ],
            &[],
            "c",
        ),
        (
            &["-e", "@{root}/b"],
            &[("LOCKET_ENV_FILE", "{root}/a")],
            "b",
        ),
        (
            &["--env-file", "{root}/b"],
            &[("LOCKET_ENV", "@{root}/a")],
            "b",
        ),
        (
            &[],
            &[("LOCKET_ENV_FILE", "{root}/a"), ("LOCKET_ENV", "@{root}/b")],
            "b",
        ),
        (&["-e", "FOO=named", "--env-file", "{root}/a"], &[], "named"),
        (
            &[
                "-e",
                "FOO=named",
                "--env-file",
                "{root}/a",
                "-e",
                "FOO=override",
            ],
            &[],
            "override",
        ),
    ];

    for (args, env, winner) in cases {
        let args: Vec<String> = args.iter().map(|arg| fx.expand(arg)).collect();
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let env: Vec<(&str, String)> = env.iter().map(|(k, v)| (*k, fx.expand(v))).collect();
        let env: Vec<(&str, &str)> = env.iter().map(|(k, v)| (*k, v.as_str())).collect();

        let exec = exec(&[args.as_slice(), &["--", "true"]].concat(), &env).unwrap();
        assert_eq!(foo(exec.env).await, winner, "exec {args:?} {env:?}");
        let compose = compose_up(&args, &env).unwrap();
        assert_eq!(foo(compose).await, winner, "compose up {args:?} {env:?}");
    }

    // A named binding in a configuration file beats a dotenv file on the
    // command line, and a named binding on the command line beats both.
    let base = fx.write("base.toml", "env = [\"FOO=base\"]\n");
    let base = base.to_string_lossy();
    let file = fx.expand("{root}/a");
    let from_toml = exec(&["--config", &base, "--env-file", &file, "--", "true"], &[]).unwrap();
    assert_eq!(foo(from_toml.env).await, "base");
    let overridden = exec(
        &[
            "--config",
            &base,
            "--env-file",
            &file,
            "-e",
            "FOO=override",
            "--",
            "true",
        ],
        &[],
    )
    .unwrap();
    assert_eq!(foo(overridden.env).await, "override");

    // Layers apply in order, and inside a layer files come before `env`.
    let first = fx.write(
        "first.toml",
        fx.expand("env-files = [\"{root}/c\"]\nenv = [\"@{root}/b\"]\n"),
    );
    let second = fx.write(
        "second.toml",
        fx.expand("env-file = \"{root}/c\"\n[exec]\nenv = [\"@{root}/a\"]\n"),
    );
    let one_layer = exec(&["--config", &first.to_string_lossy(), "--", "true"], &[]).unwrap();
    assert_eq!(foo(one_layer.env).await, "b");
    let two_layers = exec(
        &[
            "--config",
            &first.to_string_lossy(),
            "--config",
            &second.to_string_lossy(),
            "--",
            "true",
        ],
        &[],
    )
    .unwrap();
    assert_eq!(foo(two_layers.env).await, "a");
}
