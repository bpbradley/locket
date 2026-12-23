//! The order in which env inputs apply, and which value wins.

use super::*;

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
