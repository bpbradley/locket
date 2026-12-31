//! How flags, environment variables and TOML become bindings.

use super::*;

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
