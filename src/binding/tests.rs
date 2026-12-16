use super::*;
use serde::{Deserialize, Serialize};
use std::path::Path;

fn file(input: &str) -> FileSecret {
    input
        .parse()
        .unwrap_or_else(|e| panic!("'{input}' must parse: {e}"))
}

fn bound<D: Dest + fmt::Debug>(secret: &Secret<D>) -> (&D, &Source) {
    match secret.binding() {
        Binding::Bound { dst, src } => (dst, src),
        other => panic!("expected a bound binding, got {other:?}"),
    }
}

fn inline(text: &str) -> Source {
    Source::Inline(text.to_string())
}

fn disk(path: &str) -> Source {
    Source::Disk(path.parse().unwrap())
}

#[test]
fn file_destinations_resolve_against_the_output_root() {
    let out = AbsolutePath::new("/out");
    let cases = [
        ("db_pass={{ bao://x }}", "/out/db_pass", DestKind::File),
        (
            "db/db_pass={{ bao://x }}",
            "/out/db/db_pass",
            DestKind::File,
        ),
        ("/run/app/key={{ bao://x }}", "/run/app/key", DestKind::File),
        ("app/=@/tpl/app/", "/out/app", DestKind::Dir),
        ("/run/app/=@/tpl/app", "/run/app", DestKind::Dir),
        ("/=@/tpl/app", "/", DestKind::Dir),
    ];

    for (input, resolved, kind) in cases {
        let secret = file(input);
        let (dst, _) = bound(&secret);
        assert_eq!(dst.resolve(&out).as_path(), Path::new(resolved), "{input}");
        assert_eq!(dst.kind(), kind, "{input}");
    }
}

#[test]
fn disk_sources_keep_their_spelling_without_touching_the_disk() {
    let named = file("auth_key=@missing/dir/../key.pem");
    assert_eq!(bound(&named).1, &disk("missing/dir/../key.pem"));

    let anonymous = file("@/nonexistent/locket/key.pem");
    assert_eq!(
        anonymous.path().map(|p| p.as_path()),
        Some(Path::new("/nonexistent/locket/key.pem"))
    );

    // A leading `@` decides the form before any `=` is considered.
    let with_equals = file("@path=with=equals");
    assert_eq!(
        with_equals.binding(),
        &Binding::Anonymous("path=with=equals".parse().unwrap())
    );
}

#[test]
fn only_the_destination_is_trimmed() {
    let secret = file("  db_pass  = {{ bao://x }} \n");
    let (dst, src) = bound(&secret);
    assert_eq!(dst.to_string(), "db_pass");
    assert_eq!(src, &inline(" {{ bao://x }} \n"));

    assert_eq!(bound(&file("key=@/path")).1, &disk("/path"));
    assert_eq!(bound(&file("key= @/path")).1, &inline(" @/path"));
    assert_eq!(bound(&file("key= ")).1, &inline(" "));
    assert_eq!(bound(&file("key=text  ")).1, &inline("text  "));
}

#[test]
fn a_reference_keeps_its_query_as_source_text() {
    let reference = "op://vault/item/field?attribute=totp&digits=6";
    let secret = file(&format!("code={reference}"));
    assert_eq!(bound(&secret).1, &inline(reference));
}

macro_rules! assert_parse_err {
    ($kind:ty, $input:expr, $pattern:pat) => {
        match <$kind>::from_str($input) {
            Err($pattern) => {}
            other => panic!(
                "input {:?}: expected {}, got {other:?}",
                $input,
                stringify!($pattern)
            ),
        }
    };
}

#[test]
fn file_parse_errors() {
    use BindingError as E;
    use DestError::Path as P;

    assert_parse_err!(FileSecret, "", E::Empty);
    assert_parse_err!(FileSecret, " \n", E::Empty);
    assert_parse_err!(FileSecret, "bare_string", E::MissingDest);
    assert_parse_err!(FileSecret, " @/not/immediate", E::MissingDest);
    assert_parse_err!(FileSecret, "{{ bao://x }}", E::MissingDest);
    // The `=` of a query parameter never separates a destination.
    assert_parse_err!(FileSecret, "{{ bao://x?a=b }}", E::MissingDest);
    assert_parse_err!(
        FileSecret,
        "op://vault/item/field?attribute=totp",
        E::MissingDest
    );
    assert_parse_err!(FileSecret, " bao://kv/x?a=b", E::MissingDest);
    assert_parse_err!(FileSecret, "app/={{ bao://x }}", E::InlineIntoDir(_));
    assert_parse_err!(FileSecret, "={{ bao://x }}", E::EmptyDest);
    assert_parse_err!(FileSecret, "  ={{ bao://x }}", E::EmptyDest);
    assert_parse_err!(FileSecret, "key=", E::EmptySource);
    assert_parse_err!(FileSecret, "key=@", E::EmptySource);
    assert_parse_err!(FileSecret, "@", E::EmptySource);
    assert_parse_err!(FileSecret, "key=@a\0b", E::InvalidSource(PathError::Nul));
    assert_parse_err!(FileSecret, "@a\0b", E::InvalidSource(PathError::Nul));
    assert_parse_err!(
        FileSecret,
        "../evil=text",
        E::InvalidDest {
            source: P(PathError::ParentDir),
            ..
        }
    );
    assert_parse_err!(
        FileSecret,
        "a/../b=text",
        E::InvalidDest {
            source: P(PathError::ParentDir),
            ..
        }
    );
    assert_parse_err!(
        FileSecret,
        "rel\0=text",
        E::InvalidDest {
            source: P(PathError::Nul),
            ..
        }
    );
    assert_parse_err!(
        FileSecret,
        "/abs\0=text",
        E::InvalidDest {
            source: P(PathError::Nul),
            ..
        }
    );
}

#[test]
fn env_destinations_are_variable_names() {
    use BindingError as E;
    use DestError::EnvKey as K;

    for input in ["KEY={{ bao://x }}", "_KEY1={{ bao://x }}", "TOKEN=@.token"] {
        assert!(EnvSecret::from_str(input).is_ok(), "'{input}' should parse");
    }
    let dotenv: EnvSecret = "@.env".parse().unwrap();
    assert!(matches!(dotenv.binding(), Binding::Anonymous(_)));

    assert_parse_err!(EnvSecret, "=text", E::EmptyDest);
    assert_parse_err!(
        EnvSecret,
        "1KEY=text",
        E::InvalidDest {
            source: K(EnvKeyError::InvalidStart('1')),
            ..
        }
    );
    assert_parse_err!(
        EnvSecret,
        "db/pass=text",
        E::InvalidDest {
            source: K(EnvKeyError::InvalidChar('/')),
            ..
        }
    );
    assert_parse_err!(
        EnvSecret,
        "A B=text",
        E::InvalidDest {
            source: K(EnvKeyError::InvalidChar(' ')),
            ..
        }
    );
}

#[test]
fn volume_destinations_stay_inside_the_volume() {
    use DestError::Path as P;

    let lower = |input: &str| FileSecret::from(input.parse::<VolumeSecret>().unwrap());
    assert_eq!(
        lower("db/db_pass={{ bao://x }}"),
        file("db/db_pass={{ bao://x }}")
    );
    assert_eq!(lower("app/=@/tpl/app"), file("app/=@/tpl/app"));
    assert_eq!(lower("@/tpl/key.pem"), file("@/tpl/key.pem"));

    for input in ["/abs/file=text", "/=@/tpl"] {
        assert_parse_err!(
            VolumeSecret,
            input,
            BindingError::InvalidDest {
                source: P(PathError::NotRelative),
                ..
            }
        );
    }
    for input in ["../escape=text", "a/../../b=text"] {
        assert_parse_err!(
            VolumeSecret,
            input,
            BindingError::InvalidDest {
                source: P(PathError::ParentDir),
                ..
            }
        );
    }
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct Config {
    #[serde(default, deserialize_with = "bindings")]
    secrets: Vec<FileSecret>,
    #[serde(default, deserialize_with = "env_files")]
    env_files: Vec<EnvSecret>,
}

fn toml_secrets(input: &str) -> Result<Vec<FileSecret>, String> {
    toml::from_str::<Config>(input)
        .map(|config| config.secrets)
        .map_err(|e| e.message().to_string())
}

fn json_secrets(input: &str) -> Result<Vec<FileSecret>, String> {
    serde_json::from_str::<Config>(input)
        .map(|config| config.secrets)
        .map_err(|e| e.to_string())
}

#[test]
fn a_list_of_bindings_has_three_shapes() {
    let single = toml_secrets(r#"secrets = "db/pass={{ bao://x }}""#).unwrap();
    assert_eq!(single, [file("db/pass={{ bao://x }}")]);

    let list = toml_secrets(
        r#"
        secrets = [
            "db/pass={{ bao://x }}",
            "@/tpl/key.pem",
            { dst = "app/key", template = "@not a path" },
            { dst = "certs/", file = "/tpl/cert.pem" },
            { file = "relative.yaml" },
        ]
        "#,
    )
    .unwrap();
    assert_eq!(
        list[..2],
        [file("db/pass={{ bao://x }}"), file("@/tpl/key.pem")]
    );
    assert_eq!(bound(&list[2]).1, &inline("@not a path"));
    assert_eq!(list[3], file("certs/=@/tpl/cert.pem"));
    assert_eq!(list[4], file("@relative.yaml"));

    let table = toml_secrets(
        r#"
        [secrets]
        db_pass = "{{ bao://x }}"
        "db/nested" = "@/tpl/nested"
        "#,
    )
    .unwrap();
    assert_eq!(
        table,
        [
            file("db/nested=@/tpl/nested"),
            file("db_pass={{ bao://x }}")
        ]
    );
}

#[test]
fn a_table_names_destinations_and_an_array_item_is_one_binding() {
    let table = toml_secrets(
        r#"
        [secrets]
        dst = "a"
        template = "b"
        "#,
    )
    .unwrap();
    assert_eq!(table, [file("dst=a"), file("template=b")]);

    let array = toml_secrets(
        r#"
        [[secrets]]
        dst = "a"
        template = "b"
        "#,
    )
    .unwrap();
    assert_eq!(array, [file("a=b")]);
}

#[test]
fn structured_bindings_report_their_own_error() {
    let ambiguous = BindingError::AmbiguousSource.to_string();

    for input in [
        r#"{"secrets": [{"dst": "a", "file": "/tpl/a", "template": "t"}]}"#,
        r#"{"secrets": [{"template": "t", "dst": "a", "file": "/tpl/a"}]}"#,
        r#"{"secrets": [{"file": "/tpl/a", "template": "t"}]}"#,
        r#"{"secrets": [{"dst": "a"}]}"#,
    ] {
        let error = json_secrets(input).unwrap_err();
        assert!(error.contains(&ambiguous), "{input}: {error}");
    }

    let both = toml_secrets(r#"secrets = [{ template = "t", file = "/tpl/a", dst = "a" }]"#);
    assert!(both.unwrap_err().contains(&ambiguous));

    let no_dest = toml_secrets(r#"secrets = [{ template = "t" }]"#).unwrap_err();
    assert!(
        no_dest.contains(&BindingError::MissingDest.to_string()),
        "{no_dest}"
    );

    let unknown = toml_secrets(r#"secrets = [{ dst = "a", content = "t" }]"#).unwrap_err();
    assert!(unknown.contains("unknown field `content`"), "{unknown}");
}

#[test]
fn table_keys_naming_one_destination_are_rejected() {
    let error = toml_secrets(
        r#"
        [secrets]
        "a" = "first"
        " a" = "second"
        "#,
    )
    .unwrap_err();
    assert!(
        error.contains("' a' and 'a' name the same destination"),
        "{error}"
    );
}

#[test]
fn errors_never_quote_a_value() {
    let rejected = [
        r#"{"secrets": "../escape=s3cr3t"}"#,
        r#"{"secrets": ["app/=s3cr3t"]}"#,
        r#"{"secrets": [813373]}"#,
        r#"{"secrets": [["s3cr3t"]]}"#,
        r#"{"secrets": 813373}"#,
        r#"{"secrets": {"../escape": "s3cr3t"}}"#,
        r#"{"secrets": {"dir/": "s3cr3t"}}"#,
        r#"{"secrets": {"name": 813373}}"#,
        r#"{"secrets": {"name": ["s3cr3t"]}}"#,
        r#"{"secrets": [{"dst": "a", "template": 813373}]}"#,
        r#"{"secrets": [{"dst": "a", "template": "s3cr3t", "file": "/tpl/a"}]}"#,
        r#"{"secrets": [{"dst": "dir/", "template": "s3cr3t"}]}"#,
        r#"{"secrets": [{"template": "s3cr3t"}]}"#,
        r#"{"secrets": [{"dst": "a", "template": "s3cr3t", "template": "again"}]}"#,
    ];

    for input in rejected {
        let error = json_secrets(input).expect_err(input);
        assert!(
            !error.contains("s3cr3t") && !error.contains("813373"),
            "{input}: {error}"
        );
    }
}

#[test]
fn serialization_reads_back_as_the_same_binding() {
    let structured = |dst: &str, template: &str| -> FileSecret {
        serde_json::from_value(serde_json::json!({ "dst": dst, "template": template })).unwrap()
    };
    let config = Config {
        secrets: vec![
            file("db/pass={{ bao://x }}"),
            file("spaced= text with\ntwo lines  "),
            file("code=op://vault/item/field?attribute=totp"),
            file("certs/=@missing/cert.pem"),
            file("/=@/tpl/root"),
            file("@/tpl/key=odd.pem"),
            structured("literal", "@not a path"),
            structured("a=b", "text"),
            structured("@handle", "text"),
            structured("a{{b", "text"),
        ],
        env_files: vec![
            parse_env_file(".env").unwrap(),
            parse_env_file("@@starts-with-at").unwrap(),
        ],
    };

    let json = serde_json::to_value(&config).unwrap();
    let as_text: Vec<bool> = json["secrets"]
        .as_array()
        .unwrap()
        .iter()
        .map(serde_json::Value::is_string)
        .collect();
    assert_eq!(
        as_text,
        [
            true, true, true, true, true, true, false, false, false, false
        ],
        "shorthand is kept wherever it reads back unchanged: {json}"
    );
    assert_eq!(json["secrets"][4], "/=@/tpl/root");
    assert_eq!(json["env_files"][1], "@@starts-with-at");

    assert_eq!(serde_json::from_value::<Config>(json).unwrap(), config);

    let toml = toml::to_string(&config).unwrap();
    assert_eq!(toml::from_str::<Config>(&toml).unwrap(), config, "{toml}");
}

#[test]
fn a_path_that_is_not_text_fails_to_serialize() {
    use std::os::unix::ffi::OsStringExt;

    let path = SourcePath::new(std::ffi::OsString::from_vec(vec![b'/', 0xff])).unwrap();
    let secret = FileSecret::anonymous(path);

    assert!(serde_json::to_string(&secret).is_err());
}
