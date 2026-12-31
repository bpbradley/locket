//! The shapes a list of bindings takes in TOML and JSON.

use super::*;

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
        r#"{"env_files": 813373}"#,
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
            structured("spaced-literal", " @not a path"),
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
            true, true, true, true, true, true, false, false, false, false, false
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
