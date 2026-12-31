//! The `[DEST=]SOURCE` text form, for each kind of destination.

use super::*;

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
fn disk_sources_are_kept_as_written_without_touching_the_disk() {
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
fn whitespace_is_ignored_around_a_destination_and_before_an_at_sign() {
    let secret = file("  db_pass  = {{ bao://x }} \n");
    let (dst, src) = bound(&secret);
    assert_eq!(dst.to_string(), "db_pass");
    assert_eq!(src, &inline(" {{ bao://x }} \n"));

    assert_eq!(bound(&file("key=@/path")).1, &disk("/path"));
    assert_eq!(bound(&file("key= @/path")).1, &disk("/path"));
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
