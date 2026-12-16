//! How bindings are written in configuration files and saved state.
//!
//! Error messages name destinations and fields but never quote a value,
//! since a value can be inline secret text.

use super::{
    Binding, BindingError, Dest, EnvSecret, Secret, Source, parse_env_file, shorthand_keeps,
    source_path,
};
use crate::source::SourcePath;
use serde::de::{self, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::ser::{self, SerializeMap};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use std::marker::PhantomData;

/// Implements the scalar `Visitor` methods to fail with a fixed message,
/// where the default implementations would quote the value.
macro_rules! reject_scalars {
    ($message:expr) => {
        fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self::Value, E> {
            Err(E::custom($message))
        }
        fn visit_i64<E: de::Error>(self, _: i64) -> Result<Self::Value, E> {
            Err(E::custom($message))
        }
        fn visit_u64<E: de::Error>(self, _: u64) -> Result<Self::Value, E> {
            Err(E::custom($message))
        }
        fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self::Value, E> {
            Err(E::custom($message))
        }
    };
}

/// A string, or `None` for any other value, so the caller reports the
/// problem by field name.
struct Text(Option<String>);

impl Text {
    fn required<E: de::Error>(self, what: impl fmt::Display) -> Result<String, E> {
        self.0
            .ok_or_else(|| E::custom(format_args!("{what} must be a string")))
    }
}

impl<'de> Deserialize<'de> for Text {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct TextVisitor;

        impl<'de> Visitor<'de> for TextVisitor {
            type Value = Option<String>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a string")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(Some(v.to_owned()))
            }
            fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
                Ok(Some(v))
            }
            fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self::Value, E> {
                Ok(None)
            }
            fn visit_i64<E: de::Error>(self, _: i64) -> Result<Self::Value, E> {
                Ok(None)
            }
            fn visit_u64<E: de::Error>(self, _: u64) -> Result<Self::Value, E> {
                Ok(None)
            }
            fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self::Value, E> {
                Ok(None)
            }
            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(None)
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(None)
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(None)
            }
        }

        deserializer.deserialize_any(TextVisitor).map(Text)
    }
}

#[derive(Deserialize)]
#[serde(field_identifier, rename_all = "lowercase")]
enum Field {
    Dst,
    Template,
    File,
}

impl Field {
    fn name(&self) -> &'static str {
        match self {
            Self::Dst => "dst",
            Self::Template => "template",
            Self::File => "file",
        }
    }
}

/// `template` and `file` are literal. There is no `@` handling.
fn structured<D: Dest>(
    dst: Option<String>,
    template: Option<String>,
    file: Option<String>,
) -> Result<Secret<D>, BindingError> {
    let src = match (template, file) {
        (Some(template), None) if template.is_empty() => return Err(BindingError::EmptySource),
        (Some(template), None) => Source::Inline(template),
        (None, Some(file)) => Source::Disk(source_path(&file)?),
        _ => return Err(BindingError::AmbiguousSource),
    };
    match (dst, src) {
        (Some(dst), src) => Secret::bound(D::parse_dest(dst.trim())?, src),
        (None, Source::Disk(path)) => Ok(Secret::anonymous(path)),
        (None, Source::Inline(_)) => Err(BindingError::MissingDest),
    }
}

struct SecretVisitor<D>(PhantomData<D>);

impl<'de, D: Dest> Visitor<'de> for SecretVisitor<D> {
    type Value = Secret<D>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a binding: `DEST=SOURCE` text, or a table with `dst` and `template` or `file`")
    }

    reject_scalars!("a binding must be text or a table");

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
        v.parse().map_err(E::custom)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, _: A) -> Result<Self::Value, A::Error> {
        Err(de::Error::custom("a binding must be text or a table"))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let (mut dst, mut template, mut file) = (None, None, None);

        while let Some(field) = map.next_key::<Field>()? {
            let name = field.name();
            let slot = match field {
                Field::Dst => &mut dst,
                Field::Template => &mut template,
                Field::File => &mut file,
            };
            if slot.is_some() {
                return Err(de::Error::duplicate_field(name));
            }
            *slot = Some(
                map.next_value::<Text>()?
                    .required(format_args!("`{name}`"))?,
            );
        }

        structured(dst, template, file).map_err(de::Error::custom)
    }
}

impl<'de, D: Dest> Deserialize<'de> for Secret<D> {
    fn deserialize<De: Deserializer<'de>>(deserializer: De) -> Result<Self, De::Error> {
        deserializer.deserialize_any(SecretVisitor(PhantomData))
    }
}

struct BindingsVisitor<D>(PhantomData<D>);

impl<'de, D: Dest> Visitor<'de> for BindingsVisitor<D> {
    type Value = Vec<Secret<D>>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a binding, a list of bindings, or a table of destinations")
    }

    reject_scalars!("bindings must be text, a list, or a table of destinations");

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
        v.parse().map(|secret| vec![secret]).map_err(E::custom)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut secrets = Vec::with_capacity(seq.size_hint().unwrap_or(0));
        while let Some(secret) = seq.next_element()? {
            secrets.push(secret);
        }
        Ok(secrets)
    }

    /// Every key is a destination, including `dst`, `template` and `file`.
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut entries: Vec<(String, Secret<D>)> =
            Vec::with_capacity(map.size_hint().unwrap_or(0));

        while let Some(key) = map.next_key::<String>()? {
            let source = map
                .next_value::<Text>()?
                .required(format_args!("the source of destination '{key}'"))?;
            let secret = Secret::<D>::from_pair(&key, &source)
                .map_err(|e| de::Error::custom(format_args!("destination '{key}': {e}")))?;

            // Distinct keys can still name one destination, as with
            // surrounding whitespace. Neither could be preferred.
            if let Some((earlier, _)) = entries.iter().find(|(_, other)| other.shares_dest(&secret))
            {
                return Err(de::Error::custom(format_args!(
                    "'{earlier}' and '{key}' name the same destination"
                )));
            }
            entries.push((key, secret));
        }

        Ok(entries.into_iter().map(|(_, secret)| secret).collect())
    }
}

pub fn bindings<'de, De, D>(deserializer: De) -> Result<Vec<Secret<D>>, De::Error>
where
    De: Deserializer<'de>,
    D: Dest,
{
    deserializer.deserialize_any(BindingsVisitor(PhantomData))
}

pub fn env_files<'de, De>(deserializer: De) -> Result<Vec<EnvSecret>, De::Error>
where
    De: Deserializer<'de>,
{
    struct EnvFilesVisitor;

    fn env_file<E: de::Error>(path: &str) -> Result<EnvSecret, E> {
        parse_env_file(path).map_err(E::custom)
    }

    impl<'de> Visitor<'de> for EnvFilesVisitor {
        type Value = Vec<EnvSecret>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a dotenv file path or a list of them")
        }

        fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
            env_file(v).map(|file| vec![file])
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            let mut files = Vec::with_capacity(seq.size_hint().unwrap_or(0));
            while let Some(path) = seq.next_element::<Text>()? {
                files.push(env_file(&path.required("a dotenv file path")?)?);
            }
            Ok(files)
        }
    }

    deserializer.deserialize_any(EnvFilesVisitor)
}

/// Shorthand text is used whenever it reads back as the same binding. The
/// structured form covers the rest: inline text that starts with `@`, and
/// destinations the shorthand would split or reject.
impl<D: Dest> Serialize for Secret<D> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        fn utf8<E: ser::Error>(path: &SourcePath) -> Result<&str, E> {
            path.to_str().map_err(E::custom)
        }

        let (dst, src) = match &self.0 {
            Binding::Anonymous(path) => {
                return serializer.collect_str(&format_args!("@{}", utf8(path)?));
            }
            Binding::Bound { dst, src } => (dst.to_string(), src),
        };

        let (field, value, sigil) = match src {
            Source::Inline(text) => ("template", text.as_str(), ""),
            Source::Disk(path) => ("file", utf8(path)?, "@"),
        };
        let reads_back = shorthand_keeps(&dst) && (field == "file" || !value.starts_with('@'));

        if reads_back {
            serializer.collect_str(&format_args!("{dst}={sigil}{value}"))
        } else {
            let mut table = serializer.serialize_map(Some(2))?;
            table.serialize_entry("dst", &dst)?;
            table.serialize_entry(field, value)?;
            table.end()
        }
    }
}
