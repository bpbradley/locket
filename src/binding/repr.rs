//! How bindings are written in configuration files and saved state.
//!
//! Error messages name destinations and fields but never quote a value,
//! since a value can be inline secret text.

use super::{
    Binding, BindingError, Dest, EnvSecret, Secret, Source, disk_path, parse_env_file,
    shorthand_keeps, source_path,
};
use crate::source::SourcePath;
use serde::de::{self, IgnoredAny};
use serde::ser::{self, SerializeMap};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::BTreeMap;
use std::fmt;

/// A value as it is written, read before any binding rule applies. A number
/// or a boolean is dropped here, so no error can quote one.
#[derive(Deserialize)]
#[serde(untagged)]
enum Written {
    Text(String),
    List(Vec<Written>),
    Table(BTreeMap<String, Written>),
    Other(IgnoredAny),
}

impl Written {
    /// `what` names the field or destination the text belongs to.
    fn text<E: de::Error>(self, what: impl fmt::Display) -> Result<String, E> {
        match self {
            Self::Text(text) => Ok(text),
            _ => Err(E::custom(format_args!("{what} must be a string"))),
        }
    }

    fn binding<D: Dest, E: de::Error>(self) -> Result<Secret<D>, E> {
        match self {
            Self::Text(text) => text.parse().map_err(E::custom),
            Self::Table(fields) => structured(fields),
            Self::List(_) | Self::Other(_) => Err(E::custom("a binding must be text or a table")),
        }
    }
}

/// A table of `dst` and one of `template` or `file`. Both sources are
/// literal. There is no `@` handling.
fn structured<D: Dest, E: de::Error>(fields: BTreeMap<String, Written>) -> Result<Secret<D>, E> {
    const FIELDS: &[&str] = &["dst", "template", "file"];
    let (mut dst, mut template, mut file) = (None, None, None);

    for (name, value) in fields {
        let field = match name.as_str() {
            "dst" => &mut dst,
            "template" => &mut template,
            "file" => &mut file,
            _ => return Err(E::unknown_field(&name, FIELDS)),
        };
        *field = Some(value.text(format_args!("`{name}`"))?);
    }

    let src = match (template, file) {
        (Some(template), None) if template.is_empty() => Err(BindingError::EmptySource),
        (Some(template), None) => Ok(Source::Inline(template)),
        (None, Some(file)) => source_path(&file).map(Source::Disk),
        _ => Err(BindingError::AmbiguousSource),
    };
    match (dst, src.map_err(E::custom)?) {
        (Some(dst), src) => D::parse_dest(dst.trim()).and_then(|dst| Secret::bound(dst, src)),
        (None, Source::Disk(path)) => Ok(Secret::anonymous(path)),
        (None, Source::Inline(_)) => Err(BindingError::MissingDest),
    }
    .map_err(E::custom)
}

/// Every key is a destination, including `dst`, `template` and `file`.
fn by_destination<D: Dest, E: de::Error>(
    sources: BTreeMap<String, Written>,
) -> Result<Vec<Secret<D>>, E> {
    let mut entries: Vec<(String, Secret<D>)> = Vec::with_capacity(sources.len());

    for (key, source) in sources {
        let source = source.text(format_args!("the source of destination '{key}'"))?;
        let secret = Secret::<D>::from_pair(&key, &source)
            .map_err(|e| E::custom(format_args!("destination '{key}': {e}")))?;

        // Distinct keys can still name one destination, as with
        // surrounding whitespace. Neither could be preferred.
        if let Some((earlier, _)) = entries.iter().find(|(_, other)| other.shares_dest(&secret)) {
            return Err(E::custom(format_args!(
                "'{earlier}' and '{key}' name the same destination"
            )));
        }
        entries.push((key, secret));
    }

    Ok(entries.into_iter().map(|(_, secret)| secret).collect())
}

impl<'de, D: Dest> Deserialize<'de> for Secret<D> {
    fn deserialize<De: Deserializer<'de>>(deserializer: De) -> Result<Self, De::Error> {
        Written::deserialize(deserializer)?.binding()
    }
}

/// One binding, a list of bindings, or a table of destinations.
pub fn bindings<'de, De, D>(deserializer: De) -> Result<Vec<Secret<D>>, De::Error>
where
    De: Deserializer<'de>,
    D: Dest,
{
    match Written::deserialize(deserializer)? {
        Written::List(items) => items.into_iter().map(Written::binding).collect(),
        Written::Table(sources) => by_destination(sources),
        text @ Written::Text(_) => text.binding().map(|secret| vec![secret]),
        Written::Other(_) => Err(de::Error::custom(
            "bindings must be text, a list, or a table of destinations",
        )),
    }
}

/// One dotenv file path or a list of them.
pub fn env_files<'de, De>(deserializer: De) -> Result<Vec<EnvSecret>, De::Error>
where
    De: Deserializer<'de>,
{
    let paths = match Written::deserialize(deserializer)? {
        Written::List(paths) => paths,
        path => vec![path],
    };
    paths
        .into_iter()
        .map(|path| parse_env_file(&path.text("a dotenv file path")?).map_err(de::Error::custom))
        .collect()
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
        let reads_back = shorthand_keeps(&dst) && (field == "file" || disk_path(value).is_none());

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
