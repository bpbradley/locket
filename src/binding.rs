//! Secret bindings
//!
//! A binding pairs a [`Source`] (where secret content comes from) with a
//! destination in some namespace: a filesystem path for file injection
//! ([`FileDest`]) or an environment variable name ([`EnvKey`]).
//!
//! File context, with `$out` as the configured output directory:
//!
//! ```text
//! db_pass={{ bao://x }}      -> $out/db_pass
//! db/db_pass={{ bao://x }}   -> $out/db/db_pass
//! /abs/file={{ bao://x }}    -> exact absolute file
//! auth_key=@/tpl/key.pem     -> $out/auth_key, content from disk
//! app/=@/tpl/app/            -> directory tree mapped under $out/app/
//! @/tpl/key.pem              -> $out/key.pem (anonymous, name derived)
//! ```
//!
//! Volume context ([`VolumeDest`]) accepts the same bindings, except that
//! every destination is relative to the volume root.
//!
//! Env context uses the same idea with an env var name as the
//! destination, and an anonymous `@/path/.env` meaning a dotenv file.
//!
//! TOML additionally supports a structured form
//!
//! `{ dst = "...", template = "..." }` or `{ dst = "...", file = "..." }`.

use crate::config::parsers::TryFromKv;
use crate::path::{AbsolutePath, CanonicalPath, RelPath};
use crate::secrets::{MemSize, SecretError};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::fmt;
use std::str::FromStr;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum BindingError {
    #[error("empty binding")]
    Empty,

    #[error("missing destination: expected `DEST=SOURCE`, or `@path` for an anonymous disk source")]
    MissingDest,

    #[error("empty destination")]
    EmptyDest,

    #[error("empty source")]
    EmptySource,

    #[error("invalid destination '{dest}': {reason}")]
    InvalidDest { dest: String, reason: String },

    #[error("directory destination '{0}' requires a disk source")]
    InlineIntoDir(String),

    #[error("binding requires exactly one of `template` or `file`")]
    AmbiguousSource,

    #[error(transparent)]
    Source(#[from] SecretError),
}

/// Where secret content comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    /// Inline template text, resolved through the provider at injection time.
    Inline(String),
    /// Content on disk (`@path`), a file or a directory. Must exist at startup.
    Disk(CanonicalPath),
}

impl Source {
    fn parse(s: &str) -> Result<Self, BindingError> {
        if let Some(path) = s.strip_prefix('@') {
            if path.is_empty() {
                return Err(BindingError::EmptySource);
            }
            Ok(Self::Disk(CanonicalPath::try_new(path)?))
        } else if s.is_empty() {
            Err(BindingError::EmptySource)
        } else {
            Ok(Self::Inline(s.to_string()))
        }
    }

    /// The disk path this source comes from, if any.
    pub fn path(&self) -> Option<&CanonicalPath> {
        match self {
            Self::Disk(p) => Some(p),
            Self::Inline(_) => None,
        }
    }

    /// Returns a reader to fetch the content.
    pub fn read(&self) -> SourceReader<'_> {
        match self {
            Self::Disk(path) => SourceReader::disk(path),
            Self::Inline(template) => SourceReader {
                source: SourceRef::Inline(template),
                max_size: MemSize::MAX,
            },
        }
    }

    /// A short identifier for logs.
    pub fn label(&self) -> Cow<'_, str> {
        match self {
            Self::Disk(path) => path.to_string_lossy(),
            Self::Inline(_) => Cow::Borrowed("inline"),
        }
    }
}

/// Reader for fetching source content.
pub struct SourceReader<'a> {
    source: SourceRef<'a>,
    max_size: MemSize,
}

enum SourceRef<'a> {
    Disk(&'a CanonicalPath),
    Inline(&'a str),
}

impl<'a> SourceReader<'a> {
    /// A reader over a bare disk path, for callers holding a
    /// [`CanonicalPath`] rather than a [`Source`] (anonymous bindings).
    pub fn disk(path: &'a CanonicalPath) -> Self {
        Self {
            source: SourceRef::Disk(path),
            max_size: MemSize::MAX,
        }
    }

    /// Apply a maximum size limit (in bytes) to the read operation.
    /// The reader buffers the entire source into memory, so consumers may
    /// need this to bound memory usage.
    pub fn limit(mut self, size: MemSize) -> Self {
        self.max_size = size;
        self
    }

    /// Fetches the content. A missing disk source yields `Ok(None)`: the
    /// path existed at parse time, so absence here means it was removed at
    /// runtime, which watch-mode callers tolerate.
    ///
    /// # Errors
    /// Returns `SecretError::SourceTooLarge` if the file exceeds the
    /// configured limit.
    pub fn fetch(self) -> Result<Option<Cow<'a, str>>, SecretError> {
        match self.source {
            SourceRef::Disk(path) => match std::fs::metadata(path) {
                Ok(meta) => {
                    if meta.len() > self.max_size.bytes {
                        return Err(SecretError::SourceTooLarge {
                            path: path.to_path_buf(),
                            size: meta.len(),
                            limit: self.max_size.bytes,
                        });
                    }
                    let content = std::fs::read_to_string(path).map_err(SecretError::Io)?;
                    Ok(Some(Cow::Owned(content)))
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(SecretError::Io(e)),
            },
            SourceRef::Inline(template) => Ok(Some(Cow::Borrowed(template))),
        }
    }
}

impl fmt::Display for Source {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Inline(template) => f.write_str(template),
            Self::Disk(path) => write!(f, "@{path}"),
        }
    }
}

/// A destination namespace for bindings.
///
/// Implementations parse the left-hand side of `DEST=SOURCE` and can veto
/// source pairings that make no sense in their namespace.
pub trait Dest: Sized + fmt::Display {
    fn parse_dest(s: &str) -> Result<Self, BindingError>;

    /// Destination pairing rules, checked by [`Secret::bound`].
    fn accepts(&self, source: &Source) -> Result<(), BindingError> {
        let _ = source;
        Ok(())
    }
}

/// Whether a file destination names a file or a directory root.
///
/// Directory destinations are marked with a trailing `/`. A directory
/// source implies a directory destination regardless of the marker. the
/// distinction matters for file sources (place *inside* vs *at*) and
/// inline sources (which cannot target a directory).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DestKind {
    File,
    Dir,
}

impl DestKind {
    fn split(dest: &str) -> (&str, Self) {
        let kind = if dest.ends_with('/') {
            Self::Dir
        } else {
            Self::File
        };
        (dest.trim_end_matches('/'), kind)
    }

    /// An inline source has no file name, so it cannot land in a directory.
    fn accepts(self, dest: &dyn fmt::Display, source: &Source) -> Result<(), BindingError> {
        match (self, source) {
            (Self::Dir, Source::Inline(_)) => Err(BindingError::InlineIntoDir(dest.to_string())),
            _ => Ok(()),
        }
    }
}

/// The location half of a file destination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DestPath {
    /// Relative to the configured output directory.
    OutRelative(RelPath),
    /// An exact location, independent of the output directory.
    Absolute(AbsolutePath),
}

/// A destination in the filesystem namespace (`inject`, `volume`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileDest {
    path: DestPath,
    kind: DestKind,
}

impl FileDest {
    pub fn kind(&self) -> DestKind {
        self.kind
    }

    pub fn path(&self) -> &DestPath {
        &self.path
    }

    /// Resolve to an absolute path against the output root.
    pub fn resolve(&self, out: &AbsolutePath) -> AbsolutePath {
        match &self.path {
            DestPath::OutRelative(rel) => out.join(rel),
            DestPath::Absolute(abs) => abs.clone(),
        }
    }
}

impl Dest for FileDest {
    fn parse_dest(s: &str) -> Result<Self, BindingError> {
        if s.is_empty() {
            return Err(BindingError::EmptyDest);
        }
        let (trimmed, kind) = DestKind::split(s);
        let path = if s.starts_with('/') {
            let abs = if trimmed.is_empty() { "/" } else { trimmed };
            DestPath::Absolute(AbsolutePath::new(abs))
        } else {
            DestPath::OutRelative(parse_rel_dest(s, trimmed)?)
        };
        Ok(FileDest { path, kind })
    }

    fn accepts(&self, source: &Source) -> Result<(), BindingError> {
        self.kind.accepts(self, source)
    }
}

fn parse_rel_dest(dest: &str, trimmed: &str) -> Result<RelPath, BindingError> {
    trimmed.parse().map_err(|reason| BindingError::InvalidDest {
        dest: dest.to_string(),
        reason,
    })
}

impl fmt::Display for FileDest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.path {
            DestPath::OutRelative(rel) => rel.fmt(f)?,
            DestPath::Absolute(abs) => abs.fmt(f)?,
        }
        if self.kind == DestKind::Dir {
            f.write_str("/")?;
        }
        Ok(())
    }
}

/// Always relative to the volume root, so a binding cannot write outside
/// its volume.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VolumeDest {
    path: RelPath,
    kind: DestKind,
}

impl Dest for VolumeDest {
    fn parse_dest(s: &str) -> Result<Self, BindingError> {
        if s.is_empty() {
            return Err(BindingError::EmptyDest);
        }
        let (trimmed, kind) = DestKind::split(s);
        Ok(VolumeDest {
            path: parse_rel_dest(s, trimmed)?,
            kind,
        })
    }

    fn accepts(&self, source: &Source) -> Result<(), BindingError> {
        self.kind.accepts(self, source)
    }
}

impl fmt::Display for VolumeDest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.path.fmt(f)?;
        if self.kind == DestKind::Dir {
            f.write_str("/")?;
        }
        Ok(())
    }
}

impl From<VolumeDest> for FileDest {
    fn from(dest: VolumeDest) -> Self {
        FileDest {
            path: DestPath::OutRelative(dest.path),
            kind: dest.kind,
        }
    }
}

/// A destination in the environment namespace (`exec`, `compose`): a
/// validated POSIX environment variable name.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct EnvKey(String);

impl EnvKey {
    pub fn new(s: &str) -> Result<Self, BindingError> {
        if s.is_empty() {
            return Err(BindingError::EmptyDest);
        }
        let mut chars = s.chars();
        let head_valid = chars
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_');
        if !head_valid || !chars.all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return Err(BindingError::InvalidDest {
                dest: s.to_string(),
                reason: "environment variable names must start with a letter or underscore \
                         and contain only letters, digits, and underscores"
                    .to_string(),
            });
        }
        Ok(EnvKey(s.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Dest for EnvKey {
    fn parse_dest(s: &str) -> Result<Self, BindingError> {
        Self::new(s)
    }
}

impl AsRef<str> for EnvKey {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

/// Parses a bare path into an anonymous env binding.
///
/// This is the `--env-file` sugar: the flag itself declares the value is a
/// dotenv file on disk, so no `@` sigil is required (one is tolerated).
pub fn parse_env_file(s: &str) -> Result<EnvSecret, BindingError> {
    let path = s.strip_prefix('@').unwrap_or(s);
    if path.is_empty() {
        return Err(BindingError::EmptySource);
    }
    Ok(Secret::anonymous(CanonicalPath::try_new(path)?))
}

/// Deserializes a list of bare dotenv paths into anonymous env bindings
pub fn env_files<'de, D>(deserializer: D) -> Result<Vec<EnvSecret>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let paths = Vec::<String>::deserialize(deserializer)?;
    paths
        .iter()
        .map(|p| parse_env_file(p).map_err(serde::de::Error::custom))
        .collect()
}

impl fmt::Display for EnvKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// The shape of a parsed binding.
///
/// Anonymous bindings carry only a disk path. the consumer derives the
/// destination from it (a file name, or dotenv keys for environments).
/// An anonymous *inline* source is unrepresentable: there is nothing to
/// derive a destination from.
#[derive(Debug, Clone, PartialEq)]
pub enum Binding<D> {
    Bound { dst: D, src: Source },
    Anonymous(CanonicalPath),
}

/// A secret binding in destination namespace `D`.
///
/// This is a validated wrapper over [`Binding`]: construction goes through
/// [`Secret::bound`] / [`Secret::anonymous`] (or parsing), so an invalid
/// destination/source pairing cannot exist in a `Secret`.
#[derive(Debug, Clone, PartialEq)]
pub struct Secret<D>(Binding<D>);

pub type FileSecret = Secret<FileDest>;
pub type VolumeSecret = Secret<VolumeDest>;
pub type EnvSecret = Secret<EnvKey>;

impl From<VolumeSecret> for FileSecret {
    fn from(secret: VolumeSecret) -> Self {
        Self(match secret.0 {
            Binding::Bound { dst, src } => Binding::Bound {
                dst: dst.into(),
                src,
            },
            Binding::Anonymous(path) => Binding::Anonymous(path),
        })
    }
}

impl<D: Dest> Secret<D> {
    pub fn bound(dst: D, src: Source) -> Result<Self, BindingError> {
        dst.accepts(&src)?;
        Ok(Self(Binding::Bound { dst, src }))
    }

    pub fn anonymous(path: CanonicalPath) -> Self {
        Self(Binding::Anonymous(path))
    }

    pub fn binding(&self) -> &Binding<D> {
        &self.0
    }

    pub fn into_binding(self) -> Binding<D> {
        self.0
    }

    /// The disk path backing this binding, if any. Anonymous bindings are
    /// always disk-backed; bound ones only when their source is `Disk`.
    pub fn path(&self) -> Option<&CanonicalPath> {
        match &self.0 {
            Binding::Bound { src, .. } => src.path(),
            Binding::Anonymous(path) => Some(path),
        }
    }
}

impl<D: Dest> FromStr for Secret<D> {
    type Err = BindingError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let s = s.trim();
        if s.is_empty() {
            return Err(BindingError::Empty);
        }
        if let Some(path) = s.strip_prefix('@') {
            if path.is_empty() {
                return Err(BindingError::EmptySource);
            }
            return Ok(Self::anonymous(CanonicalPath::try_new(path)?));
        }
        let Some((dst, src)) = s.split_once('=') else {
            return Err(BindingError::MissingDest);
        };
        // A destination is never template syntax: `{{` left of the first
        // `=` means an inline source was written with no destination
        // (references can carry `=` in query parameters).
        if dst.contains("{{") {
            return Err(BindingError::MissingDest);
        }
        Self::bound(D::parse_dest(dst.trim())?, Source::parse(src)?)
    }
}

impl<D: Dest> TryFromKv for Secret<D> {
    type Err = BindingError;

    fn try_from_kv(key: String, val: String) -> Result<Self, BindingError> {
        Self::bound(D::parse_dest(key.trim())?, Source::parse(&val)?)
    }
}

/// The structured configuration form: `{ dst = ..., template = ... }` or
/// `{ dst = ..., file = ... }`, with `dst` optional for file sources.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StructuredSecret {
    dst: Option<String>,
    template: Option<String>,
    file: Option<String>,
}

impl StructuredSecret {
    fn into_secret<D: Dest>(self) -> Result<Secret<D>, BindingError> {
        let src = match (self.template, self.file) {
            (Some(template), None) => {
                if template.is_empty() {
                    return Err(BindingError::EmptySource);
                }
                Source::Inline(template)
            }
            (None, Some(file)) => Source::Disk(CanonicalPath::try_new(file)?),
            _ => return Err(BindingError::AmbiguousSource),
        };
        match self.dst {
            Some(dst) => Secret::bound(D::parse_dest(dst.trim())?, src),
            None => match src {
                Source::Disk(path) => Ok(Secret::anonymous(path)),
                Source::Inline(_) => Err(BindingError::MissingDest),
            },
        }
    }
}

impl<'de, D: Dest> Deserialize<'de> for Secret<D> {
    fn deserialize<De>(deserializer: De) -> Result<Self, De::Error>
    where
        De: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Repr {
            Str(String),
            Structured(StructuredSecret),
        }

        match Repr::deserialize(deserializer)? {
            Repr::Str(s) => s.parse().map_err(serde::de::Error::custom),
            Repr::Structured(s) => s.into_secret().map_err(serde::de::Error::custom),
        }
    }
}

impl<D: Dest> fmt::Display for Secret<D> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0 {
            Binding::Bound { dst, src } => write!(f, "{dst}={src}"),
            Binding::Anonymous(path) => write!(f, "@{path}"),
        }
    }
}

impl<D: Dest> Serialize for Secret<D> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.collect_str(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    struct Fixture {
        _tmp: tempfile::TempDir,
        file: CanonicalPath,
        dir: CanonicalPath,
    }

    fn fixture() -> Fixture {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("key.pem");
        std::fs::write(&file, "content").unwrap();
        let dir = tmp.path().join("templates");
        std::fs::create_dir(&dir).unwrap();
        Fixture {
            file: CanonicalPath::try_new(&file).unwrap(),
            dir: CanonicalPath::try_new(&dir).unwrap(),
            _tmp: tmp,
        }
    }

    fn bound(secret: &FileSecret) -> (&FileDest, &Source) {
        match secret.binding() {
            Binding::Bound { dst, src } => (dst, src),
            other => panic!("expected bound binding, got {other:?}"),
        }
    }

    #[test]
    fn file_inline_to_default_dir() {
        let secret: FileSecret = "db_pass={{ bao://x }}".parse().unwrap();
        let (dst, src) = bound(&secret);
        assert_eq!(dst.kind(), DestKind::File);
        assert_eq!(
            dst.path(),
            &DestPath::OutRelative("db_pass".parse().unwrap())
        );
        assert_eq!(src, &Source::Inline("{{ bao://x }}".to_string()));
    }

    #[test]
    fn file_inline_to_nested_path() {
        let secret: FileSecret = "db/db_pass={{ bao://x }}".parse().unwrap();
        let (dst, _) = bound(&secret);
        let out = AbsolutePath::new("/run/secrets/locket");
        assert_eq!(
            dst.resolve(&out).as_path(),
            Path::new("/run/secrets/locket/db/db_pass")
        );
    }

    #[test]
    fn file_inline_to_absolute_path() {
        let secret: FileSecret = "/run/secrets/app/key={{ bao://x }}".parse().unwrap();
        let (dst, _) = bound(&secret);
        let out = AbsolutePath::new("/elsewhere");
        assert_eq!(
            dst.resolve(&out).as_path(),
            Path::new("/run/secrets/app/key")
        );
    }

    #[test]
    fn file_disk_source_named() {
        let fx = fixture();
        let secret: FileSecret = format!("auth_key=@{}", fx.file).parse().unwrap();
        let (dst, src) = bound(&secret);
        assert_eq!(dst.kind(), DestKind::File);
        assert_eq!(src, &Source::Disk(fx.file.clone()));
    }

    #[test]
    fn dir_destinations() {
        let fx = fixture();

        let relative: FileSecret = format!("app/=@{}/", fx.dir).parse().unwrap();
        let (dst, src) = bound(&relative);
        assert_eq!(dst.kind(), DestKind::Dir);
        assert_eq!(dst.path(), &DestPath::OutRelative("app".parse().unwrap()));
        assert_eq!(src, &Source::Disk(fx.dir.clone()));

        let absolute: FileSecret = format!("/run/secrets/app/=@{}", fx.dir).parse().unwrap();
        let (dst, _) = bound(&absolute);
        assert_eq!(dst.kind(), DestKind::Dir);
        assert_eq!(
            dst.path(),
            &DestPath::Absolute(AbsolutePath::new("/run/secrets/app"))
        );
    }

    #[test]
    fn anonymous_disk_source() {
        let fx = fixture();
        let secret: FileSecret = format!("@{}", fx.file).parse().unwrap();
        assert_eq!(secret.binding(), &Binding::Anonymous(fx.file.clone()));
        assert_eq!(secret.path(), Some(&fx.file));

        let dir: FileSecret = format!("@{}/", fx.dir).parse().unwrap();
        assert_eq!(dir.binding(), &Binding::Anonymous(fx.dir.clone()));
    }

    /// Asserts that parsing `$input` as a `FileSecret` fails with an error
    /// matching `$pattern`.
    macro_rules! assert_parse_err {
        ($input:expr, $pattern:pat) => {
            match FileSecret::from_str($input) {
                Err($pattern) => {}
                other => panic!(
                    "input '{}': expected {}, got {other:?}",
                    $input,
                    stringify!($pattern)
                ),
            }
        };
    }

    #[test]
    fn file_parse_errors() {
        use BindingError as E;

        assert_parse_err!("", E::Empty);
        assert_parse_err!("{{ bao://x }}", E::MissingDest);
        // reference query params carry `=`; must not be split as a dest
        assert_parse_err!("{{ bao://x?a=b }}", E::MissingDest);
        assert_parse_err!("bare_string", E::MissingDest);
        assert_parse_err!("app/={{ bao://x }}", E::InlineIntoDir(_));
        assert_parse_err!("={{ bao://x }}", E::EmptyDest);
        assert_parse_err!("key=", E::EmptySource);
        assert_parse_err!("@", E::EmptySource);
        assert_parse_err!("../evil={{ bao://x }}", E::InvalidDest { .. });
        assert_parse_err!("a/../b={{ bao://x }}", E::InvalidDest { .. });
        assert_parse_err!(
            "@/nonexistent/locket/test/path",
            E::Source(SecretError::SourceMissing(_))
        );
    }

    #[test]
    fn input_is_trimmed() {
        let secret: FileSecret = "  db_pass={{ bao://x }}\n".parse().unwrap();
        let (dst, _) = bound(&secret);
        assert_eq!(dst.to_string(), "db_pass");
    }

    #[test]
    fn env_parse_table() {
        let fx = fixture();

        for input in ["KEY={{ bao://x }}", "_KEY1={{ bao://x }}"] {
            assert!(EnvSecret::from_str(input).is_ok(), "'{input}' should parse");
        }

        let file_backed: EnvSecret = format!("TOKEN=@{}", fx.file).parse().unwrap();
        assert_eq!(file_backed.path(), Some(&fx.file));

        let dotenv: EnvSecret = format!("@{}", fx.file).parse().unwrap();
        assert!(matches!(dotenv.binding(), Binding::Anonymous(_)));

        for input in [
            "1KEY={{ bao://x }}",
            "db/pass={{ bao://x }}",
            "A B={{ bao://x }}",
        ] {
            assert!(
                matches!(
                    EnvSecret::from_str(input),
                    Err(BindingError::InvalidDest { .. })
                ),
                "'{input}' should be rejected"
            );
        }
    }

    #[test]
    fn volume_destinations_stay_inside_the_volume() {
        let fx = fixture();

        let lower = |input: String| FileSecret::from(input.parse::<VolumeSecret>().unwrap());
        let nested = lower("db/db_pass={{ bao://x }}".into());
        let dir = lower(format!("app/=@{}", fx.dir));
        let anonymous = lower(format!("@{}", fx.file));

        let (dst, _) = bound(&nested);
        assert_eq!(
            dst.path(),
            &DestPath::OutRelative("db/db_pass".parse().unwrap())
        );
        let (dst, _) = bound(&dir);
        assert_eq!(dst.kind(), DestKind::Dir);
        assert_eq!(anonymous.binding(), &Binding::Anonymous(fx.file.clone()));

        for input in [
            "/abs/file={{ bao://x }}",
            "/={{ bao://x }}",
            "../escape={{ bao://x }}",
            "a/../../b={{ bao://x }}",
        ] {
            assert!(
                matches!(
                    VolumeSecret::from_str(input),
                    Err(BindingError::InvalidDest { .. })
                ),
                "'{input}' should be rejected"
            );
        }
    }

    #[derive(Deserialize)]
    struct Wrapper {
        #[serde(deserialize_with = "crate::config::parsers::polymorphic_vec")]
        secrets: Vec<FileSecret>,
    }

    #[test]
    fn toml_string_and_structured_forms() {
        let fx = fixture();
        let toml_input = format!(
            r#"
            secrets = [
                "db/db_pass={{{{ bao://x }}}}",
                "@{file}",
                {{ dst = "app/key", template = "{{{{ bao://y }}}}" }},
                {{ dst = "/run/secrets/app/", file = "{dir}" }},
                {{ file = "{file}" }},
            ]
            "#,
            file = fx.file,
            dir = fx.dir,
        );
        let parsed: Wrapper = toml::from_str(&toml_input).expect("should parse");
        assert_eq!(parsed.secrets.len(), 5);
        assert!(matches!(parsed.secrets[1].binding(), Binding::Anonymous(_)));
        assert!(matches!(parsed.secrets[4].binding(), Binding::Anonymous(_)));

        let (dst, _) = bound(&parsed.secrets[3]);
        assert_eq!(dst.kind(), DestKind::Dir);
    }

    #[test]
    fn toml_table_form() {
        let toml_input = r#"
            [secrets]
            db_pass = "{{ bao://x }}"
            "db/nested" = "{{ bao://y }}"
        "#;
        let parsed: Wrapper = toml::from_str(toml_input).expect("should parse");
        assert_eq!(parsed.secrets.len(), 2);
        for secret in &parsed.secrets {
            assert!(matches!(secret.binding(), Binding::Bound { .. }));
        }
    }

    #[test]
    fn structured_source_exclusivity() {
        let fx = fixture();

        let both = format!(
            r#"secrets = [{{ dst = "a", template = "x", file = "{}" }}]"#,
            fx.file
        );
        assert!(toml::from_str::<Wrapper>(&both).is_err());

        let neither = r#"secrets = [{ dst = "a" }]"#;
        assert!(toml::from_str::<Wrapper>(neither).is_err());

        let anonymous_inline = r#"secrets = [{ template = "{{ bao://x }}" }]"#;
        assert!(toml::from_str::<Wrapper>(anonymous_inline).is_err());
    }

    #[test]
    fn structured_template_is_verbatim() {
        let toml_input = r#"secrets = [{ dst = "a", template = "@literal-not-a-path" }]"#;
        let parsed: Wrapper = toml::from_str(toml_input).expect("should parse");
        let (_, src) = bound(&parsed.secrets[0]);
        assert_eq!(src, &Source::Inline("@literal-not-a-path".to_string()));
    }

    #[test]
    fn display_round_trips() {
        let fx = fixture();
        let inputs = [
            "db/db_pass={{ bao://x }}".to_string(),
            "/abs/key={{ bao://x }}".to_string(),
            format!("app/=@{}", fx.dir),
            format!("@{}", fx.file),
        ];
        for input in inputs {
            let secret: FileSecret = input.parse().unwrap();
            let reparsed: FileSecret = secret.to_string().parse().unwrap();
            assert_eq!(secret, reparsed, "'{input}' did not round-trip");

            let json = serde_json::to_value(&secret).unwrap();
            assert_eq!(json, serde_json::Value::String(secret.to_string()));
        }
    }
}
