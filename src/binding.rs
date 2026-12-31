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
//! The destination is trimmed. A source whose first character other than
//! whitespace is a `@` is a disk source. Any other is inline text and is
//! taken exactly as written, with its leading and trailing whitespace.
//!
//! Parsing never touches the disk. A disk source is kept as the
//! [`SourcePath`] that was written, and is looked up when a plan is built.
//!
//! Configuration files additionally support a structured form,
//! `{ dst = "...", template = "..." }` or `{ dst = "...", file = "..." }`,
//! which can express what the shorthand cannot.

use crate::path::{AbsolutePath, ConfinedDir, ConfinedFile, PathError, RelPath};
use crate::source::SourcePath;
use std::fmt;
use std::str::FromStr;
use thiserror::Error;

mod repr;
#[cfg(test)]
mod tests;

pub use repr::{bindings, env_files};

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

    #[error("invalid destination '{dest}': {source}")]
    InvalidDest {
        dest: String,
        #[source]
        source: DestError,
    },

    #[error("directory destination '{0}' requires a disk source")]
    InlineIntoDir(String),

    #[error("binding requires exactly one of `template` or `file`")]
    AmbiguousSource,

    #[error("invalid source path: {0}")]
    InvalidSource(#[source] PathError),
}

impl BindingError {
    fn invalid_dest(dest: &str, source: impl Into<DestError>) -> Self {
        Self::InvalidDest {
            dest: dest.to_string(),
            source: source.into(),
        }
    }

    /// This error with nothing of the binding's text in it. A record cut
    /// from a list by line can be a fragment of a secret, destination
    /// included.
    pub(crate) fn without_dest(&self) -> impl fmt::Display + '_ {
        WithoutDest(self)
    }
}

struct WithoutDest<'a>(&'a BindingError);

impl fmt::Display for WithoutDest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            BindingError::InvalidDest {
                source: DestError::Path(reason),
                ..
            } => write!(f, "invalid destination: {reason}"),
            BindingError::InvalidDest {
                source: DestError::EnvKey(_),
                ..
            } => f.write_str("invalid destination: not an environment variable name"),
            BindingError::InlineIntoDir(_) => {
                f.write_str("a directory destination requires a disk source")
            }
            other => other.fmt(f),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DestError {
    #[error(transparent)]
    Path(#[from] PathError),

    #[error(transparent)]
    EnvKey(#[from] EnvKeyError),
}

/// Where secret content comes from.
#[derive(Clone, PartialEq, Eq)]
pub enum Source {
    /// Inline template text, resolved through the provider at injection time.
    Inline(String),
    Disk(SourcePath),
}

/// The path in the text of a disk source.
fn disk_path(source: &str) -> Option<&str> {
    source.trim_start().strip_prefix('@')
}

impl Source {
    fn parse(s: &str) -> Result<Self, BindingError> {
        match disk_path(s) {
            Some(path) => source_path(path).map(Self::Disk),
            None if s.is_empty() => Err(BindingError::EmptySource),
            None => Ok(Self::Inline(s.to_string())),
        }
    }

    /// The disk path this source comes from, if any.
    pub fn path(&self) -> Option<&SourcePath> {
        match self {
            Self::Disk(p) => Some(p),
            Self::Inline(_) => None,
        }
    }
}

/// Inline text can hold secret material, so it never reaches debug output.
impl fmt::Debug for Source {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Inline(_) => f.write_str("Inline(<redacted>)"),
            Self::Disk(path) => f.debug_tuple("Disk").field(path).finish(),
        }
    }
}

fn source_path(path: &str) -> Result<SourcePath, BindingError> {
    path.parse().map_err(|e| match e {
        PathError::Empty => BindingError::EmptySource,
        other => BindingError::InvalidSource(other),
    })
}

/// A destination namespace for bindings.
///
/// Implementations parse the left-hand side of `DEST=SOURCE` and can veto
/// source pairings that make no sense in their namespace.
pub trait Dest: Sized + PartialEq + fmt::Display {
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

    fn display(self, path: &dyn fmt::Display, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let path = path.to_string();
        f.write_str(&path)?;
        if self == Self::Dir && !path.ends_with('/') {
            f.write_str("/")?;
        }
        Ok(())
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

    /// A destination inside the output root is confined to that root,
    /// whether it is written relative or absolute. Any other file is
    /// confined to the directory that holds it.
    ///
    /// The path as written takes precedence, not the disk, so a link planted in the
    /// output root cannot move a destination out of the root's confinement.
    pub(crate) fn as_file(&self, out: &AbsolutePath) -> Result<ConfinedFile, BindingError> {
        match self.within(out) {
            Ok(relative) => Ok(ConfinedFile::beneath(out.clone(), relative)),
            Err(outside) => ConfinedFile::beside(outside.clone())
                .map_err(|e| BindingError::invalid_dest(&self.to_string(), e)),
        }
    }

    /// As [`Self::as_file`], except that a directory outside the output
    /// root is a root of its own.
    pub(crate) fn as_dir(&self, out: &AbsolutePath) -> ConfinedDir {
        match self.within(out) {
            Ok(relative) => ConfinedDir::beneath(out.clone(), relative),
            Err(outside) => ConfinedDir::new(outside.clone()),
        }
    }

    /// The destination relative to the output root, or the absolute path
    /// that is not beneath it.
    fn within(&self, out: &AbsolutePath) -> Result<RelPath, &AbsolutePath> {
        match &self.path {
            DestPath::OutRelative(relative) => Ok(relative.clone()),
            DestPath::Absolute(absolute) => absolute.relative_to(out).ok_or(absolute),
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
            DestPath::Absolute(
                abs.parse()
                    .map_err(|e: PathError| BindingError::invalid_dest(s, e))?,
            )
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
    trimmed
        .parse()
        .map_err(|e: PathError| BindingError::invalid_dest(dest, e))
}

impl fmt::Display for FileDest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.path {
            DestPath::OutRelative(rel) => self.kind.display(rel, f),
            DestPath::Absolute(abs) => self.kind.display(abs, f),
        }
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
        if s.starts_with('/') {
            return Err(BindingError::invalid_dest(s, PathError::NotRelative));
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
        self.kind.display(&self.path, f)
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

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum EnvKeyError {
    #[error("environment variable name is empty")]
    Empty,

    #[error("environment variable names start with a letter or an underscore, not '{0}'")]
    InvalidStart(char),

    #[error("environment variable names hold only letters, digits and underscores, not '{0}'")]
    InvalidChar(char),
}

/// A destination in the environment namespace (`exec`, `compose`): a
/// validated POSIX environment variable name.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct EnvKey(String);

impl EnvKey {
    pub fn new(s: &str) -> Result<Self, EnvKeyError> {
        let mut chars = s.chars();
        match chars.next() {
            None => return Err(EnvKeyError::Empty),
            Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
            Some(c) => return Err(EnvKeyError::InvalidStart(c)),
        }
        match chars.find(|c| !(c.is_ascii_alphanumeric() || *c == '_')) {
            Some(c) => Err(EnvKeyError::InvalidChar(c)),
            None => Ok(EnvKey(s.to_string())),
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Dest for EnvKey {
    fn parse_dest(s: &str) -> Result<Self, BindingError> {
        Self::new(s).map_err(|e| match e {
            EnvKeyError::Empty => BindingError::EmptyDest,
            other => BindingError::invalid_dest(s, other),
        })
    }
}

impl AsRef<str> for EnvKey {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for EnvKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Parses a bare path into an anonymous env binding.
///
/// This is the `--env-file` sugar: the flag itself declares the value is a
/// dotenv file on disk, so no `@` sigil is required (one is tolerated).
pub fn parse_env_file(s: &str) -> Result<EnvSecret, BindingError> {
    source_path(s.strip_prefix('@').unwrap_or(s)).map(Secret::anonymous)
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
    Anonymous(SourcePath),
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

    pub fn anonymous(path: SourcePath) -> Self {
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
    pub fn path(&self) -> Option<&SourcePath> {
        match &self.0 {
            Binding::Bound { src, .. } => src.path(),
            Binding::Anonymous(path) => Some(path),
        }
    }

    fn shares_dest(&self, other: &Self) -> bool {
        match (&self.0, &other.0) {
            (Binding::Bound { dst, .. }, Binding::Bound { dst: other, .. }) => dst == other,
            _ => false,
        }
    }

    /// `dst` is taken literally. No shorthand rule applies to it.
    fn from_pair(dst: &str, src: &str) -> Result<Self, BindingError> {
        Self::bound(D::parse_dest(dst.trim())?, Source::parse(src)?)
    }
}

fn opens_with_uri_scheme(s: &str) -> bool {
    let Some((scheme, _)) = s.split_once("://") else {
        return false;
    };
    let mut chars = scheme.chars();
    chars.next().is_some_and(|c| c.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
}

/// Whether the shorthand reads `dst` back as the destination it is.
fn shorthand_keeps(dst: &str) -> bool {
    !dst.is_empty()
        && dst == dst.trim()
        && !dst.starts_with('@')
        && !dst.contains('=')
        && !dst.contains("{{")
        && !opens_with_uri_scheme(dst)
}

impl<D: Dest> FromStr for Secret<D> {
    type Err = BindingError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.trim().is_empty() {
            return Err(BindingError::Empty);
        }
        if let Some(path) = s.strip_prefix('@') {
            return source_path(path).map(Self::anonymous);
        }
        // A bare reference can carry `=` in its query. Text shaped like a
        // reference is a source without a destination, never split.
        if opens_with_uri_scheme(s.trim_start()) {
            return Err(BindingError::MissingDest);
        }
        let Some((dst, src)) = s.split_once('=') else {
            return Err(BindingError::MissingDest);
        };
        // The same holds for template syntax left of the first `=`.
        if dst.contains("{{") {
            return Err(BindingError::MissingDest);
        }
        Self::from_pair(dst, src)
    }
}
