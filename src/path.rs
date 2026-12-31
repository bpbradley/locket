//! Filesystem path normalization and security utilities.
//!
//! This module provides the [`PathExt`] trait, which standardizes how `locket` handles
//! file paths.
//!
//! Using these utilities prevents path traversal vulnerabilities when handling user inputs.

use crate::secrets::SecretError;
use serde::{Deserialize, Serialize};
use std::ffi::OsStr;
use std::ops::Deref;
use std::path::{Component, Path, PathBuf};
use std::str::FromStr;

/// A path that is guaranteed to be absolute and normalized.
///
/// This type enforces that the contained path is anchored to a root (absolute)
/// and is free of relative components like `.` or `..` (lexically cleaned).
///
/// Construction has two flavors with different relative-path policies:
/// [`AbsolutePath::strict`] rejects relative input, for values whose base
/// directory must not be assumed.
///
/// This type does not verify existence on disk. Use [`CanonicalPath`] for that.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String")]
#[serde(rename_all = "kebab-case")]
pub struct AbsolutePath(PathBuf);

impl TryFrom<String> for AbsolutePath {
    type Error = PathError;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        s.parse()
    }
}

/// Lexical failures. Nothing here depends on what exists on disk.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PathError {
    #[error("path is empty")]
    Empty,

    #[error("path contains a NUL byte")]
    Nul,

    #[error("path cannot contain `..`")]
    ParentDir,

    #[error("path must be relative")]
    NotRelative,

    #[error("path is not valid UTF-8")]
    NotUtf8,

    #[error("path names no file")]
    NoFileName,

    #[error("relative path cannot be anchored, the working directory is unavailable: {0}")]
    WorkingDir(std::io::ErrorKind),
}

pub(crate) fn well_formed(path: &Path) -> Result<(), PathError> {
    let bytes = path.as_os_str().as_encoded_bytes();
    if bytes.is_empty() {
        Err(PathError::Empty)
    } else if bytes.contains(&0) {
        Err(PathError::Nul)
    } else {
        Ok(())
    }
}

impl AbsolutePath {
    pub fn into_inner(self) -> PathBuf {
        self.0
    }
    /// For paths already known to be well formed. Text from outside goes
    /// through [`Self::try_new`].
    pub fn new(path: impl AsRef<Path>) -> Self {
        Self(path.as_ref().absolute())
    }
    pub fn try_new(path: impl AsRef<Path>) -> Result<Self, PathError> {
        let path = path.as_ref();
        well_formed(path)?;
        std::path::absolute(path)
            .map(|anchored| Self(anchored.clean()))
            .map_err(|e| PathError::WorkingDir(e.kind()))
    }
    /// Accepts `path` only if it is already absolute; relative input
    /// yields `None` instead of being anchored to the working directory.
    ///
    /// Prefer this when the input's base directory must not be assumed,
    /// e.g. paths taken from environment variables.
    pub fn strict(path: impl AsRef<Path>) -> Option<Self> {
        let path = path.as_ref();
        path.is_absolute().then(|| Self(path.clean()))
    }
    pub fn canonicalize(&self) -> Result<CanonicalPath, SecretError> {
        CanonicalPath::try_new(&self.0)
    }
    /// Unlike [`Self::canonicalize`], the path does not have to exist.
    pub fn physical(&self) -> Result<PhysicalPath, LookupError> {
        let mut existing = self.0.as_path();
        loop {
            match existing.canonicalize() {
                Ok(mut resolved) => {
                    let missing = self
                        .0
                        .strip_prefix(existing)
                        .expect("only ancestors of the path are tried");
                    if !missing.as_os_str().is_empty() {
                        resolved.push(missing);
                    }
                    return Ok(PhysicalPath(resolved));
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    // A missing path and a link to a missing target fail
                    // the same way. Only the link exists in its own right.
                    if existing.symlink_metadata().is_ok() {
                        return Err(LookupError::DanglingLink(existing.to_path_buf()));
                    }
                    let Some(parent) = existing.parent() else {
                        return Err(LookupError::Io {
                            path: existing.to_path_buf(),
                            source: e,
                        });
                    };
                    existing = parent;
                }
                Err(source) => {
                    return Err(LookupError::Io {
                        path: existing.to_path_buf(),
                        source,
                    });
                }
            }
        }
    }
    pub fn as_path(&self) -> &Path {
        &self.0
    }
    pub fn parent(&self) -> Option<AbsolutePath> {
        self.0.parent().map(AbsolutePath::new)
    }
    pub fn join(&self, path: impl AsRef<Path>) -> Self {
        Self::new(self.0.join(path))
    }
    /// The part beneath `root` when the path, as written, lies inside it.
    /// Nothing on disk is consulted.
    pub fn relative_to(&self, root: &AbsolutePath) -> Option<RelPath> {
        let relative = self.0.strip_prefix(&root.0).ok()?;
        RelPath::try_from(relative).ok()
    }
}

/// A path that is guaranteed to be canonical, absolute, and existing on disk.
///
/// Constructing this type performs filesystem I/O to validate existence
/// and resolve links. It therefore has a performance cost compared to [`AbsolutePath`].
/// But this should be the preferred type for source paths which must exist.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[serde(try_from = "String")]
pub struct CanonicalPath(PathBuf);

impl TryFrom<String> for CanonicalPath {
    type Error = String;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        s.parse()
    }
}

impl CanonicalPath {
    pub fn into_inner(self) -> PathBuf {
        self.0
    }
    pub fn try_new(path: impl AsRef<Path>) -> Result<Self, SecretError> {
        Ok(Self(path.as_ref().canon()?))
    }
    pub fn as_path(&self) -> &Path {
        &self.0
    }
    pub fn join(&self, path: impl AsRef<Path>) -> AbsolutePath {
        AbsolutePath::new(self.0.join(path))
    }
    pub fn parent(&self) -> Option<AbsolutePath> {
        self.0.parent().map(AbsolutePath::new)
    }
}

impl From<CanonicalPath> for AbsolutePath {
    fn from(canon: CanonicalPath) -> Self {
        Self(canon.0)
    }
}

/// A file together with the directory it must stay inside.
///
/// The root is trusted as configured, links included. Nothing beneath it
/// is trusted. Whoever acts on the file walks down from the root and never
/// through a symbolic link.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ConfinedFile {
    root: AbsolutePath,
    relative: RelPath,
}

impl ConfinedFile {
    pub fn beneath(root: AbsolutePath, relative: RelPath) -> Self {
        Self { root, relative }
    }

    /// An exact path, confined to the directory that holds it. Only `/`
    /// has no such directory.
    pub fn beside(path: AbsolutePath) -> Result<Self, PathError> {
        let (Some(root), Some(name)) = (path.parent(), path.file_name()) else {
            return Err(PathError::NoFileName);
        };
        let relative = RelPath::try_from(Path::new(name))?;
        Ok(Self { root, relative })
    }

    pub fn root(&self) -> &AbsolutePath {
        &self.root
    }

    pub fn relative(&self) -> &RelPath {
        &self.relative
    }

    pub fn path(&self) -> AbsolutePath {
        self.root.join(&self.relative)
    }
}

/// A directory under the rule of [`ConfinedFile`]: the root itself, or a
/// directory beneath it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ConfinedDir {
    root: AbsolutePath,
    /// `None` for the root itself.
    relative: Option<RelPath>,
}

impl ConfinedDir {
    /// A directory that is its own root.
    pub fn new(root: AbsolutePath) -> Self {
        Self {
            root,
            relative: None,
        }
    }

    pub fn beneath(root: AbsolutePath, relative: RelPath) -> Self {
        Self {
            root,
            relative: Some(relative),
        }
    }

    pub fn file(&self, relative: &RelPath) -> ConfinedFile {
        ConfinedFile {
            root: self.root.clone(),
            relative: match &self.relative {
                Some(dir) => dir.join(relative),
                None => relative.clone(),
            },
        }
    }

    pub fn root(&self) -> &AbsolutePath {
        &self.root
    }

    pub fn relative(&self) -> Option<&RelPath> {
        self.relative.as_ref()
    }

    pub fn path(&self) -> AbsolutePath {
        match &self.relative {
            Some(relative) => self.root.join(relative),
            None => self.root.clone(),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum LookupError {
    #[error("{0:?} is a symbolic link to a target that does not exist")]
    DanglingLink(PathBuf),

    #[error("cannot resolve {path:?}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}

/// Where an absolute path leads on disk: the existing part canonical, the
/// rest as written. Two paths share a physical path exactly when they
/// name the same file, so this is the identity for collision checks.
///
/// It describes the disk at lookup time. Later operations must still be
/// confined.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PhysicalPath(PathBuf);

impl PhysicalPath {
    pub fn as_path(&self) -> &Path {
        &self.0
    }
    pub fn into_inner(self) -> PathBuf {
        self.0
    }
    /// Whether `other` is this path or lies beneath it.
    pub fn contains(&self, other: &PhysicalPath) -> bool {
        other.0.starts_with(&self.0)
    }
    /// Where a confined write to `relative` lands, since such a write follows
    /// no link on the way.
    pub(crate) fn join(&self, relative: &RelPath) -> Self {
        Self(self.0.join(relative))
    }
}

impl From<CanonicalPath> for PhysicalPath {
    fn from(canon: CanonicalPath) -> Self {
        Self(canon.0)
    }
}

impl std::borrow::Borrow<Path> for PhysicalPath {
    fn borrow(&self) -> &Path {
        &self.0
    }
}

impl std::fmt::Display for PhysicalPath {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.display().fmt(f)
    }
}

impl From<PathBuf> for AbsolutePath {
    fn from(p: PathBuf) -> Self {
        Self::new(p)
    }
}

impl From<&Path> for AbsolutePath {
    fn from(p: &Path) -> Self {
        Self::new(p)
    }
}

impl From<&PathBuf> for AbsolutePath {
    fn from(p: &PathBuf) -> Self {
        Self::new(p)
    }
}

impl TryFrom<PathBuf> for CanonicalPath {
    type Error = SecretError;

    fn try_from(p: PathBuf) -> Result<Self, Self::Error> {
        CanonicalPath::try_new(&p)
    }
}

impl TryFrom<&Path> for CanonicalPath {
    type Error = SecretError;

    fn try_from(p: &Path) -> Result<Self, Self::Error> {
        CanonicalPath::try_new(p)
    }
}

impl TryFrom<&PathBuf> for CanonicalPath {
    type Error = SecretError;

    fn try_from(p: &PathBuf) -> Result<Self, Self::Error> {
        CanonicalPath::try_new(p)
    }
}

/// A relative path with no root and no `..` components.
///
/// Joining a `RelPath` onto an absolute root always yields a path inside
/// that root, making it safe destination material. Invalid input is
/// rejected, never rewritten.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct RelPath(PathBuf);

impl RelPath {
    pub fn as_path(&self) -> &Path {
        &self.0
    }
    pub fn into_inner(self) -> PathBuf {
        self.0
    }
    pub fn join(&self, relative: &RelPath) -> Self {
        Self(self.0.join(&relative.0))
    }
    pub fn file_name(&self) -> &OsStr {
        self.0
            .file_name()
            .expect("a relative path is never empty and holds only names")
    }
}

impl FromStr for RelPath {
    type Err = PathError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::try_from(Path::new(s))
    }
}

impl TryFrom<&Path> for RelPath {
    type Error = PathError;

    fn try_from(path: &Path) -> Result<Self, Self::Error> {
        well_formed(path)?;
        let mut cleaned = PathBuf::new();
        for component in path.components() {
            match component {
                Component::Normal(part) => cleaned.push(part),
                Component::CurDir => {}
                Component::ParentDir => return Err(PathError::ParentDir),
                Component::RootDir | Component::Prefix(..) => return Err(PathError::NotRelative),
            }
        }
        if cleaned.as_os_str().is_empty() {
            return Err(PathError::Empty);
        }
        Ok(RelPath(cleaned))
    }
}

impl TryFrom<String> for RelPath {
    type Error = PathError;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        s.parse()
    }
}

impl AsRef<Path> for RelPath {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}

impl std::fmt::Display for RelPath {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.display().fmt(f)
    }
}

/// Extension trait for `Path` to provide robust normalization and security checks.
trait PathExt {
    /// Logically cleans the path by resolving `.` and `..` components.
    ///
    /// This is a lexical operation. It does not touch the filesystem,
    /// does not resolve symlinks, and does not verify existence.
    fn clean(&self) -> PathBuf;
    /// Converts the path to an absolute path anchored to the current working directory.
    ///
    /// This method attempts to use `std::path::absolute` but falls back to `clean()`
    /// if the current directory cannot be determined.
    fn absolute(&self) -> PathBuf;
    /// Canonicalizes the path on the filesystem.
    ///
    /// This operation hits the disk. It resolves all symlinks
    /// and strictly requires that the file exists. This is the preferred method
    /// for validating user input.
    ///
    /// # Errors
    /// Returns `SecretError::SourceMissing` if the path does not exist.
    fn canon(&self) -> Result<PathBuf, SecretError>;
}

impl PathExt for Path {
    fn clean(&self) -> PathBuf {
        let mut components = self.components().peekable();
        let mut ret = if let Some(c @ Component::Prefix(..)) = components.peek().cloned() {
            components.next();
            PathBuf::from(c.as_os_str())
        } else {
            PathBuf::new()
        };

        for component in components {
            match component {
                Component::Prefix(..) => unreachable!(),
                Component::RootDir => {
                    ret.push(component.as_os_str());
                }
                Component::CurDir => {}
                Component::ParentDir => {
                    ret.pop();
                }
                Component::Normal(c) => {
                    ret.push(c);
                }
            }
        }
        ret
    }
    fn absolute(&self) -> PathBuf {
        let anchored = std::path::absolute(self).unwrap_or_else(|_| self.to_path_buf());
        anchored.clean()
    }
    fn canon(&self) -> Result<PathBuf, SecretError> {
        self.canonicalize().map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => SecretError::SourceMissing(self.to_path_buf()),
            _ => SecretError::Io(e),
        })
    }
}

impl Deref for AbsolutePath {
    type Target = Path;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl AsRef<Path> for AbsolutePath {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}

impl std::fmt::Display for AbsolutePath {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.display().fmt(f)
    }
}

impl FromStr for AbsolutePath {
    type Err = PathError;

    // Relative CLI/config input resolves against the working directory,
    // matching standard command-line behavior (`--config ./locket.toml`).
    // Inputs whose base directory must not be assumed go through
    // [`AbsolutePath::strict`] at their call sites instead.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::try_new(s)
    }
}

impl Deref for CanonicalPath {
    type Target = Path;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl AsRef<Path> for CanonicalPath {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}

impl std::fmt::Display for CanonicalPath {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.display().fmt(f)
    }
}

impl FromStr for CanonicalPath {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        CanonicalPath::try_new(Path::new(s)).map_err(|e| e.to_string())
    }
}

impl PartialEq<Path> for AbsolutePath {
    fn eq(&self, other: &Path) -> bool {
        self.0 == other
    }
}

impl PartialEq<PathBuf> for AbsolutePath {
    fn eq(&self, other: &PathBuf) -> bool {
        self.0 == *other
    }
}

impl PartialEq<AbsolutePath> for Path {
    fn eq(&self, other: &AbsolutePath) -> bool {
        self == other.0
    }
}

impl PartialEq<AbsolutePath> for PathBuf {
    fn eq(&self, other: &AbsolutePath) -> bool {
        *self == other.0
    }
}

impl PartialEq<Path> for CanonicalPath {
    fn eq(&self, other: &Path) -> bool {
        self.0 == other
    }
}

impl PartialEq<PathBuf> for CanonicalPath {
    fn eq(&self, other: &PathBuf) -> bool {
        self.0 == *other
    }
}

impl PartialEq<CanonicalPath> for Path {
    fn eq(&self, other: &CanonicalPath) -> bool {
        self == other.0
    }
}

impl PartialEq<CanonicalPath> for PathBuf {
    fn eq(&self, other: &CanonicalPath) -> bool {
        *self == other.0
    }
}

impl std::borrow::Borrow<Path> for AbsolutePath {
    fn borrow(&self) -> &Path {
        &self.0
    }
}

impl std::borrow::Borrow<Path> for CanonicalPath {
    fn borrow(&self) -> &Path {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn physical_path_resolves_what_exists_and_keeps_the_rest() {
        let tmp = tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        std::fs::create_dir(root.join("real")).unwrap();
        std::os::unix::fs::symlink(root.join("real"), root.join("alias")).unwrap();
        std::os::unix::fs::symlink(root.join("gone"), root.join("dangling")).unwrap();
        std::fs::write(root.join("file"), "").unwrap();

        let physical = |rel: &str| AbsolutePath::new(root.join(rel)).physical();

        assert_eq!(physical("real").unwrap().as_path(), root.join("real"));
        assert_eq!(
            physical("alias/new/leaf").unwrap().as_path(),
            root.join("real/new/leaf")
        );
        assert!(matches!(
            physical("dangling/leaf"),
            Err(LookupError::DanglingLink(link)) if link == root.join("dangling")
        ));
        assert!(matches!(
            physical("file/leaf"),
            Err(LookupError::Io { path, .. }) if path == root.join("file/leaf")
        ));
    }

    #[test]
    fn test_basic_clean() {
        assert_eq!(Path::new("a/b/c").clean(), PathBuf::from("a/b/c"));
        assert_eq!(Path::new("a/./b/./c").clean(), PathBuf::from("a/b/c"));
    }

    #[test]
    fn test_trailing_slashes() {
        assert_eq!(Path::new("a/b/").clean(), PathBuf::from("a/b"));
        assert_eq!(
            Path::new("/tmp/secret/").clean(),
            PathBuf::from("/tmp/secret")
        );
        assert_eq!(
            Path::new("secret.yaml/").clean(),
            PathBuf::from("secret.yaml")
        );
    }

    #[test]
    fn test_parent_dir_absolute() {
        assert_eq!(Path::new("/a/b/../c").clean(), PathBuf::from("/a/c"));
        assert_eq!(Path::new("/a/b/../../c").clean(), PathBuf::from("/c"));
    }

    #[test]
    fn test_root_boundary() {
        assert_eq!(Path::new("/..").clean(), PathBuf::from("/"));
        assert_eq!(Path::new("/../a").clean(), PathBuf::from("/a"));
    }

    #[test]
    fn test_complex() {
        assert_eq!(
            Path::new("./a/b/../../c/./d/").clean(),
            PathBuf::from("c/d")
        );
    }

    #[test]
    fn test_absolute_path_cleaning() {
        let p = AbsolutePath::new("a/b/../c");
        let s = p.to_string();
        assert!(!s.contains(".."), "Path should be cleaned of '..'");
        assert!(s.ends_with("c"), "Path should end with 'c'");
    }

    #[test]
    fn test_strict_rejects_relative() {
        assert!(AbsolutePath::strict("a/b/c").is_none());
        assert!(AbsolutePath::strict("./c").is_none());
        assert!(AbsolutePath::strict("").is_none());
    }

    #[test]
    fn test_strict_accepts_and_cleans_absolute() {
        let p = AbsolutePath::strict("/a/b/../c/.").unwrap();
        assert_eq!(p.as_path(), Path::new("/a/c"));
    }

    #[test]
    fn test_parse_anchors_relative_to_cwd() {
        let p: AbsolutePath = "a/b/c".parse().unwrap();
        assert!(p.as_path().is_absolute());
        assert!(p.as_path().ends_with("a/b/c"));
    }

    #[test]
    fn test_parse_accepts_and_cleans_absolute() {
        let p: AbsolutePath = "/a/b/../c/".parse().unwrap();
        assert_eq!(p.as_path(), Path::new("/a/c"));
    }

    #[test]
    fn test_canonical_path_must_exist() {
        let tmp = tempdir().unwrap();
        let file_path = tmp.path().join("config.yaml");

        // File doesn't exist -> Error
        let res = CanonicalPath::try_new(&file_path);
        assert!(matches!(res, Err(SecretError::SourceMissing(_))));

        // File exists -> Success
        std::fs::write(&file_path, "content").unwrap();
        let res = CanonicalPath::try_new(&file_path);
        assert!(res.is_ok());

        // File is a symlink -> Resolves to real path
        let link_path = tmp.path().join("link");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&file_path, &link_path).unwrap();

        #[cfg(unix)]
        {
            let canon = CanonicalPath::try_new(&link_path).unwrap();
            // CanonicalPath should resolve the symlink to the real file
            assert_eq!(canon.into_inner(), file_path.canonicalize().unwrap());
        }
    }

    #[test]
    fn test_rel_path_accepts_confined_input() {
        let cases = [
            ("db_pass", "db_pass"),
            ("db/db_pass", "db/db_pass"),
            ("./db/db_pass", "db/db_pass"),
            ("a/./b", "a/b"),
            ("a//b", "a/b"),
        ];
        for (input, expected) in cases {
            let rel: RelPath = input.parse().unwrap_or_else(|e| panic!("'{input}': {e}"));
            assert_eq!(rel.as_path(), Path::new(expected), "input '{input}'");
        }
    }

    #[test]
    fn test_rel_path_rejects_escapes() {
        for input in [
            "..",
            "../etc/passwd",
            "a/../b",
            "/abs/path",
            "",
            ".",
            "a\0b",
        ] {
            assert!(
                RelPath::from_str(input).is_err(),
                "'{input}' should be rejected"
            );
        }
    }
}
