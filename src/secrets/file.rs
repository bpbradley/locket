use super::MemSize;
use crate::path::{AbsolutePath, CanonicalPath, ConfinedPath};
use std::borrow::Cow;
use std::fmt;

/// Where the content of a secret file comes from at runtime.
#[derive(Clone, PartialEq, Eq)]
pub enum FileSource {
    /// Inline template text from the configuration.
    Inline(String),
    /// A file found on disk when the plan was built or a source was scanned.
    Disk(CanonicalPath),
}

impl FileSource {
    pub fn path(&self) -> Option<&CanonicalPath> {
        match self {
            Self::Disk(path) => Some(path),
            Self::Inline(_) => None,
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

/// Inline text can hold secret material, so it never reaches debug output.
impl fmt::Debug for FileSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Inline(_) => f.write_str("Inline(<redacted>)"),
            Self::Disk(path) => f.debug_tuple("Disk").field(path).finish(),
        }
    }
}

/// Representation of a secret file, which contains secret references
/// and is intended to be materialized to a specific destination path.
#[derive(Debug, Clone)]
pub struct SecretFile {
    source: FileSource,
    dest: ConfinedPath,
    max_size: MemSize,
}

impl SecretFile {
    pub fn from_file(src: CanonicalPath, dest: ConfinedPath, max_size: MemSize) -> Self {
        Self {
            source: FileSource::Disk(src),
            dest,
            max_size,
        }
    }

    /// A secret backed by inline template text, materialized at `dest`.
    pub fn literal(template: String, dest: ConfinedPath) -> Self {
        Self {
            source: FileSource::Inline(template),
            dest,
            max_size: MemSize::MAX,
        }
    }

    pub fn dest(&self) -> &AbsolutePath {
        self.dest.path()
    }

    /// The destination together with the root it is confined to.
    pub fn output(&self) -> &ConfinedPath {
        &self.dest
    }

    pub fn source(&self) -> &FileSource {
        &self.source
    }

    /// The most this file's source may hold.
    pub fn max_size(&self) -> MemSize {
        self.max_size
    }
}
