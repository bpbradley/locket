use super::{MemSize, SecretError};
use crate::binding::SourceReader;
use crate::path::{AbsolutePath, CanonicalPath};
use std::borrow::Cow;
use std::path::Path;

/// Where the content of a secret file comes from at runtime.
#[derive(Debug, Clone, PartialEq, Eq)]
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

    fn read(&self) -> SourceReader<'_> {
        match self {
            Self::Disk(path) => SourceReader::disk(path),
            Self::Inline(template) => SourceReader::inline(template),
        }
    }
}

/// Representation of a secret file, which contains secret references
/// and is intended to be materialized to a specific destination path.
#[derive(Debug, Clone)]
pub struct SecretFile {
    source: FileSource,
    dest: AbsolutePath,
    max_size: MemSize,
}

impl SecretFile {
    pub fn from_file(src: CanonicalPath, dest: AbsolutePath, max_size: MemSize) -> Self {
        Self {
            source: FileSource::Disk(src),
            dest,
            max_size,
        }
    }

    /// A secret backed by inline template text, materialized at `dest`.
    pub fn literal(template: String, dest: AbsolutePath) -> Self {
        Self {
            source: FileSource::Inline(template),
            dest,
            max_size: MemSize::MAX,
        }
    }

    pub fn dest(&self) -> &AbsolutePath {
        &self.dest
    }

    pub fn source(&self) -> &FileSource {
        &self.source
    }

    pub fn content(&self) -> Result<Cow<'_, str>, SecretError> {
        self.source
            .read()
            .limit(self.max_size)
            .fetch()?
            .ok_or_else(|| {
                let path = self
                    .source
                    .path()
                    .map(|p| p.as_ref())
                    .unwrap_or_else(|| Path::new("<unknown>"));
                SecretError::SourceMissing(path.to_path_buf())
            })
    }
}
