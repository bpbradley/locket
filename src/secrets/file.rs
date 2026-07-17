use super::{MemSize, SecretError, SecretSource};
use crate::path::{AbsolutePath, CanonicalPath};
use std::borrow::Cow;
use std::path::Path;

/// Representation of a secret file, which contains secret references
/// and is intended to be materialized to a specific destination path.
#[derive(Debug, Clone)]
pub struct SecretFile {
    source: SecretSource,
    dest: AbsolutePath,
    max_size: MemSize,
}

impl SecretFile {
    pub fn from_file(
        src: CanonicalPath,
        dest: AbsolutePath,
        max_size: MemSize,
    ) -> Result<Self, SecretError> {
        Ok(Self {
            source: SecretSource::File(src),
            dest,
            max_size,
        })
    }

    /// A secret backed by inline template text, materialized at `dest`.
    ///
    /// The label identifies the binding in logs; the destination itself is
    /// resolved by the caller, never derived from the label.
    pub fn literal(label: String, template: String, dest: AbsolutePath) -> Self {
        Self {
            source: SecretSource::literal(label, template),
            dest,
            max_size: MemSize::MAX,
        }
    }

    pub fn dest(&self) -> &AbsolutePath {
        &self.dest
    }

    pub fn source(&self) -> &SecretSource {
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
