//! Healthcheck probe for the `locket inject` sidecar service.
//!
//! The health is determined by the presence of a "ready" status file,
//! which is created when all secrets have been successfully materialized.
//! If the file is absent, the sidecar is considered unhealthy.
use crate::path::{AbsolutePath, ConfinedPath, PathError};
use crate::write::{FileWriter, FsMode, WriterError};
use serde::{Deserialize, Serialize};
use std::str::FromStr;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum HealthError {
    #[error("service is unhealthy: status file not found")]
    Unhealthy,

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
#[serde(try_from = "String")]
pub struct StatusFile(AbsolutePath);

impl Default for StatusFile {
    fn default() -> Self {
        #[cfg(target_os = "linux")]
        return StatusFile(AbsolutePath::new("/dev/shm/locket/ready"));
        #[cfg(target_os = "macos")]
        return StatusFile(AbsolutePath::new("/private/tmp/locket/ready"));
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        return StatusFile(AbsolutePath::new("./locket-ready"));
    }
}

impl TryFrom<String> for StatusFile {
    type Error = PathError;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        s.parse()
    }
}

impl FromStr for StatusFile {
    type Err = PathError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        s.parse().map(StatusFile)
    }
}

impl std::fmt::Display for StatusFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0.display())
    }
}

impl StatusFile {
    pub fn new(path: AbsolutePath) -> Self {
        Self(path)
    }
    pub(crate) fn path(&self) -> &AbsolutePath {
        &self.0
    }
    /// Whether the status file is there. A link at its path does not
    /// count, wherever it leads.
    pub fn is_ready(&self) -> bool {
        self.0
            .symlink_metadata()
            .is_ok_and(|metadata| metadata.is_file())
    }

    /// Replaces whatever is at the path. A link there is not written through.
    pub fn mark_ready(&self) -> Result<(), WriterError> {
        // Other users run the healthcheck, so the file and the directories
        // made for it stay readable.
        let writer = FileWriter::new(FsMode::new(0o644), FsMode::new(0o755));
        writer.atomic_write(&ConfinedPath::beside(self.0.clone()), b"ready")
    }

    pub fn clear(&self) -> std::io::Result<()> {
        match std::fs::remove_file(&self.0) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::Fixture;

    #[test]
    fn a_link_at_the_status_path_is_replaced_and_never_counts_as_ready() {
        let fx = Fixture::new();
        let target = fx.write("target", "original");
        let path = fx.root().join("run/ready");
        std::fs::create_dir(fx.root().join("run")).unwrap();
        std::os::unix::fs::symlink(&target, &path).unwrap();
        let status = StatusFile::new(AbsolutePath::new(&path));

        assert!(!status.is_ready());

        status.mark_ready().unwrap();
        assert!(status.is_ready());
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "original");

        status.clear().unwrap();
        status.clear().unwrap();
        assert!(!status.is_ready());
    }
}
