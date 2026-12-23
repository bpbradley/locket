//! Healthcheck probe for the `locket inject` sidecar service.
//!
//! The status file means the injection at startup has finished. It is
//! withdrawn at the next start, and it does not track later watch updates.
use crate::path::{AbsolutePath, ConfinedPath, PathError};
use crate::write::{FileWriter, FsMode, WriterError};
use nix::fcntl::OFlag;
use serde::{Deserialize, Serialize};
use std::fs::OpenOptions;
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::str::FromStr;
use thiserror::Error;

const MARKER: &[u8] = b"ready";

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
    /// Only a regular file holding the marker counts, never a link.
    pub fn is_ready(&self) -> bool {
        self.holds_marker()
    }

    /// Replaces whatever is at the path. A link there is not written through.
    pub fn mark_ready(&self) -> Result<(), WriterError> {
        // Other users run the healthcheck, so the file and the directories
        // made for it stay readable.
        let writer = FileWriter::new(FsMode::new(0o644), FsMode::new(0o755));
        writer.atomic_write(&ConfinedPath::beside(self.0.clone()), MARKER)
    }

    /// Removes only a marker file, so a mistaken path never costs a file.
    pub fn retract(&self) -> std::io::Result<()> {
        if !self.holds_marker() {
            return Ok(());
        }
        match std::fs::remove_file(&self.0) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }

    fn holds_marker(&self) -> bool {
        let limit = MARKER.len() as u64 + 1;
        let mut content = Vec::with_capacity(MARKER.len());
        OpenOptions::new()
            .read(true)
            .custom_flags((OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK).bits())
            .open(&self.0)
            .and_then(|file| {
                let regular = file.metadata()?.is_file();
                file.take(limit).read_to_end(&mut content)?;
                Ok(regular)
            })
            .is_ok_and(|regular| regular && content == MARKER)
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

        status.retract().unwrap();
        status.retract().unwrap();
        assert!(!status.is_ready());

        // A file that is not a marker is neither ready nor removed.
        std::fs::write(&path, "something else").unwrap();
        assert!(!status.is_ready());
        status.retract().unwrap();
        assert!(path.exists());
    }
}
