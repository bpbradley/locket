//! Healthcheck probe for the `locket inject` sidecar service.
//!
//! The status file means the injection at startup has finished. It is
//! withdrawn at the next start, and it does not track later watch updates.
//!
//! The path is the user's choice and nothing else checks it, so the file
//! guards itself: only a marker is ever replaced or removed.
use crate::path::{AbsolutePath, ConfinedFile, PathError};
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

    #[error("{} is not a status file; it is left as it is", .0.display())]
    Occupied(AbsolutePath),

    #[error("could not write the status file: {0}")]
    Write(#[from] WriterError),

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
    /// Only a regular file holding the marker counts, never a link.
    pub fn is_ready(&self) -> bool {
        self.holds_marker()
    }

    /// Creates the marker or replaces an earlier one. Anything else at the
    /// path is an error, so a mistaken path never costs a file.
    pub fn mark_ready(&self) -> Result<(), HealthError> {
        let occupied = || HealthError::Occupied(self.0.clone());
        if self.occupied() {
            return Err(occupied());
        }
        // Only `/` names no file, and a directory is never a marker.
        let marker = ConfinedFile::beside(self.0.clone()).map_err(|_| occupied())?;
        // Other users run the healthcheck, so the file and the directories
        // made for it stay readable.
        let writer = FileWriter::new(FsMode::new(0o644), FsMode::new(0o755));
        writer.atomic_write(&marker, MARKER)?;
        Ok(())
    }

    /// Removes only a marker, so a mistaken path never costs a file.
    pub fn retract(&self) -> std::io::Result<()> {
        if !self.holds_marker() {
            return Ok(());
        }
        match std::fs::remove_file(&self.0) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }

    /// Whether something other than a marker is at the path.
    fn occupied(&self) -> bool {
        std::fs::symlink_metadata(&self.0).is_ok() && !self.holds_marker()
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
    fn only_a_marker_is_ever_replaced_or_removed() {
        let fx = Fixture::new();
        let path = fx.root().join("run/ready");
        let status = StatusFile::new(AbsolutePath::new(&path));

        status.mark_ready().unwrap();
        status.mark_ready().unwrap();
        assert!(status.is_ready());
        status.retract().unwrap();
        status.retract().unwrap();
        assert!(!path.exists());

        // A link is not followed, even to a marker.
        let target = fx.write("target", "ready");
        std::os::unix::fs::symlink(&target, &path).unwrap();
        assert!(!status.is_ready());
        assert!(matches!(status.mark_ready(), Err(HealthError::Occupied(_))));
        status.retract().unwrap();
        assert!(path.is_symlink());
        assert!(target.exists());
        std::fs::remove_file(&path).unwrap();

        std::fs::write(&path, "something else").unwrap();
        assert!(!status.is_ready());
        assert!(matches!(status.mark_ready(), Err(HealthError::Occupied(_))));
        status.retract().unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "something else");
    }
}
