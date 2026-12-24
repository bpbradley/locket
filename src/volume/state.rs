//! The file that carries the plugin's volumes across restarts.

use super::error::PluginError;
use super::types::{DockerOptions, MountId, VolumeName};
use crate::path::AbsolutePath;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::io;
use std::path::PathBuf;
use tokio::sync::{Mutex, MutexGuard};
use tracing::error;

/// The persisted identity of a volume. Driver options are kept exactly as
/// Docker supplied them, so options the current parser rejects survive a
/// restart and the volume can still be listed, retried and removed.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct VolumeRecord {
    pub(super) name: VolumeName,
    pub(super) created_at: DateTime<Utc>,
    pub(super) options: DockerOptions,
    /// The mounts Docker has not released yet. Saved so that a restart
    /// neither cuts off a container nor keeps a mount that nobody uses.
    #[serde(default)]
    pub(super) consumers: BTreeSet<MountId>,
}

pub(super) struct StateFile {
    path: AbsolutePath,
    saving: Mutex<()>,
}

/// A save's turn at the file. Saves never interleave, and records gathered
/// while holding the turn are never replaced by older ones.
pub(super) struct Save<'a> {
    file: &'a StateFile,
    _turn: MutexGuard<'a, ()>,
}

impl StateFile {
    pub(super) fn in_dir(dir: &AbsolutePath) -> Self {
        Self {
            path: dir.join("state.json"),
            saving: Mutex::new(()),
        }
    }

    /// The saved records, or none when nothing was saved yet.
    ///
    /// A file that cannot be read or understood is moved aside, and the
    /// plugin starts without volumes. Left in place, the next save would
    /// replace it. Fails only when the file cannot be moved.
    pub(super) async fn load(&self) -> io::Result<Vec<VolumeRecord>> {
        let problem = match tokio::fs::read(&self.path).await {
            Ok(data) => match serde_json::from_slice(&data) {
                Ok(records) => return Ok(records),
                // The parser's message can quote a saved option, and an
                // option can hold secret text.
                Err(e) => format!("malformed at line {}, column {}", e.line(), e.column()),
            },
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => e.to_string(),
        };

        let aside = self.aside();
        match tokio::fs::rename(&self.path, &aside).await {
            Ok(()) => {
                error!(
                    path = %self.path,
                    moved_to = %aside.display(),
                    %problem,
                    "saved volumes are unusable; starting without them"
                );
                Ok(Vec::new())
            }
            Err(e) => Err(io::Error::new(
                e.kind(),
                format!(
                    "saved volumes at {} are unusable ({problem}) and could not be moved aside: {e}",
                    self.path
                ),
            )),
        }
    }

    fn aside(&self) -> PathBuf {
        let mut aside = self.path.as_os_str().to_owned();
        aside.push(format!(".corrupt-{}", Utc::now().format("%Y%m%dT%H%M%SZ")));
        aside.into()
    }

    pub(super) async fn save(&self) -> Save<'_> {
        Save {
            file: self,
            _turn: self.saving.lock().await,
        }
    }
}

impl Save<'_> {
    pub(super) async fn write(self, records: &[VolumeRecord]) -> Result<(), PluginError> {
        let json = serde_json::to_string_pretty(records).map_err(PluginError::Json)?;

        let path = &self.file.path;
        let tmp = path.with_extension("tmp");
        tokio::fs::write(&tmp, json).await?;
        tokio::fs::rename(&tmp, path).await?;
        Ok(())
    }
}
