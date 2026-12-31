//! The file that carries the plugin's volumes across restarts.

use super::error::PluginError;
use super::types::{DockerOptions, MountId, VolumeName};
use crate::path::{AbsolutePath, ConfinedFile};
use crate::write::{FileWriter, FsMode};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::io;
use std::path::{Path, PathBuf};
use tokio::sync::{Mutex, MutexGuard};
use tokio::task::spawn_blocking;
use tracing::error;

/// The persisted identity of a volume. Driver options are kept exactly as
/// Docker supplied them, so options the current parser rejects survive a
/// restart and the volume can still be listed, retried and removed.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct VolumeRecord {
    pub(super) name: VolumeName,
    pub(super) created_at: DateTime<Utc>,
    pub(super) options: DockerOptions,
    /// Saved so that a restart neither cuts off a container nor keeps a
    /// mount that nobody uses.
    #[serde(default)]
    pub(super) consumers: Consumers,
}

/// The mounts Docker has not released yet.
///
/// Docker asks for a mount under an ID that already holds one, when files
/// are copied out of a running container, and releases each on its own.
/// So an ID is on record once for every mount it holds.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(transparent)]
pub(super) struct Consumers(Vec<MountId>);

impl Consumers {
    pub(super) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(super) fn add(&mut self, id: MountId) {
        self.0.push(id);
    }

    /// Forgets one mount held by `id`.
    pub(super) fn release(&mut self, id: &MountId) {
        if let Some(at) = self.0.iter().position(|held| held == id) {
            self.0.swap_remove(at);
        }
    }

    pub(super) fn clear(&mut self) {
        self.0.clear();
    }
}

pub(super) struct StateFile {
    file: ConfinedFile,
    saving: Mutex<()>,
}

/// A save's turn at the file. Saves never interleave, and records gathered
/// while holding the turn are never replaced by older ones.
pub(super) struct Save<'a> {
    file: &'a StateFile,
    _turn: MutexGuard<'a, ()>,
}

impl StateFile {
    pub(super) fn in_dir(dir: AbsolutePath) -> Self {
        let name = "state.json"
            .parse()
            .expect("a plain name is a relative path");
        Self {
            file: ConfinedFile::beneath(dir, name),
            saving: Mutex::new(()),
        }
    }

    /// The saved records, or none when nothing was saved yet.
    ///
    /// A file that cannot be read or understood is moved aside, and the
    /// plugin starts without volumes. Left in place, the next save would
    /// replace it. Fails only when the file cannot be moved.
    pub(super) async fn load(&self) -> io::Result<Vec<VolumeRecord>> {
        let path = self.file.path();
        let problem = match tokio::fs::read(&path).await {
            Ok(data) => match serde_json::from_slice(&data) {
                Ok(records) => return Ok(records),
                // The parser's message can quote a saved option, and an
                // option can hold secret text.
                Err(e) => format!("malformed at line {}, column {}", e.line(), e.column()),
            },
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => e.to_string(),
        };

        let aside = Self::aside(&path);
        match tokio::fs::rename(&path, &aside).await {
            Ok(()) => {
                error!(
                    %path,
                    moved_to = %aside.display(),
                    %problem,
                    "saved volumes are unusable; starting without them"
                );
                Ok(Vec::new())
            }
            Err(e) => Err(io::Error::new(
                e.kind(),
                format!(
                    "saved volumes at {path} are unusable ({problem}) and could not be moved aside: {e}"
                ),
            )),
        }
    }

    fn aside(path: &Path) -> PathBuf {
        let mut aside = path.as_os_str().to_owned();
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
    /// Saved options can hold credentials, so the file is private, and so
    /// is a state directory made for it.
    pub(super) async fn write(self, records: &[VolumeRecord]) -> Result<(), PluginError> {
        let json = serde_json::to_vec_pretty(records).map_err(PluginError::Json)?;

        let file = self.file.file.clone();
        spawn_blocking(move || {
            FileWriter::new(FsMode::new(0o600), FsMode::new(0o700)).atomic_write(&file, &json)
        })
        .await
        .map_err(|e| PluginError::Internal(format!("Join error: {e}")))??;
        Ok(())
    }
}
