//! Secret file management: errors, size limits, and the injection managers.
//!
//! The configuration surface for secrets lives in [`crate::binding`]; this
//! module owns what happens after parsing: lowering bindings into runtime
//! artifacts and materializing them.

use crate::provider::ProviderError;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use thiserror::Error;

pub mod config;
mod executor;
mod footprint;
mod manager;
mod registry;
mod resolve;
mod route;
#[cfg(test)]
mod tests;
pub use crate::secrets::config::{InjectFailurePolicy, SecretManagerArgs, SecretManagerConfig};
pub(crate) use crate::secrets::manager::InjectionPlan;
pub use crate::secrets::manager::SecretFileManager;

#[derive(Debug, Error)]
pub enum SecretError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("provider error: {0}")]
    Provider(#[from] ProviderError),

    #[error("blocking task failed: {0}")]
    Task(#[from] tokio::task::JoinError),

    #[error("input file too large: {size} bytes (limit: {limit} bytes): {path:?}")]
    SourceTooLarge {
        path: PathBuf,
        size: u64,
        limit: u64,
    },

    #[error(
        "no secrets are configured, so there is nothing to inject. Add a binding such as `--secret @/templates/`"
    )]
    NoBindings,

    #[error("collision detected: {dst:?} is the destination of both {first} and {second}")]
    Collision {
        first: String,
        second: String,
        dst: PathBuf,
    },

    #[error("structure conflict: {file} writes a file where {directory} needs a directory")]
    StructureConflict { file: String, directory: String },

    #[error("source path missing: {0:?}")]
    SourceMissing(PathBuf),

    #[error("source {0:?} is neither a regular file nor a directory")]
    UnsupportedSource(PathBuf),

    #[error("source {0:?} is not a regular file")]
    NotRegularFile(PathBuf),

    #[error("source {0:?} is not valid UTF-8")]
    InvalidUtf8(PathBuf),

    #[error("destination {dst:?} is inside source {src:?}")]
    Loop { src: PathBuf, dst: PathBuf },

    #[error("source {src:?} is inside destination {dst:?}")]
    Destructive { src: PathBuf, dst: PathBuf },

    #[error("destination {output:?} would overwrite {input:?}, which is read as an input")]
    Overwrite { input: PathBuf, output: PathBuf },

    #[error(transparent)]
    Lookup(#[from] crate::path::LookupError),

    #[error(transparent)]
    Binding(#[from] crate::binding::BindingError),

    #[error("parse error: {0}")]
    Parse(String),

    #[error("file write error: {0}")]
    Write(#[from] crate::write::WriterError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[serde(try_from = "String")]
pub struct MemSize {
    pub bytes: u64,
}

impl Serialize for MemSize {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.collect_str(self)
    }
}

impl TryFrom<String> for MemSize {
    type Error = String;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        s.parse()
    }
}

impl Default for MemSize {
    fn default() -> Self {
        Self {
            bytes: 10 * 1024 * 1024,
        }
    }
}

impl MemSize {
    pub const MAX: Self = Self { bytes: u64::MAX };
    pub fn new(bytes: u64) -> Self {
        Self { bytes }
    }
    pub fn from_mb(mb: u64) -> Self {
        Self {
            bytes: mb.saturating_mul(1024 * 1024),
        }
    }
    pub fn from_kb(kb: u64) -> Self {
        Self {
            bytes: kb.saturating_mul(1024),
        }
    }
    pub fn from_gb(gb: u64) -> Self {
        Self {
            bytes: gb.saturating_mul(1024 * 1024 * 1024),
        }
    }
}

impl std::str::FromStr for MemSize {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let s = s.trim();
        let digit_end = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
        let (num_str, suffix) = s.split_at(digit_end);

        if num_str.is_empty() {
            return Err("No number provided".to_string());
        }

        let num: u64 = num_str
            .parse()
            .map_err(|e| format!("Invalid number: {}", e))?;

        match suffix.trim().to_ascii_lowercase().as_str() {
            "" | "b" | "byte" | "bytes" => Ok(MemSize::new(num)),
            "k" | "kb" | "kib" => Ok(MemSize::from_kb(num)),
            "m" | "mb" | "mib" => Ok(MemSize::from_mb(num)),
            "g" | "gb" | "gib" => Ok(MemSize::from_gb(num)),
            _ => Err(format!(
                "Unknown size suffix: '{}'. Supported: k, m, g",
                suffix
            )),
        }
    }
}

/// A [`MemSize`] above zero, for a limit that zero would turn into
/// something else: a file size limit that refuses every file, or a
/// filesystem size that the kernel takes to mean no limit.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(try_from = "String")]
pub struct NonZeroMemSize(MemSize);

impl NonZeroMemSize {
    pub fn get(self) -> MemSize {
        self.0
    }
}

impl TryFrom<MemSize> for NonZeroMemSize {
    type Error = String;

    fn try_from(size: MemSize) -> Result<Self, Self::Error> {
        match size.bytes {
            0 => Err("a size of zero is not allowed".to_string()),
            _ => Ok(Self(size)),
        }
    }
}

impl std::str::FromStr for NonZeroMemSize {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        s.parse::<MemSize>()?.try_into()
    }
}

impl TryFrom<String> for NonZeroMemSize {
    type Error = String;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        s.parse()
    }
}

impl std::fmt::Display for NonZeroMemSize {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl Serialize for NonZeroMemSize {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.collect_str(self)
    }
}

impl std::fmt::Display for MemSize {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.bytes >= 1024 * 1024 * 1024 && self.bytes.is_multiple_of(1024 * 1024 * 1024) {
            write!(f, "{}G", self.bytes / (1024 * 1024 * 1024))
        } else if self.bytes >= 1024 * 1024 && self.bytes.is_multiple_of(1024 * 1024) {
            write!(f, "{}M", self.bytes / (1024 * 1024))
        } else {
            write!(f, "{}B", self.bytes)
        }
    }
}
