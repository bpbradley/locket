//! Configuration layering
//!
//! This module implements a layered configuration pattern, allowing settings to be
//! defined in multiple places with a strict precedence order:
//!
//! 1. **CLI Arguments**: Highest priority (overrides everything).
//! 2. **Environment Variables**: Handled implicitly by `clap`.
//! 3. **Configuration File**: TOML format.
//! 4. **Locket Defaults**: Fallback values defined in `#[locket(default = ...)]`
//!
//! The core of this system is the [`Layered`] trait, which orchestrates the
//! merging (`overlay`), defaulting (`apply_defaults`), and validation (`try_into`) pipeline.
//!
//! Necessary traits to support layering can be derived using the `#[derive(LayeredConfig)]` attribute

use crate::error::LocketError;
use crate::path::AbsolutePath;
use clap::Args;
use serde::de::DeserializeOwned;
use std::fmt;
use std::path::{Path, PathBuf};
use thiserror::Error;
pub(crate) mod list;
pub mod parsers;

/// Represents all errors that9 can occur during the configuration resolution lifecycl
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to load configuration file: {0}")]
    Io(#[from] std::io::Error),

    #[error(transparent)]
    Parse(#[from] TomlError),

    #[error("{0}")]
    Validation(String),

    #[cfg(feature = "exec")]
    #[error(transparent)]
    Process(#[from] crate::process::ProcessError),

    #[error(transparent)]
    Json(#[from] serde_json::Error),
}

/// `toml` renders the offending source line, which can hold an inline
/// secret. This keeps only the position and the message.
#[derive(Debug)]
pub struct TomlError {
    file: PathBuf,
    position: Option<Position>,
    message: String,
}

#[derive(Debug, Clone, Copy)]
struct Position {
    line: usize,
    column: usize,
}

impl Position {
    fn of(offset: usize, content: &str) -> Option<Self> {
        let before = content.get(..offset)?;
        let line_start = before.rfind('\n').map_or(0, |newline| newline + 1);
        Some(Self {
            line: before.matches('\n').count() + 1,
            column: before[line_start..].chars().count() + 1,
        })
    }
}

impl TomlError {
    fn new(file: &Path, content: &str, error: &toml::de::Error) -> Self {
        Self {
            file: file.to_path_buf(),
            position: error
                .span()
                .and_then(|span| Position::of(span.start, content)),
            message: error.message().to_owned(),
        }
    }
}

impl fmt::Display for TomlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid configuration in {:?}", self.file)?;
        if let Some(Position { line, column }) = self.position {
            write!(f, " at line {line}, column {column}")?;
        }
        write!(f, ": {}", self.message)
    }
}

impl std::error::Error for TomlError {}

impl From<String> for ConfigError {
    fn from(s: String) -> Self {
        ConfigError::Validation(s)
    }
}

/// Defines how two partial configuration states are merged.
///
/// Implements how a top layer should be merged onto a base layer.
pub trait Overlay {
    /// Merges `over` onto `self`.
    ///
    /// `self` is the base layer. `over` is the top layer.
    fn overlay(self, over: Self) -> Self;
}

/// If the top layer is `Some`, it replaces the base. Otherwise, the base is preserved.
impl<T> Overlay for Option<T> {
    fn overlay(self, over: Self) -> Self {
        over.or(self)
    }
}

/// Extends the base layer with the top layer, without deduplication.
impl<T> Overlay for Vec<T> {
    fn overlay(self, over: Self) -> Self {
        parsers::vec_extend(self, over)
    }
}

/// Applies configured default values to optional fields.
///
/// This is typically the final step before validation, ensuring that
/// fields remaining `None` after the overlay process are filled with
/// their default values.
pub trait ApplyDefaults {
    fn apply_defaults(self) -> Self;
}

/// The primary trait for the configuration lifecycle.
///
/// This trait orchestrates the resolution pipeline
///
/// 1. Load configuration file if present, otherwise structure defaults (Base Layer)
/// 2. Overlay runtime arguments (Top Layer)
/// 3. Apply defaults to gaps
/// 4. validate and convert to the final Domain Type.
pub trait Layered<C>:
    Overlay + DeserializeOwned + Default + ApplyDefaults + ConfigSection + Sized
{
    /// Resolves the layered configuration into the target domain type `C`.
    fn resolve(self, configs: &[AbsolutePath]) -> Result<C, LocketError>;
}

impl<T, C> Layered<C> for T
where
    T: Overlay + DeserializeOwned + Default + ApplyDefaults + ConfigSection,
    T: TryInto<C>,
    <T as TryInto<C>>::Error: Into<LocketError>,
{
    fn resolve(self, configs: &[AbsolutePath]) -> Result<C, LocketError> {
        let mut base = Self::default();

        for path in configs {
            if !path.exists() {
                tracing::info!(
                    "Skipping config file because it does not exist: {}",
                    path.display()
                );
                continue;
            }
            let content = std::fs::read_to_string(path).map_err(ConfigError::Io)?;
            let invalid =
                |e: toml::de::Error| ConfigError::from(TomlError::new(path, &content, &e));
            let root: toml::Value = toml::from_str(&content).map_err(invalid)?;

            let section = if let Some(name) = Self::section_name() {
                root.get(name).cloned()
            } else {
                None
            };

            let globals: T = root.try_into().map_err(invalid)?;
            base = base.overlay(globals);

            if let Some(table) = section {
                let layer: T = table.try_into().map_err(invalid)?;
                base = base.overlay(layer);
            }
        }

        base.overlay(self)
            .apply_defaults()
            .try_into()
            .map_err(Into::into)
    }
}

/// A wrapper for Clap arguments that supports file-based configuration layering.
///
/// This separates the `--config` flag (used to locate the base layer)
/// from the actual application arguments `inner` (the top layer).
#[derive(Args, Debug, Clone)]
pub struct LayeredArgs<T: Args> {
    /// Path to configuration files
    ///
    /// Can be specified multiple times to layer multiple files.
    /// Each file is loaded in the order specified, with later files
    /// overriding earlier ones.
    #[arg(long, env = "LOCKET_CONFIG", action = clap::ArgAction::Append)]
    pub config: Vec<AbsolutePath>,

    #[command(flatten)]
    pub inner: T,
}

impl<T> LayeredArgs<T>
where
    T: Args,
{
    pub fn load<C>(self) -> Result<C, crate::error::LocketError>
    where
        T: Layered<C>,
    {
        self.inner.resolve(self.config.as_slice())
    }
}

/// Trait to identify the TOML section name for a configuration struct.
pub trait ConfigSection {
    fn section_name() -> Option<&'static str> {
        None
    }
}

/// Introspection trait used by documentation tools to discover default values.
///
/// This is derived via `locket_derive` and uses `#[locket(default = ...)]` attributes.
#[cfg(feature = "locket-docs")]
pub trait LocketDocDefaults {
    fn register_defaults(map: &mut std::collections::HashMap<String, String>);

    /// Helper to retrieve all registered defaults as a map.
    fn get_defaults() -> std::collections::HashMap<String, String> {
        let mut map = std::collections::HashMap::new();
        Self::register_defaults(&mut map);
        map
    }
}

/// Introspection trait used by documentation tools to generate sample configuration files.
///
/// Returns a list of all valid configuration keys (in definition order)
/// and their optional example/comment text.
#[cfg(feature = "locket-docs")]
pub trait ConfigStructure {
    fn get_structure() -> Vec<(String, Option<String>)>;
}

#[cfg(test)]
mod tests {
    use crate::config::{ApplyDefaults, LayeredArgs, Overlay};
    use crate::path::AbsolutePath;
    use clap::{Args, Parser};
    use locket_derive::LayeredConfig;
    use serde::{Deserialize, Serialize};
    use std::io::Write;

    #[derive(Args, Debug, Clone, Default, Deserialize, Serialize, LayeredConfig, PartialEq)]
    #[locket(try_into = "TestConfig")]
    struct TestArgs {
        #[arg(long)]
        #[locket(default = TestConfig::default().name)]
        pub name: Option<String>,

        #[arg(long)]
        #[locket(default = TestConfig::default().port)]
        pub port: Option<u16>,
    }

    struct TestConfig {
        pub name: String,
        pub port: u16,
    }

    impl Default for TestConfig {
        fn default() -> Self {
            Self {
                name: "base".into(),
                port: 8080,
            }
        }
    }

    #[derive(Parser, Debug)]
    struct TestCli {
        #[command(flatten)]
        args: LayeredArgs<TestArgs>,
    }

    #[test]
    fn test_overlay_precedence() {
        let base = TestArgs {
            name: Some("base_name".into()),
            port: Some(1000),
        };
        let top = TestArgs {
            name: Some("top_name".into()),
            port: None,
        };

        let result = base.overlay(top);

        assert_eq!(result.name.unwrap(), "top_name");
        assert_eq!(result.port.unwrap(), 1000);
    }

    #[test]
    fn test_layered_precedence() {
        let defaults = TestArgs::default().apply_defaults();
        assert_eq!(defaults.name.as_deref(), Some("base"));

        let config_file = TestArgs {
            name: Some("config_file_name".into()),
            port: Some(9000),
        };

        let after_file = defaults.overlay(config_file.clone());
        assert_eq!(after_file.name.as_deref(), Some("config_file_name"));

        let cli_args = TestArgs {
            name: Some("cli_override".into()),
            port: None,
        };
        let final_cfg = after_file.clone().overlay(cli_args);
        assert_eq!(final_cfg.name.as_deref(), Some("cli_override"));
        assert_eq!(final_cfg.port, Some(9000)); // Kept config file value

        let empty_cli = TestArgs::default();
        let final_cfg_empty = after_file.overlay(empty_cli);
        assert_eq!(final_cfg_empty.name.as_deref(), Some("config_file_name"));
    }

    #[test]
    fn test_file_backed_loading() {
        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        write!(
            tmp,
            r#"
            name = "from_toml"
            port = 5555
        "#
        )
        .unwrap();

        let config_path = AbsolutePath::new(tmp.path());

        let args = TestArgs {
            name: None,
            port: Some(1111),
        };

        let config = LayeredArgs {
            config: vec![config_path],
            inner: args,
        };

        let resolved: TestConfig = config.load().unwrap();

        assert_eq!(resolved.name, "from_toml");
        assert_eq!(resolved.port, 1111);
    }

    #[test]
    fn test_cli_parsing_and_layering() {
        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        write!(
            tmp,
            r#"
                name = "file_name"
                port = 5555
            "#
        )
        .unwrap();
        let config_path = tmp.path().to_str().unwrap();

        let cli = TestCli::try_parse_from(["test_bin", "--config", config_path, "--port", "1111"])
            .unwrap();

        let resolved: TestConfig = cli.args.load().unwrap();

        assert_eq!(resolved.name, "file_name"); // From File
        assert_eq!(resolved.port, 1111); // From CLI (Override)
    }
}
