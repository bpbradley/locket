use crate::binding::{EnvSecret, parse_env_file};
use crate::config::list::{self, RecordParser, Records};
use crate::logging::{Logger, LoggerArgs};
use crate::process::{ProcessTimeout, ShellCommand};
use crate::provider::{Provider, ProviderArgs};
use crate::secrets::{SecretManagerArgs, SecretManagerConfig};
use crate::watch::DebounceDuration;
use clap::Args;
use locket_derive::LayeredConfig;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone)]
pub struct ExecConfig {
    pub cmd: ShellCommand,
    pub watch: bool,
    pub interactive: Option<bool>,
    pub env: Vec<EnvSecret>,
    pub manager: SecretManagerConfig,
    pub provider: Provider,
    pub timeout: ProcessTimeout,
    pub debounce: DebounceDuration,
    pub logger: Logger,
}

/// Env files apply before env overrides, wherever each was given.
#[derive(Args, Debug, Clone, Default, Serialize, Deserialize, LayeredConfig)]
#[serde(rename_all = "kebab-case")]
pub struct ExecEnv {
    /// Files containing environment variables which may contain secret references
    #[arg(
        long = "env-files",
        env = "LOCKET_ENV_FILE",
        value_name = "/path/to/.env",
        alias = "env-file",
        hide_env_values = true,
        help_heading = None,
        value_parser = RecordParser::new(parse_env_file),
        action = clap::ArgAction::Append,
    )]
    #[serde(
        alias = "env-file",
        default,
        serialize_with = "list::flat",
        deserialize_with = "list::env_files"
    )]
    env_files: Vec<Records<EnvSecret>>,

    /// Environment variable overrides which may contain secret references
    #[arg(
        long = "env-overrides",
        alias = "env",
        short = 'e',
        env = "LOCKET_ENV",
        value_name = "KEY=VAL, KEY=@FILE or @/path/to/.env",
        hide_env_values = true,
        help_heading = None,
        value_parser = RecordParser::new(str::parse::<EnvSecret>),
        action = clap::ArgAction::Append,
    )]
    #[serde(
        alias = "env",
        default,
        serialize_with = "list::flat",
        deserialize_with = "list::bindings"
    )]
    #[locket(docs = "
        TOML syntax supports list of strings or map form:
        List form:
        env = [\"db_password={{..}}\", \"api_key={{..}}\"]

        Map form:
        [env]
        db_password = \"{{..}}\"
        api_key = \"{{..}}\"
    ")]
    env_overrides: Vec<Records<EnvSecret>>,
}

impl From<ExecEnv> for Vec<EnvSecret> {
    fn from(env: ExecEnv) -> Self {
        Records::flatten(env.env_files.into_iter().chain(env.env_overrides))
    }
}

#[derive(Args, Debug, Clone, Default, Serialize, Deserialize, LayeredConfig)]
#[serde(rename_all = "kebab-case")]
#[locket(try_into = "ExecConfig", section = "exec")]
pub struct ExecArgs {
    /// Watch mode will monitor for changes to .env files and restart the command if changes are detected.
    #[arg(
        long,
        env = "LOCKET_EXEC_WATCH",
        num_args = 0..=1,
        default_missing_value = "true",
        require_equals = false
    )]
    #[locket(default = false)]
    pub watch: Option<bool>,

    /// Run the command in interactive mode, attaching stdin/stdout/stderr.
    ///
    /// If not specified, defaults to true in non-watch mode and false in watch mode.
    #[arg(
        long,
        env = "LOCKET_EXEC_INTERACTIVE",
        num_args = 0..=1,
        default_missing_value = "true",
        require_equals = false,
    )]
    #[locket(optional)]
    pub interactive: Option<bool>,

    #[command(flatten)]
    #[serde(flatten)]
    pub env: ExecEnv,

    #[command(flatten)]
    #[serde(flatten)]
    pub manager: SecretManagerArgs,

    /// Timeout duration for process termination signals.
    ///
    /// Unitless numbers are interpreted as seconds.
    #[arg(long, env = "LOCKET_EXEC_TIMEOUT")]
    #[locket(default = ProcessTimeout::default())]
    pub timeout: Option<ProcessTimeout>,

    /// Debounce duration for filesystem events in watch mode.
    ///
    /// Events occurring within this duration will be coalesced into a single update
    /// so as to not overwhelm the secrets manager with rapid successive updates from
    /// filesystem noise.
    ///
    /// Handles human-readable strings like "100ms", "2s", etc.
    /// Unitless numbers are interpreted as milliseconds.
    #[arg(long, env = "WATCH_DEBOUNCE")]
    #[locket(default = DebounceDuration::default())]
    pub debounce: Option<DebounceDuration>,

    /// Logging configuration
    #[command(flatten)]
    #[serde(flatten)]
    pub logger: LoggerArgs,

    /// Secrets provider selection
    #[command(flatten, next_help_heading = "Provider Configuration")]
    #[serde(flatten)]
    pub provider: ProviderArgs,

    /// Command to execute with secrets injected into environment
    ///
    /// Must be the last argument(s), following a `--` separator.
    ///
    /// Example: `locket exec --env-file locket.env -- docker compose up -d`
    #[arg(trailing_var_arg = true, help_heading = None)]
    #[serde(default)]
    #[locket(overlay = "crate::config::parsers::vec_replace")]
    pub cmd: Vec<String>,
}
