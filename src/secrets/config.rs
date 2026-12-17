use crate::binding::FileSecret;
use crate::config::list::{FromFlags, RecordParser, Records, args_from_flags};
use crate::path::AbsolutePath;
use crate::secrets::MemSize;
use crate::write::{FileWriter, FileWriterArgs};
use clap::{Args, ValueEnum};
use locket_derive::LayeredConfig;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone)]
pub struct SecretManagerConfig {
    pub secrets: Vec<FileSecret>,
    pub out: AbsolutePath,
    pub inject_failure_policy: InjectFailurePolicy,
    pub max_file_size: MemSize,
    pub writer: FileWriter,
}

impl Default for SecretManagerConfig {
    fn default() -> Self {
        SecretManagerConfig {
            secrets: Vec::new(),
            #[cfg(target_os = "linux")]
            out: AbsolutePath::new("/run/secrets/locket"),
            #[cfg(target_os = "macos")]
            out: AbsolutePath::new("/private/tmp/locket"),
            #[cfg(not(any(target_os = "linux", target_os = "macos")))]
            out: AbsolutePath::new("./secrets"), // Fallback
            inject_failure_policy: InjectFailurePolicy::default(),
            max_file_size: MemSize::default(),
            writer: FileWriter::default(),
        }
    }
}

impl SecretManagerConfig {
    pub fn with_writer(mut self, writer: FileWriter) -> Self {
        self.writer = writer;
        self
    }

    pub fn with_outdir(mut self, outdir: AbsolutePath) -> Self {
        self.out = outdir;
        self
    }

    pub fn with_failure_policy(mut self, policy: InjectFailurePolicy) -> Self {
        self.inject_failure_policy = policy;
        self
    }

    pub fn with_secrets(mut self, secrets: Vec<FileSecret>) -> Self {
        self.secrets = secrets;
        self
    }
}

#[derive(Copy, Clone, Debug, ValueEnum, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum InjectFailurePolicy {
    /// Failures are treated as errors and will abort the process
    Error,
    /// If the provider cannot resolve a secret, write its source to the destination unresolved. Any other failure is an error
    #[default]
    Passthrough,
    /// On failure, ignore the secret and log a warning
    Ignore,
}

impl std::fmt::Display for InjectFailurePolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.to_possible_value()
            .expect("no values are skipped")
            .get_name()
            .fmt(f)
    }
}

#[derive(Debug, Clone, Default, Deserialize, Serialize, LayeredConfig)]
#[serde(rename_all = "kebab-case")]
pub struct SecretList {
    #[serde(
        alias = "secret",
        deserialize_with = "crate::binding::bindings",
        default
    )]
    #[locket(docs = "
        TOML syntax supports string list, table, or structured forms:
        List form (CLI grammar):
        secrets = [\"db_password={{..}}\", \"app/=@/templates/app/\"]

        Table form:
        [secrets]
        db_password = \"{{..}}\"
        \"db/db_password\" = \"{{..}}\"

        Structured form:
        [[secrets]]
        dst = \"db/db_password\"
        template = \"{{..}}\"

        [[secrets]]
        dst = \"/run/secrets/app/\"
        file = \"/templates/app\"
    ")]
    pub secrets: Vec<FileSecret>,
}

#[derive(Args)]
pub(crate) struct SecretFlags {
    /// Secret bindings in the form `[DEST=]SOURCE`
    ///
    /// Additional secrets specified generally as DEST=SOURCE. SOURCE is inline template text, or `@path` for a file or directory
    /// on disk. DEST is a path relative to `--out`, or an absolute path.
    /// A trailing `/` marks a directory destination. Omitting DEST derives
    /// it from the source file name.
    ///
    /// Repeat the flag for multiple bindings.
    ///
    /// Example:
    ///
    /// ```sh
    ///     --secret "db_password={{ op://.. }}"
    ///     --secret "db/db_password={{ op://.. }}"
    ///     --secret auth_key=@/templates/key.pem
    ///     --secret /run/secrets/app/=@/templates/app/
    ///     --secret @/templates/secrets.yaml
    /// ```
    #[arg(
        long,
        alias = "secret",
        env = "LOCKET_SECRETS",
        value_name = "[dest=]{{template}} | [dest=]@path",
        hide_env_values = true,
        value_parser = RecordParser::new(str::parse::<FileSecret>),
        action = clap::ArgAction::Append,
    )]
    secrets: Vec<Records<FileSecret>>,
}

impl FromFlags for SecretList {
    type Flags = SecretFlags;

    fn from_flags(flags: SecretFlags, _: &clap::ArgMatches) -> Self {
        Self {
            secrets: Records::flatten(flags.secrets),
        }
    }
}

args_from_flags!(SecretList);

impl From<SecretList> for Vec<FileSecret> {
    fn from(list: SecretList) -> Self {
        list.secrets
    }
}

#[derive(Debug, Clone, Args, Deserialize, Serialize, LayeredConfig, Default)]
#[serde(rename_all = "kebab-case")]
#[locket(try_into = "SecretManagerConfig")]
pub struct SecretManagerArgs {
    #[command(flatten)]
    #[serde(flatten)]
    pub secrets: SecretList,

    /// Directory where secret values (literals) are materialized
    #[arg(long, env = "DEFAULT_SECRET_DIR")]
    #[locket(default = SecretManagerConfig::default().out)]
    pub out: Option<AbsolutePath>,

    /// Policy for handling injection failures
    #[arg(long, env = "INJECT_POLICY", value_enum)]
    #[locket(default = InjectFailurePolicy::Passthrough)]
    pub inject_failure_policy: Option<InjectFailurePolicy>,

    /// Maximum allowable size for a template file. Files larger than this will be rejected.
    ///
    /// Supports human-friendly suffixes like K, M, G (e.g. 10M = 10 Megabytes).
    #[arg(long, env = "MAX_FILE_SIZE")]
    #[locket(default = MemSize::default())]
    pub max_file_size: Option<MemSize>,

    /// File writing permissions
    #[command(flatten)]
    #[serde(flatten)]
    pub writer: FileWriterArgs,
}
