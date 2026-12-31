use super::types::MountFlags;
use crate::binding::{FileSecret, VolumeSecret};
use crate::config::list::{self, RecordParser, Records};
use crate::error::LocketError;
use crate::path::AbsolutePath;
use crate::provider::ProviderArgs;
use crate::secrets::{InjectFailurePolicy, NonZeroMemSize, SecretManagerConfig};
use crate::volume::types::DockerOptions;
use crate::write::{FileWriter, FileWriterArgs, FsMode};
use clap::Args;
use locket_derive::LayeredConfig;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Map, Value};

#[derive(Default, Debug, Clone, Serialize, Deserialize)]
pub struct VolumeSpec {
    pub secrets: Vec<VolumeSecret>,
    pub watch: bool,
    pub inject_failure_policy: InjectFailurePolicy,
    pub max_file_size: NonZeroMemSize,
    pub writer: FileWriter,
    pub mount: MountConfig,
    pub provider: ProviderArgs,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MountConfig {
    /// Never zero, which the kernel takes to mean no limit.
    pub size: NonZeroMemSize,
    pub mode: FsMode,
    pub flags: MountFlags,
}

impl Default for MountConfig {
    fn default() -> Self {
        MountConfig {
            size: NonZeroMemSize::default(),
            mode: FsMode::new(0o700),
            flags: MountFlags::default(),
        }
    }
}

#[derive(Args, Debug, Clone, Default, Serialize, Deserialize, LayeredConfig)]
#[serde(rename_all = "kebab-case")]
#[locket(try_into = "MountConfig")]
pub struct MountOptions {
    /// Default size of the in-memory filesystem
    #[arg(long, env = "LOCKET_VOLUME_DEFAULT_MOUNT_SIZE")]
    #[locket(default = MountConfig::default().size)]
    pub size: Option<NonZeroMemSize>,
    /// Default file mode for the mounted filesystem
    #[arg(long, env = "LOCKET_VOLUME_DEFAULT_MOUNT_MODE")]
    #[locket(default = MountConfig::default().mode)]
    pub mode: Option<FsMode>,
    /// Default mount flags for the in-memory filesystem
    #[arg(long, env = "LOCKET_VOLUME_DEFAULT_MOUNT_FLAGS")]
    #[locket(default = MountConfig::default().flags)]
    pub flags: Option<MountFlags>,
}

#[derive(Args, Debug, Clone, Default, Serialize, Deserialize, LayeredConfig)]
#[serde(rename_all = "kebab-case")]
pub struct VolumeSecretList {
    /// Default secrets to mount into the volume
    ///
    /// These will typically be specified in driver_opts for volume.
    /// However, default secrets can be provided via CLI/ENV which would
    /// be available to all volumes by default.
    ///
    /// Destinations are relative to the volume root. Absolute
    /// destinations are rejected.
    ///
    /// A value given on the command line is always one binding. The
    /// environment variable holds one binding per line.
    #[arg(
        long,
        alias = "secret",
        env = "LOCKET_VOLUME_DEFAULT_SECRETS",
        value_name = "[dest=]{{template}} | [dest=]@path",
        hide_env_values = true,
        value_parser = RecordParser::new(str::parse::<VolumeSecret>),
        action = clap::ArgAction::Append,
    )]
    #[serde(
        alias = "secret",
        default,
        serialize_with = "list::flat",
        deserialize_with = "list::bindings"
    )]
    secrets: Vec<Records<VolumeSecret>>,
}

impl From<VolumeSecretList> for Vec<VolumeSecret> {
    fn from(list: VolumeSecretList) -> Self {
        Records::flatten(list.secrets)
    }
}

#[derive(Args, Debug, Clone, Default, Serialize, Deserialize, LayeredConfig)]
#[serde(rename_all = "kebab-case")]
#[locket(try_into = "VolumeSpec")]
pub struct VolumeArgs {
    #[command(flatten)]
    #[serde(flatten)]
    pub secrets: VolumeSecretList,

    /// Default behavior for file watching.
    ///
    /// If set to true, the volume will watch for changes in the secrets
    /// and update the files accordingly.
    #[arg(
        long,
        env = "LOCKET_VOLUME_DEFAULT_WATCH",
        num_args = 0..=1,
        require_equals = true
    )]
    #[serde(default, deserialize_with = "parse_bool_opt")]
    #[locket(default = false)]
    pub watch: Option<bool>,

    /// Default policy for handling failures when errors are encountered
    #[arg(long, env = "LOCKET_VOLUME_DEFAULT_INJECT_POLICY", value_enum)]
    #[locket(default = InjectFailurePolicy::default())]
    pub inject_failure_policy: Option<InjectFailurePolicy>,

    /// Default maximum size of individual secret files
    #[arg(long, env = "LOCKET_VOLUME_DEFAULT_MAX_FILE_SIZE")]
    #[locket(default = NonZeroMemSize::default())]
    pub max_file_size: Option<NonZeroMemSize>,

    #[serde(flatten)]
    #[clap(flatten)]
    pub writer: FileWriterArgs,

    #[serde(flatten)]
    #[clap(flatten)]
    pub mount: MountOptions,

    #[serde(flatten)]
    #[clap(flatten)]
    pub provider: ProviderArgs,
}

impl VolumeSpec {
    pub fn manager_config(&self, mountpoint: AbsolutePath) -> SecretManagerConfig {
        SecretManagerConfig {
            secrets: self.secrets.iter().cloned().map(FileSecret::from).collect(),
            out: mountpoint,
            inject_failure_policy: self.inject_failure_policy,
            max_file_size: self.max_file_size,
            writer: self.writer.clone(),
        }
    }
}

impl TryFrom<&DockerOptions> for VolumeArgs {
    type Error = LocketError;

    fn try_from(opts: &DockerOptions) -> Result<Self, Self::Error> {
        let json_val = nested(opts)?;

        let args: VolumeArgs = serde_json::from_value(json_val).map_err(|e| {
            LocketError::Config(format!("Invalid volume configuration: {}", e).into())
        })?;

        Ok(args)
    }
}

/// Docker options are flat, so a dotted key stands for an entry of a table:
/// `secret.name=value` is the entry `name` of the table `secret`. Only the
/// first dot splits, which leaves the name free to hold dots of its own.
///
/// An option is a value or a table, never both.
fn nested(opts: &DockerOptions) -> Result<Value, LocketError> {
    let mut root: Map<String, Value> = opts
        .into_iter()
        .filter(|(key, _)| !key.contains('.'))
        .map(|(key, value)| (key.clone(), Value::String(value.clone())))
        .collect();

    for (key, value) in opts {
        let Some((table, name)) = key.split_once('.') else {
            continue;
        };
        let entries = root
            .entry(table)
            .or_insert_with(|| Value::Object(Map::new()));
        let Value::Object(entries) = entries else {
            return Err(LocketError::Config(
                format!(
                    "option '{table}' is given both as a value and as '{table}.<name>' entries"
                )
                .into(),
            ));
        };
        entries.insert(name.to_string(), Value::String(value.clone()));
    }

    Ok(Value::Object(root))
}

pub fn parse_bool_opt<'de, D>(deserializer: D) -> Result<Option<bool>, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum BoolOrString {
        Bool(bool),
        String(String),
    }

    let v: Option<BoolOrString> = Option::deserialize(deserializer)?;

    match v {
        Some(BoolOrString::Bool(b)) => Ok(Some(b)),
        Some(BoolOrString::String(s)) => match s.to_lowercase().as_str() {
            "true" | "1" | "yes" | "on" | "y" => Ok(Some(true)),
            "false" | "0" | "no" | "off" | "n" => Ok(Some(false)),
            _ => Err(serde::de::Error::custom(format!(
                "Expected boolean (true/false, 1/0, yes/no), got '{}'",
                s
            ))),
        },
        None => Ok(None),
    }
}
