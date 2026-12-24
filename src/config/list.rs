//! List-valued options
//!
//! A command-line value is one record. An environment variable has one
//! record per line. A configuration key holds a whole list. An option keeps
//! these as groups of [`Records`] and flattens them for its configuration.

use crate::binding::{BindingError, Dest, Secret};
use clap::builder::TypedValueParser;
use clap::error::ErrorKind;
use clap::parser::ValueSource;
use clap::{Arg, Command};
use serde::{Deserializer, Serialize, Serializer};
use std::ffi::OsStr;
use std::fmt;

/// The records of one flag occurrence, of an environment variable, or of a
/// configuration key.
#[derive(Debug, Clone)]
pub(crate) struct Records<T>(Vec<T>);

impl<T> Records<T> {
    pub(crate) fn flatten(groups: impl IntoIterator<Item = Self>) -> Vec<T> {
        groups.into_iter().flat_map(|group| group.0).collect()
    }
}

/// Writes the groups of an option as one list.
pub(crate) fn flat<T: Serialize, S: Serializer>(
    groups: &[Records<T>],
    to: S,
) -> Result<S::Ok, S::Error> {
    to.collect_seq(groups.iter().flat_map(|group| &group.0))
}

/// Reads a configuration key that holds bindings.
pub(crate) fn bindings<'de, De: Deserializer<'de>, D: Dest>(
    from: De,
) -> Result<Vec<Records<Secret<D>>>, De::Error> {
    crate::binding::bindings(from).map(|records| vec![Records(records)])
}

/// Reads a configuration key that holds dotenv file paths.
#[cfg(feature = "exec")]
pub(crate) fn env_files<'de, De: Deserializer<'de>>(
    from: De,
) -> Result<Vec<Records<crate::binding::EnvSecret>>, De::Error> {
    crate::binding::env_files(from).map(|records| vec![Records(records)])
}

/// Only an environment list is split, on LF or CRLF. A command-line value
/// keeps every newline.
#[derive(Clone)]
pub(crate) struct RecordParser<T>(fn(&str) -> Result<T, BindingError>);

impl<T> RecordParser<T> {
    pub(crate) fn new(parse: fn(&str) -> Result<T, BindingError>) -> Self {
        Self(parse)
    }
}

impl<T: Clone + Send + Sync + 'static> TypedValueParser for RecordParser<T> {
    type Value = Records<T>;

    fn parse_ref(
        &self,
        cmd: &Command,
        arg: Option<&Arg>,
        value: &OsStr,
    ) -> Result<Self::Value, clap::Error> {
        self.parse_ref_(cmd, arg, value, ValueSource::CommandLine)
    }

    fn parse_ref_(
        &self,
        cmd: &Command,
        arg: Option<&Arg>,
        value: &OsStr,
        source: ValueSource,
    ) -> Result<Self::Value, clap::Error> {
        let text = value
            .to_str()
            .ok_or_else(|| clap::Error::new(ErrorKind::InvalidUtf8).with_cmd(cmd))?;
        let flag = arg.map(ToString::to_string).unwrap_or_default();
        // The value itself is left out of the message: it can hold a secret.
        let invalid = |place: String, error: &dyn fmt::Display| {
            clap::Error::raw(
                ErrorKind::ValueValidation,
                format!("invalid value for '{flag}'{place}: {error}\n"),
            )
            .with_cmd(cmd)
        };

        if source != ValueSource::EnvVariable {
            return match (self.0)(text) {
                Ok(record) => Ok(Records(vec![record])),
                Err(e) => Err(invalid(String::new(), &e)),
            };
        }

        let variable = arg
            .and_then(Arg::get_env)
            .map(OsStr::to_string_lossy)
            .unwrap_or_default();
        text.lines()
            .enumerate()
            .map(|(index, line)| {
                let place = format!(" on line {} of {variable}", index + 1);
                (self.0)(line).map_err(|e| invalid(place, &e.without_dest()))
            })
            .collect::<Result<_, _>>()
            .map(Records)
    }
}
