//! List-valued options for clap
//!
//! A command-line value is one record. An environment variable has one
//! record per line. Everything after clap gets flat lists.

use crate::binding::BindingError;
use clap::builder::TypedValueParser;
use clap::error::ErrorKind;
use clap::parser::ValueSource;
use clap::{Arg, ArgMatches, Command};
use std::ffi::OsStr;
use std::fmt;

/// The records of one flag occurrence, or of its environment variable.
#[derive(Debug, Clone)]
pub(crate) struct Records<T>(Vec<T>);

impl<T> Records<T> {
    pub(crate) fn flatten(groups: Vec<Self>) -> Vec<T> {
        groups.into_iter().flat_map(|group| group.0).collect()
    }
}

/// Environment values come first, in the order given here, then
/// command-line occurrences in the order written. Clap indexes an
/// environment value after every command-line value, so indices are
/// compared only among command-line occurrences.
#[cfg(any(feature = "exec", feature = "compose"))]
pub(crate) fn interleave<T, const N: usize>(
    matches: &ArgMatches,
    flags: [(&str, Vec<Records<T>>); N],
) -> Vec<T> {
    let mut from_environment = Vec::new();
    let mut from_command_line = Vec::new();

    for (id, groups) in flags {
        if matches.value_source(id) == Some(ValueSource::CommandLine) {
            let positions = matches.indices_of(id).into_iter().flatten();
            from_command_line.extend(positions.zip(groups));
        } else {
            from_environment.extend(groups);
        }
    }
    from_command_line.sort_by_key(|(position, _)| *position);

    let written = from_command_line.into_iter().map(|(_, group)| group);
    Records::flatten(from_environment.into_iter().chain(written).collect())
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

/// An option that clap reads through a separate flag declaration.
pub(crate) trait FromFlags: Sized {
    type Flags: clap::Args;

    fn from_flags(flags: Self::Flags, matches: &ArgMatches) -> Self;
}

/// Implements the clap traits for a [`FromFlags`] option.
macro_rules! args_from_flags {
    ($option:ty) => {
        impl clap::FromArgMatches for $option {
            fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
                type Flags = <$option as $crate::config::list::FromFlags>::Flags;
                let flags = <Flags as clap::FromArgMatches>::from_arg_matches(matches)?;
                Ok(<$option as $crate::config::list::FromFlags>::from_flags(
                    flags, matches,
                ))
            }

            fn update_from_arg_matches(
                &mut self,
                matches: &clap::ArgMatches,
            ) -> Result<(), clap::Error> {
                *self = <Self as clap::FromArgMatches>::from_arg_matches(matches)?;
                Ok(())
            }
        }

        impl clap::Args for $option {
            fn augment_args(cmd: clap::Command) -> clap::Command {
                <<$option as $crate::config::list::FromFlags>::Flags as clap::Args>::augment_args(
                    cmd,
                )
            }

            fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
                <<$option as $crate::config::list::FromFlags>::Flags as clap::Args>::augment_args_for_update(cmd)
            }
        }
    };
}
pub(crate) use args_from_flags;
