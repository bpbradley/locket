//! Command-line parsing and configuration layering, exercised through the
//! real clap definitions.

mod env;
mod parsing;
mod startup;

use super::{Cli, Command, InjectConfig};
use crate::binding::{Binding, EnvSecret, FileSecret, Source};
use crate::error::LocketError;
use crate::secrets::SecretError;
use crate::testing::{EnvGuard, Fixture, MockProvider};
use clap::{CommandFactory, Parser};
use std::sync::Arc;

/// Sets `vars` and clears every other variable the command line reads, so
/// that nothing leaks into parsing from the shell that runs the tests.
fn isolated(vars: &[(&str, &str)]) -> EnvGuard {
    fn read_by(command: &clap::Command, names: &mut Vec<String>) {
        names.extend(
            command
                .get_arguments()
                .filter_map(|arg| arg.get_env())
                .map(|name| name.to_string_lossy().into_owned()),
        );
        for subcommand in command.get_subcommands() {
            read_by(subcommand, names);
        }
    }

    let mut names = Vec::new();
    read_by(&Cli::command(), &mut names);
    EnvGuard::new(vars, &names)
}

const PROVIDER: &[&str] = &["--provider", "op", "--op-token", "unused"];

fn parse(subcommand: &str, args: &[&str]) -> Result<Command, LocketError> {
    let argv = ["locket", subcommand]
        .into_iter()
        .chain(PROVIDER.iter().copied())
        .chain(args.iter().copied());
    Ok(Cli::try_parse_from(argv).map_err(|e| e.to_string())?.cmd)
}

fn inject(args: &[&str], env: &[(&str, &str)]) -> Result<InjectConfig, LocketError> {
    let _env = isolated(env);
    match parse("inject", args)? {
        Command::Inject(args) => args.load(),
        other => panic!("expected the inject subcommand, got {other:?}"),
    }
}

#[cfg(feature = "exec")]
fn exec(args: &[&str], env: &[(&str, &str)]) -> Result<super::ExecConfig, LocketError> {
    let _env = isolated(env);
    match parse("exec", args)? {
        Command::Exec(args) => args.load(),
        other => panic!("expected the exec subcommand, got {other:?}"),
    }
}

#[cfg(feature = "compose")]
fn compose_up(args: &[&str], env: &[(&str, &str)]) -> Result<Vec<EnvSecret>, LocketError> {
    use super::config::compose::ComposeCommand;

    let _env = isolated(env);
    let argv = ["locket", "compose", "--project-name", "project", "up"]
        .into_iter()
        .chain(PROVIDER.iter().copied())
        .chain(args.iter().copied())
        .chain(["service"]);
    match Cli::try_parse_from(argv).map_err(|e| e.to_string())?.cmd {
        Command::Compose(compose) => match compose.cmd {
            ComposeCommand::Up(up) => Ok(up.env.into()),
            other => panic!("expected `up`, got {other:?}"),
        },
        other => panic!("expected the compose subcommand, got {other:?}"),
    }
}

#[cfg(any(feature = "exec", feature = "compose"))]
fn as_written(inputs: &[EnvSecret]) -> Vec<String> {
    inputs
        .iter()
        .map(|input| match serde_json::to_value(input).unwrap() {
            serde_json::Value::String(text) => text,
            other => panic!("expected shorthand text, got {other}"),
        })
        .collect()
}

fn sources(secrets: &[FileSecret]) -> Vec<String> {
    secrets
        .iter()
        .map(|secret| match secret.binding() {
            Binding::Bound {
                src: Source::Inline(text),
                ..
            } => text.clone(),
            other => panic!("expected an inline binding, got {other:?}"),
        })
        .collect()
}
