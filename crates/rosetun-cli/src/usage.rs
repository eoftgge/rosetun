//! Parsing, and errors that never repeat what was typed: a mistyped command
//! can carry a subscription's token, and terminals and scripts keep output.

use std::error::Error;
use std::ffi::OsString;

use clap::Parser;
use clap::error::{ContextKind, ContextValue, ErrorKind};

use crate::args::Cli;
use crate::legacy;

/// `Err` holds help or version text for standard output, or an error.
pub(crate) enum Stop {
    Text(String),
    Error(String),
}

pub(crate) fn parse(arguments: impl IntoIterator<Item = OsString>) -> Result<Cli, Stop> {
    let arguments = legacy::canonical(arguments.into_iter().collect());
    let program = std::iter::once(OsString::from("rosetun"));
    Cli::try_parse_from(program.chain(arguments)).map_err(|error| match error.kind() {
        ErrorKind::DisplayHelp | ErrorKind::DisplayVersion => Stop::Text(error.to_string()),
        // The command's own help, with nothing from the command line in it.
        ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand => {
            Stop::Error(error.to_string().trim_end().to_owned())
        }
        _ => Stop::Error(describe(&error)),
    })
}

fn describe(error: &clap::Error) -> String {
    // In these kinds the context names a declared argument, never the input.
    let argument = || context(error, ContextKind::InvalidArg).unwrap_or_default();
    let mut message = match error.kind() {
        ErrorKind::InvalidSubcommand => "unknown command".to_owned(),
        ErrorKind::MissingSubcommand => "expected a command".to_owned(),
        ErrorKind::MissingRequiredArgument => format!("missing {}", argument()),
        ErrorKind::ArgumentConflict => format!("{} cannot be used this way", argument()),
        ErrorKind::InvalidValue => match context(error, ContextKind::ValidValue) {
            Some(values) => format!("{} takes: {values}", argument()),
            None => format!("{} needs a value", argument()),
        },
        ErrorKind::ValueValidation => match error.source() {
            Some(source) => format!("{}: {source}", argument()),
            None => format!("invalid value for {}", argument()),
        },
        ErrorKind::TooManyValues | ErrorKind::TooFewValues | ErrorKind::WrongNumberOfValues => {
            format!("wrong number of values for {}", argument())
        }
        ErrorKind::InvalidUtf8 => "an argument is not valid text".to_owned(),
        _ => "unexpected argument".to_owned(),
    };
    for kind in [ContextKind::SuggestedSubcommand, ContextKind::SuggestedArg] {
        if let Some(known) = context(error, kind) {
            message.push_str(&format!("; did you mean {known}?"));
        }
    }
    if let Some(ContextValue::StyledStr(usage)) = error.get(ContextKind::Usage) {
        message.push_str(&format!("\n\n{usage}"));
    }
    message.push_str("\n\nFor more information, try --help.");
    message
}

fn context(error: &clap::Error, kind: ContextKind) -> Option<String> {
    match error.get(kind)? {
        ContextValue::String(value) => Some(value.clone()),
        ContextValue::Strings(values) if !values.is_empty() => Some(values.join(", ")),
        _ => None,
    }
}
