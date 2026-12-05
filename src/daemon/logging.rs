// SPDX-License-Identifier: Apache-2.0

//! Structured lifecycle and transaction logging.
//!
//! Records are emitted through the `log` facade so operators can select the
//! level with `RUST_LOG`. Event payloads stay structured as key-value text.

use std::fmt::Write as _;

/// Emits an info-level structured event.
pub fn info(name: &str, fields: &[(&str, &str)]) {
    emit(log::Level::Info, name, fields);
}

/// Emits a warn-level structured event.
pub fn warn(name: &str, fields: &[(&str, &str)]) {
    emit(log::Level::Warn, name, fields);
}

/// Emits an error-level structured event.
pub fn error(name: &str, fields: &[(&str, &str)]) {
    emit(log::Level::Error, name, fields);
}

fn emit(level: log::Level, name: &str, fields: &[(&str, &str)]) {
    let line = format_event(name, fields);
    match level {
        log::Level::Error => log::error!(target: "zyrid", "{line}"),
        log::Level::Warn => log::warn!(target: "zyrid", "{line}"),
        log::Level::Info => log::info!(target: "zyrid", "{line}"),
        log::Level::Debug => log::debug!(target: "zyrid", "{line}"),
        log::Level::Trace => log::trace!(target: "zyrid", "{line}"),
    }
}

/// Formats one log record without a trailing newline.
///
/// Values are quoted and escaped so untrusted interface names or error
/// messages cannot inject additional log records.
#[must_use]
pub fn format_event(name: &str, fields: &[(&str, &str)]) -> String {
    let mut line = format!("zyrid event={}", quote(name));
    for (key, value) in fields {
        let _ = write!(line, " {key}={}", quote(value));
    }
    line
}

fn quote(value: &str) -> String {
    let mut quoted = String::with_capacity(value.len() + 2);
    quoted.push('"');
    for character in value.chars() {
        match character {
            '"' => quoted.push_str("\\\""),
            '\\' => quoted.push_str("\\\\"),
            '\n' => quoted.push_str("\\n"),
            '\r' => quoted.push_str("\\r"),
            '\t' => quoted.push_str("\\t"),
            character if character.is_control() => {
                let _ = write!(quoted, "\\u{:04x}", u32::from(character));
            }
            character => quoted.push(character),
        }
    }
    quoted.push('"');
    quoted
}

#[cfg(test)]
#[path = "unit_tests/logging.rs"]
mod tests;
