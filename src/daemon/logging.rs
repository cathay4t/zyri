// SPDX-License-Identifier: Apache-2.0

//! Structured lifecycle and transaction logging.

use std::fmt::Write as _;

/// Writes one key-value log record to standard error.
pub fn event(name: &str, fields: &[(&str, &str)]) {
    eprintln!("{}", format_event(name, fields));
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
