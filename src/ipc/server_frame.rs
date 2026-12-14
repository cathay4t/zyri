// SPDX-License-Identifier: Apache-2.0

//! Frames written by the daemon after the protocol handshake.
//!
//! A connection can receive diagnostic log frames while it waits for the
//! terminal reply to its current request. The request ID on every log frame
//! keeps concurrent connections and reused connections unambiguous.

use serde::{Deserialize, Serialize};

use crate::{Reply, RequestId};

/// One frame sent from the daemon to a connected client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ServerFrame {
    /// Terminal reply for one request.
    Reply { reply: Reply },
    /// Client-visible diagnostic line for one waiting request.
    Log {
        request_id: RequestId,
        log: LogRecord,
    },
}

/// Log severity carried by a streaming log frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Error,
    Warn,
    Info,
    Debug,
    Trace,
}

impl LogLevel {
    /// Converts the wire level into the Rust logging facade level.
    pub const fn as_log(self) -> log::Level {
        match self {
            Self::Error => log::Level::Error,
            Self::Warn => log::Level::Warn,
            Self::Info => log::Level::Info,
            Self::Debug => log::Level::Debug,
            Self::Trace => log::Level::Trace,
        }
    }
}

impl From<log::Level> for LogLevel {
    fn from(level: log::Level) -> Self {
        match level {
            log::Level::Error => Self::Error,
            log::Level::Warn => Self::Warn,
            log::Level::Info => Self::Info,
            log::Level::Debug => Self::Debug,
            log::Level::Trace => Self::Trace,
        }
    }
}

/// One diagnostic line relayed to a waiting client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogRecord {
    /// Identity of the routed log event.
    pub event_id: String,
    /// Event described by this line, when the producer correlated one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub for_event_id: Option<String>,
    pub level: LogLevel,
    pub target: String,
    pub message: String,
}
