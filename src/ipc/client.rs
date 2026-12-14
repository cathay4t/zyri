// SPDX-License-Identifier: Apache-2.0

#![forbid(unsafe_code)]
//! Synchronous Unix-socket client used by the `zyri` command-line binary.

use std::{
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use zyri::{
    Error, ErrorCode, ErrorContext, NETWORK_STATE_VERSION, Retryability,
};

use crate::{
    ClientHello, Command, FRAME_READ_POLL_INTERVAL_MS, FrameError, LogRecord,
    MAX_REQUEST_DEADLINE_MS, ReplyPayload, ReplyResult, Request, RequestId,
    ServerFrame, ServerHello, read_frame_with_deadline,
    write_frame_with_deadline,
};

const CLIENT_DEADLINE_GRACE: Duration = Duration::from_millis(100);

/// Synchronous connection to one `zyrid` control socket.
#[derive(Debug)]
pub struct Client {
    stream: std::os::unix::net::UnixStream,
    next_request_id: u64,
}

impl Client {
    /// Connects and performs the current version handshake.
    pub fn connect(path: impl AsRef<Path>) -> Result<Self, Error> {
        Self::connect_with_hello(path, ClientHello::current())
    }

    /// Connects with an explicit hello, primarily for compatibility tests.
    pub fn connect_with_hello(
        path: impl AsRef<Path>,
        hello: ClientHello,
    ) -> Result<Self, Error> {
        let path = path.as_ref();
        let stream =
            std::os::unix::net::UnixStream::connect(path).map_err(|error| {
                Error::from_io(format!("connect to {}", path.display()), &error)
            })?;
        let handshake_timeout =
            Duration::from_millis(crate::HANDSHAKE_TIMEOUT_MS);
        stream
            .set_read_timeout(Some(Duration::from_millis(
                FRAME_READ_POLL_INTERVAL_MS,
            )))
            .map_err(|error| {
                Error::from_io("configure handshake read timeout", &error)
            })?;
        stream
            .set_write_timeout(Some(Duration::from_millis(
                FRAME_READ_POLL_INTERVAL_MS,
            )))
            .map_err(|error| {
                Error::from_io("configure handshake write timeout", &error)
            })?;

        let mut stream = stream;
        let handshake_deadline = Instant::now() + handshake_timeout;
        write_frame_with_deadline(&mut stream, &hello, handshake_deadline)
            .map_err(|error| frame_error(error, "send protocol handshake"))?;
        let response: ServerHello =
            read_frame_with_deadline(&mut stream, handshake_deadline).map_err(
                |error| frame_error(error, "receive protocol handshake"),
            )?;
        match response {
            ServerHello::Accepted {
                network_state_version,
            } => {
                if network_state_version != NETWORK_STATE_VERSION {
                    return Err(protocol_error(format!(
                        "daemon accepted with incompatible network state \
                         version {network_state_version}"
                    )));
                }
                log::debug!(
                    target: "zyri.ipc",
                    "connected to zyrid at {}",
                    path.display()
                );
            }
            ServerHello::Rejected {
                network_state_version,
                error,
            } => {
                return Err((*error).with_context(
                    ErrorContext::default()
                        .with_operation("protocol_handshake")
                        .with_resource_id(format!(
                            "daemon network state version \
                             {network_state_version}"
                        )),
                ));
            }
        }

        Ok(Self {
            stream,
            next_request_id: 0,
        })
    }

    /// Executes one command and waits for its typed reply.
    pub fn execute(
        &mut self,
        command: Command,
        deadline_ms: u64,
    ) -> Result<ReplyPayload, Error> {
        if deadline_ms == 0 || deadline_ms > MAX_REQUEST_DEADLINE_MS {
            return Err(invalid_request(format!(
                "request deadline must be between 1 and \
                 {MAX_REQUEST_DEADLINE_MS} ms"
            )));
        }

        self.next_request_id = self.next_request_id.wrapping_add(1);
        if self.next_request_id == 0 {
            self.next_request_id = 1;
        }
        let request_id = RequestId::new(self.next_request_id);
        let started_at = std::time::Instant::now();
        let timeout = Duration::from_millis(deadline_ms);
        self.stream
            .set_write_timeout(Some(Duration::from_millis(
                FRAME_READ_POLL_INTERVAL_MS,
            )))
            .map_err(|error| {
                Error::from_io("configure request write timeout", &error)
            })?;

        let operation = command.operation_name().to_owned();
        let request = Request {
            request_id,
            deadline_ms,
            command,
        };
        log::debug!(
            target: "zyri.ipc",
            "sending {operation} request {} with a {deadline_ms} ms deadline",
            request_id.get()
        );
        crate::logging::trace_request(&request);
        let request_deadline = started_at + timeout;
        write_frame_with_deadline(&mut self.stream, &request, request_deadline)
            .map_err(|error| {
                frame_error(error, format!("send {operation} request"))
            })?;
        let remaining = timeout.saturating_sub(started_at.elapsed());
        if remaining.is_zero() {
            return Err(request_timeout(&operation));
        }
        self.stream
            .set_read_timeout(Some(Duration::from_millis(
                FRAME_READ_POLL_INTERVAL_MS,
            )))
            .map_err(|error| {
                Error::from_io("configure request read timeout", &error)
            })?;
        let reply_deadline = Instant::now() + remaining + CLIENT_DEADLINE_GRACE;
        let reply = loop {
            let frame: ServerFrame =
                read_frame_with_deadline(&mut self.stream, reply_deadline)
                    .map_err(|error| {
                        frame_error(error, format!("receive {operation} reply"))
                    })?;
            match frame {
                ServerFrame::Reply { reply } => break reply,
                ServerFrame::Log {
                    request_id: log_request_id,
                    log,
                } => {
                    if log_request_id == request_id {
                        emit_log_record(&log);
                    } else {
                        log::debug!(
                            target: "zyri.ipc",
                            "ignored a log frame for request {} while waiting \
                             for {}",
                            request_id.get(),
                            self.next_request_id
                        );
                    }
                }
            }
        };
        crate::logging::trace_reply(&reply);
        if reply.request_id != request_id {
            return Err(protocol_error(format!(
                "reply request ID {} does not match {}",
                reply.request_id.get(),
                request_id.get()
            )));
        }

        match reply.result {
            ReplyResult::Success { payload } => {
                log::debug!(
                    target: "zyri.ipc",
                    "received {operation} reply {} in {} ms: success",
                    reply.request_id.get(),
                    started_at.elapsed().as_millis()
                );
                Ok(*payload)
            }
            ReplyResult::Error { error } => {
                log::debug!(
                    target: "zyri.ipc",
                    "received {operation} reply {} in {} ms: {}",
                    reply.request_id.get(),
                    started_at.elapsed().as_millis(),
                    error.code()
                );
                Err(error)
            }
        }
    }

    /// Returns the configured default socket as a path.
    pub fn default_socket_path() -> PathBuf {
        std::env::var_os("ZYRI_SOCKET")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(crate::DEFAULT_SOCKET_PATH))
    }
}

fn emit_log_record(record: &LogRecord) {
    let level = record.level.as_log();
    if log::log_enabled!(target: &record.target, level) {
        log::log!(target: &record.target, level, "{}", record.message);
    }
}

fn protocol_error(message: impl Into<String>) -> Error {
    Error::new(
        ErrorCode::Protocol,
        message,
        Retryability::AfterExternalChange,
    )
}

fn invalid_request(message: impl Into<String>) -> Error {
    Error::new(ErrorCode::InvalidRequest, message, Retryability::Never)
}

fn frame_error(error: FrameError, operation: impl Into<String>) -> Error {
    let operation = operation.into();
    if matches!(
        &error,
        FrameError::Io(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::WouldBlock
                    | std::io::ErrorKind::TimedOut
            )
    ) {
        request_timeout(&operation)
    } else {
        error.into_error(operation)
    }
}

fn request_timeout(operation: &str) -> Error {
    Error::new(
        ErrorCode::Timeout,
        format!("{operation} request exceeded its deadline"),
        Retryability::AfterDelay,
    )
    .with_context(ErrorContext::default().with_operation(operation))
}
