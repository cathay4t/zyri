// SPDX-License-Identifier: Apache-2.0

use std::{error, fmt, io};

use serde::{Deserialize, Serialize};

/// Stable machine-readable error classification.
///
/// New variants may be added, but existing serialized values are part of the
/// public contract and must not change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ErrorCode {
    /// The request is malformed or violates a documented precondition.
    InvalidRequest,
    /// A requested resource does not exist.
    NotFound,
    /// A resource already exists when creation requires uniqueness.
    AlreadyExists,
    /// The request conflicts with current durable or runtime state.
    Conflict,
    /// The caller lacks permission for the operation.
    PermissionDenied,
    /// The requested capability was not compiled into this build.
    UnsupportedCapability,
    /// A required external service or dependency is unavailable.
    DependencyUnavailable,
    /// Wi-Fi authentication or key negotiation failed.
    AuthenticationFailed,
    /// An operation exceeded its deadline.
    Timeout,
    /// An operation was cancelled before completion.
    Cancelled,
    /// An I/O operation failed.
    Io,
    /// A peer sent an invalid or unsupported protocol message.
    Protocol,
    /// Persisted state is invalid or cannot be trusted.
    StateCorrupt,
    /// An unexpected internal invariant was violated.
    Internal,
}

impl ErrorCode {
    /// Returns the stable lower-case wire representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidRequest => "invalid_request",
            Self::NotFound => "not_found",
            Self::AlreadyExists => "already_exists",
            Self::Conflict => "conflict",
            Self::PermissionDenied => "permission_denied",
            Self::UnsupportedCapability => "unsupported_capability",
            Self::DependencyUnavailable => "dependency_unavailable",
            Self::AuthenticationFailed => "authentication_failed",
            Self::Timeout => "timeout",
            Self::Cancelled => "cancelled",
            Self::Io => "io",
            Self::Protocol => "protocol",
            Self::StateCorrupt => "state_corrupt",
            Self::Internal => "internal",
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Advice for whether and when the same operation may be retried.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Retryability {
    /// Retrying the same operation cannot succeed without a state change.
    Never,
    /// Retrying immediately is safe.
    Immediate,
    /// Retrying after a backoff is safe.
    AfterDelay,
    /// Retrying is appropriate after an external condition changes.
    AfterExternalChange,
}

/// Typed operation context attached to an error.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorContext {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    operation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    interface: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    resource_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    transaction_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    job_id: Option<String>,
}

impl ErrorContext {
    /// Adds the failing operation.
    #[must_use]
    pub fn with_operation(mut self, operation: impl Into<String>) -> Self {
        self.operation = Some(operation.into());
        self
    }

    /// Adds the affected interface.
    #[must_use]
    pub fn with_interface(mut self, interface: impl Into<String>) -> Self {
        self.interface = Some(interface.into());
        self
    }

    /// Adds the affected profile.
    #[must_use]
    pub fn with_profile(mut self, profile: impl Into<String>) -> Self {
        self.profile = Some(profile.into());
        self
    }

    /// Adds the affected resource identifier.
    #[must_use]
    pub fn with_resource_id(mut self, resource_id: impl Into<String>) -> Self {
        self.resource_id = Some(resource_id.into());
        self
    }

    /// Adds the transaction identifier.
    #[must_use]
    pub fn with_transaction_id(
        mut self,
        transaction_id: impl Into<String>,
    ) -> Self {
        self.transaction_id = Some(transaction_id.into());
        self
    }

    /// Adds the job identifier.
    #[must_use]
    pub fn with_job_id(mut self, job_id: impl Into<String>) -> Self {
        self.job_id = Some(job_id.into());
        self
    }

    /// Returns the failing operation, if known.
    #[must_use]
    pub fn operation(&self) -> Option<&str> {
        self.operation.as_deref()
    }

    /// Returns the affected interface, if known.
    #[must_use]
    pub fn interface(&self) -> Option<&str> {
        self.interface.as_deref()
    }

    /// Returns the affected profile, if known.
    #[must_use]
    pub fn profile(&self) -> Option<&str> {
        self.profile.as_deref()
    }

    /// Returns the affected resource identifier, if known.
    #[must_use]
    pub fn resource_id(&self) -> Option<&str> {
        self.resource_id.as_deref()
    }

    /// Returns the transaction identifier, if known.
    #[must_use]
    pub fn transaction_id(&self) -> Option<&str> {
        self.transaction_id.as_deref()
    }

    /// Returns the job identifier, if known.
    #[must_use]
    pub fn job_id(&self) -> Option<&str> {
        self.job_id.as_deref()
    }

    /// Returns whether no context fields are present.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.operation.is_none()
            && self.interface.is_none()
            && self.profile.is_none()
            && self.resource_id.is_none()
            && self.transaction_id.is_none()
            && self.job_id.is_none()
    }
}

/// Optional underlying failure retained for diagnostics and mapping.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorCause {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    code: Option<String>,
    message: String,
}

impl ErrorCause {
    /// Creates a cause with a human-readable message.
    #[must_use]
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            code: None,
            message: message.into(),
        }
    }

    /// Adds a stable machine-readable cause classification.
    #[must_use]
    pub fn with_code(mut self, code: impl Into<String>) -> Self {
        self.code = Some(code.into());
        self
    }

    /// Returns the cause classification, if known.
    #[must_use]
    pub fn code(&self) -> Option<&str> {
        self.code.as_deref()
    }

    /// Returns the human-readable cause message.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for ErrorCause {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl error::Error for ErrorCause {}

/// Serializable public error returned across Zyri component boundaries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Error {
    code: ErrorCode,
    message: String,
    #[serde(default, skip_serializing_if = "ErrorContext::is_empty")]
    context: Box<ErrorContext>,
    retryability: Retryability,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cause: Option<Box<ErrorCause>>,
}

impl Error {
    /// Creates an error without operation context or an underlying cause.
    #[must_use]
    pub fn new(
        code: ErrorCode,
        message: impl Into<String>,
        retryability: Retryability,
    ) -> Self {
        Self {
            code,
            message: message.into(),
            context: Box::default(),
            retryability,
            cause: None,
        }
    }

    /// Attaches typed operation context.
    #[must_use]
    pub fn with_context(mut self, context: ErrorContext) -> Self {
        self.context = Box::new(context);
        self
    }

    /// Attaches an underlying cause.
    #[must_use]
    pub fn with_cause(mut self, cause: ErrorCause) -> Self {
        self.cause = Some(Box::new(cause));
        self
    }

    /// Maps an I/O failure into a semantic public error.
    ///
    /// Programming failures use [`ErrorCode::Internal`]; I/O failures keep
    /// their own classification and retry advice.
    #[must_use]
    pub fn from_io(operation: impl Into<String>, source: &io::Error) -> Self {
        let (code, retryability, cause_code) =
            io_error_classification(source.kind());
        let operation = operation.into();
        let cause = ErrorCause::new(source.to_string())
            .with_code(format!("io.{cause_code}"));

        Self::new(code, format!("{operation} failed: {source}"), retryability)
            .with_context(ErrorContext::default().with_operation(operation))
            .with_cause(cause)
    }

    /// Returns the stable machine-readable error code.
    #[must_use]
    pub fn code(&self) -> ErrorCode {
        self.code
    }

    /// Returns the human-readable top-level message.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }

    /// Returns typed operation context.
    #[must_use]
    pub fn context(&self) -> &ErrorContext {
        self.context.as_ref()
    }

    /// Returns retry advice.
    #[must_use]
    pub fn retryability(&self) -> Retryability {
        self.retryability
    }

    /// Returns the underlying cause, if present.
    #[must_use]
    pub fn cause(&self) -> Option<&ErrorCause> {
        self.cause.as_deref()
    }
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}: {}", self.code, self.message)
    }
}

impl error::Error for Error {
    fn source(&self) -> Option<&(dyn error::Error + 'static)> {
        self.cause
            .as_ref()
            .map(|cause| cause as &(dyn error::Error + 'static))
    }
}

fn io_error_classification(
    kind: io::ErrorKind,
) -> (ErrorCode, Retryability, &'static str) {
    match kind {
        io::ErrorKind::NotFound => {
            (ErrorCode::NotFound, Retryability::Never, "not_found")
        }
        io::ErrorKind::PermissionDenied => (
            ErrorCode::PermissionDenied,
            Retryability::Never,
            "permission_denied",
        ),
        io::ErrorKind::ConnectionRefused => (
            ErrorCode::DependencyUnavailable,
            Retryability::AfterDelay,
            "connection_refused",
        ),
        io::ErrorKind::ConnectionReset => (
            ErrorCode::DependencyUnavailable,
            Retryability::AfterDelay,
            "connection_reset",
        ),
        io::ErrorKind::HostUnreachable => (
            ErrorCode::DependencyUnavailable,
            Retryability::AfterDelay,
            "host_unreachable",
        ),
        io::ErrorKind::NetworkUnreachable => (
            ErrorCode::DependencyUnavailable,
            Retryability::AfterDelay,
            "network_unreachable",
        ),
        io::ErrorKind::ConnectionAborted => (
            ErrorCode::DependencyUnavailable,
            Retryability::AfterDelay,
            "connection_aborted",
        ),
        io::ErrorKind::NotConnected => (
            ErrorCode::DependencyUnavailable,
            Retryability::AfterDelay,
            "not_connected",
        ),
        io::ErrorKind::AddrInUse => (
            ErrorCode::AlreadyExists,
            Retryability::Never,
            "address_in_use",
        ),
        io::ErrorKind::AddrNotAvailable => (
            ErrorCode::DependencyUnavailable,
            Retryability::AfterExternalChange,
            "address_unavailable",
        ),
        io::ErrorKind::NetworkDown => (
            ErrorCode::DependencyUnavailable,
            Retryability::AfterDelay,
            "network_down",
        ),
        io::ErrorKind::BrokenPipe => (
            ErrorCode::DependencyUnavailable,
            Retryability::AfterExternalChange,
            "broken_pipe",
        ),
        io::ErrorKind::AlreadyExists => (
            ErrorCode::AlreadyExists,
            Retryability::Never,
            "already_exists",
        ),
        io::ErrorKind::WouldBlock => {
            (ErrorCode::Io, Retryability::Immediate, "would_block")
        }
        io::ErrorKind::NotADirectory
        | io::ErrorKind::IsADirectory
        | io::ErrorKind::InvalidInput
        | io::ErrorKind::InvalidData
        | io::ErrorKind::NotSeekable
        | io::ErrorKind::FileTooLarge
        | io::ErrorKind::CrossesDevices
        | io::ErrorKind::InvalidFilename
        | io::ErrorKind::ArgumentListTooLong => (
            ErrorCode::InvalidRequest,
            Retryability::Never,
            invalid_input_cause(kind),
        ),
        io::ErrorKind::DirectoryNotEmpty => (
            ErrorCode::Conflict,
            Retryability::Never,
            "directory_not_empty",
        ),
        io::ErrorKind::ReadOnlyFilesystem => (
            ErrorCode::DependencyUnavailable,
            Retryability::AfterExternalChange,
            "read_only_filesystem",
        ),
        io::ErrorKind::StaleNetworkFileHandle => (
            ErrorCode::DependencyUnavailable,
            Retryability::AfterExternalChange,
            "stale_network_file_handle",
        ),
        io::ErrorKind::TimedOut => {
            (ErrorCode::Timeout, Retryability::AfterDelay, "timed_out")
        }
        io::ErrorKind::WriteZero => (
            ErrorCode::Io,
            Retryability::AfterExternalChange,
            "write_zero",
        ),
        io::ErrorKind::StorageFull => (
            ErrorCode::DependencyUnavailable,
            Retryability::AfterExternalChange,
            "storage_full",
        ),
        io::ErrorKind::QuotaExceeded => (
            ErrorCode::DependencyUnavailable,
            Retryability::AfterExternalChange,
            "quota_exceeded",
        ),
        io::ErrorKind::ResourceBusy => (
            ErrorCode::Conflict,
            Retryability::AfterDelay,
            "resource_busy",
        ),
        io::ErrorKind::ExecutableFileBusy => (
            ErrorCode::Conflict,
            Retryability::AfterExternalChange,
            "executable_file_busy",
        ),
        io::ErrorKind::Deadlock => {
            (ErrorCode::Conflict, Retryability::AfterDelay, "deadlock")
        }
        io::ErrorKind::TooManyLinks => (
            ErrorCode::DependencyUnavailable,
            Retryability::AfterExternalChange,
            "too_many_links",
        ),
        io::ErrorKind::Interrupted => {
            (ErrorCode::Io, Retryability::Immediate, "interrupted")
        }
        io::ErrorKind::Unsupported => (
            ErrorCode::UnsupportedCapability,
            Retryability::Never,
            "unsupported",
        ),
        io::ErrorKind::UnexpectedEof => (
            ErrorCode::Io,
            Retryability::AfterExternalChange,
            "unexpected_eof",
        ),
        io::ErrorKind::OutOfMemory => (
            ErrorCode::Io,
            Retryability::AfterExternalChange,
            "out_of_memory",
        ),
        io::ErrorKind::Other => {
            (ErrorCode::Io, Retryability::AfterExternalChange, "other")
        }
        _ => (ErrorCode::Io, Retryability::AfterExternalChange, "other"),
    }
}

fn invalid_input_cause(kind: io::ErrorKind) -> &'static str {
    match kind {
        io::ErrorKind::NotADirectory => "not_a_directory",
        io::ErrorKind::IsADirectory => "is_a_directory",
        io::ErrorKind::InvalidInput => "invalid_input",
        io::ErrorKind::InvalidData => "invalid_data",
        io::ErrorKind::NotSeekable => "not_seekable",
        io::ErrorKind::FileTooLarge => "file_too_large",
        io::ErrorKind::CrossesDevices => "crosses_devices",
        io::ErrorKind::InvalidFilename => "invalid_filename",
        io::ErrorKind::ArgumentListTooLong => "argument_list_too_long",
        _ => "other",
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Error, ErrorCause, ErrorCode, ErrorContext, Retryability,
        io_error_classification,
    };

    #[test]
    fn every_error_code_has_a_stable_wire_value() {
        let cases = [
            (ErrorCode::InvalidRequest, "invalid_request"),
            (ErrorCode::NotFound, "not_found"),
            (ErrorCode::AlreadyExists, "already_exists"),
            (ErrorCode::Conflict, "conflict"),
            (ErrorCode::PermissionDenied, "permission_denied"),
            (ErrorCode::UnsupportedCapability, "unsupported_capability"),
            (ErrorCode::DependencyUnavailable, "dependency_unavailable"),
            (ErrorCode::AuthenticationFailed, "authentication_failed"),
            (ErrorCode::Timeout, "timeout"),
            (ErrorCode::Cancelled, "cancelled"),
            (ErrorCode::Io, "io"),
            (ErrorCode::Protocol, "protocol"),
            (ErrorCode::StateCorrupt, "state_corrupt"),
            (ErrorCode::Internal, "internal"),
        ];

        for (code, wire_value) in cases {
            let encoded =
                serde_json::to_value(code).expect("serialize error code");
            let decoded: ErrorCode = serde_json::from_value(encoded.clone())
                .expect("deserialize error code");
            assert_eq!(encoded, wire_value);
            assert_eq!(decoded, code);
            assert_eq!(code.as_str(), wire_value);
        }
    }

    #[test]
    fn every_retryability_has_a_stable_wire_value() {
        let cases = [
            (Retryability::Never, "never"),
            (Retryability::Immediate, "immediate"),
            (Retryability::AfterDelay, "after_delay"),
            (Retryability::AfterExternalChange, "after_external_change"),
        ];

        for (retryability, wire_value) in cases {
            let encoded = serde_json::to_value(retryability)
                .expect("serialize retryability");
            let decoded: Retryability = serde_json::from_value(encoded.clone())
                .expect("deserialize retryability");
            assert_eq!(encoded, wire_value);
            assert_eq!(decoded, retryability);
        }
    }

    #[test]
    fn error_round_trips_with_context_and_cause() {
        let context = ErrorContext::default()
            .with_operation("replace resolver file")
            .with_interface("eth0")
            .with_profile("office")
            .with_resource_id("resolver-main")
            .with_transaction_id("txn-42")
            .with_job_id("job-7");
        let error = Error::new(
            ErrorCode::Conflict,
            "resolver file changed concurrently",
            Retryability::AfterExternalChange,
        )
        .with_context(context)
        .with_cause(
            ErrorCause::new("inode changed")
                .with_code("resolver.inode_changed"),
        );

        let json = serde_json::to_string(&error).expect("serialize error");
        let decoded: Error =
            serde_json::from_str(&json).expect("deserialize error");
        assert_eq!(decoded, error);

        let value: serde_json::Value =
            serde_json::from_str(&json).expect("parse error json");
        assert_eq!(value["code"], "conflict");
        assert_eq!(value["retryability"], "after_external_change");
        assert_eq!(value["context"]["job_id"], "job-7");
        assert_eq!(value["cause"]["code"], "resolver.inode_changed");
    }

    #[test]
    fn empty_optional_error_fields_are_omitted() {
        let error = Error::new(
            ErrorCode::Internal,
            "invariant failed",
            Retryability::Never,
        );
        let value = serde_json::to_value(error).expect("serialize error");

        assert!(value.get("context").is_none());
        assert!(value.get("cause").is_none());
    }

    #[test]
    fn io_errors_are_not_classified_as_internal() {
        let permission =
            std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        let error = Error::from_io("open state file", &permission);
        assert_eq!(error.code(), ErrorCode::PermissionDenied);
        assert_eq!(error.retryability(), Retryability::Never);
        assert_eq!(error.context().operation(), Some("open state file"));
        assert_eq!(
            error.cause().and_then(ErrorCause::code),
            Some("io.permission_denied")
        );
        assert_ne!(error.code(), ErrorCode::Internal);
    }

    #[test]
    fn timeout_io_errors_are_retryable_after_delay() {
        let timeout = std::io::Error::from(std::io::ErrorKind::TimedOut);
        let error = Error::from_io("wait for daemon", &timeout);

        assert_eq!(error.code(), ErrorCode::Timeout);
        assert_eq!(error.retryability(), Retryability::AfterDelay);
    }

    #[test]
    fn all_stable_io_kinds_have_stable_classifications() {
        let cases = [
            (
                std::io::ErrorKind::NotFound,
                ErrorCode::NotFound,
                Retryability::Never,
                "io.not_found",
            ),
            (
                std::io::ErrorKind::PermissionDenied,
                ErrorCode::PermissionDenied,
                Retryability::Never,
                "io.permission_denied",
            ),
            (
                std::io::ErrorKind::ConnectionRefused,
                ErrorCode::DependencyUnavailable,
                Retryability::AfterDelay,
                "io.connection_refused",
            ),
            (
                std::io::ErrorKind::ConnectionReset,
                ErrorCode::DependencyUnavailable,
                Retryability::AfterDelay,
                "io.connection_reset",
            ),
            (
                std::io::ErrorKind::HostUnreachable,
                ErrorCode::DependencyUnavailable,
                Retryability::AfterDelay,
                "io.host_unreachable",
            ),
            (
                std::io::ErrorKind::NetworkUnreachable,
                ErrorCode::DependencyUnavailable,
                Retryability::AfterDelay,
                "io.network_unreachable",
            ),
            (
                std::io::ErrorKind::ConnectionAborted,
                ErrorCode::DependencyUnavailable,
                Retryability::AfterDelay,
                "io.connection_aborted",
            ),
            (
                std::io::ErrorKind::NotConnected,
                ErrorCode::DependencyUnavailable,
                Retryability::AfterDelay,
                "io.not_connected",
            ),
            (
                std::io::ErrorKind::AddrInUse,
                ErrorCode::AlreadyExists,
                Retryability::Never,
                "io.address_in_use",
            ),
            (
                std::io::ErrorKind::AddrNotAvailable,
                ErrorCode::DependencyUnavailable,
                Retryability::AfterExternalChange,
                "io.address_unavailable",
            ),
            (
                std::io::ErrorKind::NetworkDown,
                ErrorCode::DependencyUnavailable,
                Retryability::AfterDelay,
                "io.network_down",
            ),
            (
                std::io::ErrorKind::BrokenPipe,
                ErrorCode::DependencyUnavailable,
                Retryability::AfterExternalChange,
                "io.broken_pipe",
            ),
            (
                std::io::ErrorKind::AlreadyExists,
                ErrorCode::AlreadyExists,
                Retryability::Never,
                "io.already_exists",
            ),
            (
                std::io::ErrorKind::WouldBlock,
                ErrorCode::Io,
                Retryability::Immediate,
                "io.would_block",
            ),
            (
                std::io::ErrorKind::NotADirectory,
                ErrorCode::InvalidRequest,
                Retryability::Never,
                "io.not_a_directory",
            ),
            (
                std::io::ErrorKind::IsADirectory,
                ErrorCode::InvalidRequest,
                Retryability::Never,
                "io.is_a_directory",
            ),
            (
                std::io::ErrorKind::DirectoryNotEmpty,
                ErrorCode::Conflict,
                Retryability::Never,
                "io.directory_not_empty",
            ),
            (
                std::io::ErrorKind::ReadOnlyFilesystem,
                ErrorCode::DependencyUnavailable,
                Retryability::AfterExternalChange,
                "io.read_only_filesystem",
            ),
            (
                std::io::ErrorKind::StaleNetworkFileHandle,
                ErrorCode::DependencyUnavailable,
                Retryability::AfterExternalChange,
                "io.stale_network_file_handle",
            ),
            (
                std::io::ErrorKind::InvalidInput,
                ErrorCode::InvalidRequest,
                Retryability::Never,
                "io.invalid_input",
            ),
            (
                std::io::ErrorKind::InvalidData,
                ErrorCode::InvalidRequest,
                Retryability::Never,
                "io.invalid_data",
            ),
            (
                std::io::ErrorKind::TimedOut,
                ErrorCode::Timeout,
                Retryability::AfterDelay,
                "io.timed_out",
            ),
            (
                std::io::ErrorKind::WriteZero,
                ErrorCode::Io,
                Retryability::AfterExternalChange,
                "io.write_zero",
            ),
            (
                std::io::ErrorKind::StorageFull,
                ErrorCode::DependencyUnavailable,
                Retryability::AfterExternalChange,
                "io.storage_full",
            ),
            (
                std::io::ErrorKind::NotSeekable,
                ErrorCode::InvalidRequest,
                Retryability::Never,
                "io.not_seekable",
            ),
            (
                std::io::ErrorKind::QuotaExceeded,
                ErrorCode::DependencyUnavailable,
                Retryability::AfterExternalChange,
                "io.quota_exceeded",
            ),
            (
                std::io::ErrorKind::FileTooLarge,
                ErrorCode::InvalidRequest,
                Retryability::Never,
                "io.file_too_large",
            ),
            (
                std::io::ErrorKind::ResourceBusy,
                ErrorCode::Conflict,
                Retryability::AfterDelay,
                "io.resource_busy",
            ),
            (
                std::io::ErrorKind::ExecutableFileBusy,
                ErrorCode::Conflict,
                Retryability::AfterExternalChange,
                "io.executable_file_busy",
            ),
            (
                std::io::ErrorKind::Deadlock,
                ErrorCode::Conflict,
                Retryability::AfterDelay,
                "io.deadlock",
            ),
            (
                std::io::ErrorKind::CrossesDevices,
                ErrorCode::InvalidRequest,
                Retryability::Never,
                "io.crosses_devices",
            ),
            (
                std::io::ErrorKind::TooManyLinks,
                ErrorCode::DependencyUnavailable,
                Retryability::AfterExternalChange,
                "io.too_many_links",
            ),
            (
                std::io::ErrorKind::InvalidFilename,
                ErrorCode::InvalidRequest,
                Retryability::Never,
                "io.invalid_filename",
            ),
            (
                std::io::ErrorKind::ArgumentListTooLong,
                ErrorCode::InvalidRequest,
                Retryability::Never,
                "io.argument_list_too_long",
            ),
            (
                std::io::ErrorKind::Interrupted,
                ErrorCode::Io,
                Retryability::Immediate,
                "io.interrupted",
            ),
            (
                std::io::ErrorKind::Unsupported,
                ErrorCode::UnsupportedCapability,
                Retryability::Never,
                "io.unsupported",
            ),
            (
                std::io::ErrorKind::UnexpectedEof,
                ErrorCode::Io,
                Retryability::AfterExternalChange,
                "io.unexpected_eof",
            ),
            (
                std::io::ErrorKind::OutOfMemory,
                ErrorCode::Io,
                Retryability::AfterExternalChange,
                "io.out_of_memory",
            ),
            (
                std::io::ErrorKind::Other,
                ErrorCode::Io,
                Retryability::AfterExternalChange,
                "io.other",
            ),
        ];

        for (kind, expected_code, expected_retryability, expected_cause) in
            cases
        {
            assert_eq!(
                io_error_classification(kind),
                (
                    expected_code,
                    expected_retryability,
                    expected_cause.trim_start_matches("io.")
                )
            );
            let source = std::io::Error::from(kind);
            let error = Error::from_io("perform operation", &source);

            assert_eq!(error.code(), expected_code);
            assert_eq!(error.retryability(), expected_retryability);
            assert_eq!(
                error.cause().and_then(ErrorCause::code),
                Some(expected_cause)
            );
        }
    }
}
