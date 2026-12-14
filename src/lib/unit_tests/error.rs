// SPDX-License-Identifier: Apache-2.0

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
        (ErrorCode::TooManyConnection, "too_many_connection"),
        (ErrorCode::Busy, "busy"),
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
        let encoded = serde_json::to_value(code).expect("serialize error code");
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
        let encoded =
            serde_json::to_value(retryability).expect("serialize retryability");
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
        .with_task_id("task-7");
    let error = Error::new(
        ErrorCode::Conflict,
        "resolver file changed concurrently",
        Retryability::AfterExternalChange,
    )
    .with_context(context)
    .with_cause(
        ErrorCause::new("inode changed").with_code("resolver.inode_changed"),
    );

    let json = serde_json::to_string(&error).expect("serialize error");
    let decoded: Error =
        serde_json::from_str(&json).expect("deserialize error");
    assert_eq!(decoded, error);

    let value: serde_json::Value =
        serde_json::from_str(&json).expect("parse error json");
    assert_eq!(value["code"], "conflict");
    assert_eq!(value["retryability"], "after_external_change");
    assert_eq!(value["context"]["task_id"], "task-7");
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
    let permission = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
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

    for (kind, expected_code, expected_retryability, expected_cause) in cases {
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
