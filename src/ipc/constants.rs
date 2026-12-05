// SPDX-License-Identifier: Apache-2.0

use zyri::ContractVersion;

/// Version of the wire protocol. It is independent of the model version.
pub const PROTOCOL_VERSION: u16 = 2;

/// Default control socket used by both binaries.
pub const DEFAULT_SOCKET_PATH: &str = "/run/zyri/zyri.sock";

/// Largest accepted or emitted frame body in bytes.
pub const MAX_FRAME_BYTES: usize = 1024 * 1024;

/// Time allowed for the version handshake.
pub const HANDSHAKE_TIMEOUT_MS: u64 = 2_000;

/// Poll interval used while enforcing an absolute frame deadline.
pub const FRAME_READ_POLL_INTERVAL_MS: u64 = 100;

/// Default deadline attached to an ordinary request.
pub const DEFAULT_REQUEST_DEADLINE_MS: u64 = 5_000;

/// Largest deadline a client may request.
pub const MAX_REQUEST_DEADLINE_MS: u64 = 30_000;

/// Bounded daemon job queue capacity.
pub const JOB_QUEUE_CAPACITY: usize = 32;

/// Bounded daemon event queue capacity.
pub const EVENT_QUEUE_CAPACITY: usize = 1024;

/// Text substituted for secret values that are not authorized for exposure.
pub const REDACTED_SECRET: &str = "[redacted]";

/// Returns the model contract used by this protocol version.
#[must_use]
pub const fn model_contract_version() -> ContractVersion {
    ContractVersion::CURRENT
}
