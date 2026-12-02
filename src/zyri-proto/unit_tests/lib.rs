// SPDX-License-Identifier: Apache-2.0

use std::{
    io::{self, Cursor, Read, Write},
    thread,
    time::{Duration, Instant},
};

use super::{
    ClientHello, FrameError, MAX_FRAME_BYTES, Request, RequestId, SecretValue,
    read_frame, read_frame_with_deadline, read_frame_with_deadline_and_cancel,
    write_frame, write_frame_with_deadline,
    write_frame_with_deadline_and_cancel,
};

struct SlowByteReader {
    inner: Cursor<Vec<u8>>,
    delay: Duration,
}

impl Read for SlowByteReader {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        thread::sleep(self.delay);
        let length = buffer.len().min(1);
        self.inner.read(&mut buffer[..length])
    }
}

struct SlowByteWriter {
    delay: Duration,
}

impl Write for SlowByteWriter {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        thread::sleep(self.delay);
        Ok(buffer.len().min(1))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn typed_frame_round_trip() {
    let request = Request {
        request_id: RequestId::new(7),
        deadline_ms: 500,
        command: super::Command::Ping,
    };
    let mut bytes = Vec::new();
    write_frame(&mut bytes, &request).expect("encode");
    let decoded: Request = read_frame(&mut Cursor::new(bytes)).expect("decode");
    assert_eq!(decoded, request);
}

#[test]
fn apply_configuration_round_trips_without_generic_json() {
    let request = Request {
        request_id: RequestId::new(8),
        deadline_ms: 500,
        command: super::Command::Apply {
            configuration: "version: 1\ninterfaces: []\n".to_owned(),
            job_deadline_ms: 30_000,
        },
    };
    let mut bytes = Vec::new();
    write_frame(&mut bytes, &request).expect("encode");
    let decoded: Request = read_frame(&mut Cursor::new(bytes)).expect("decode");
    assert_eq!(decoded, request);
}

#[test]
fn zero_length_frame_is_rejected() {
    let result: Result<ClientHello, _> =
        read_frame(&mut Cursor::new([0_u8; 4]));
    assert!(matches!(result, Err(FrameError::ZeroLength)));
}

#[test]
fn oversized_frame_is_rejected_before_allocation() {
    let header = u32::try_from(MAX_FRAME_BYTES + 1)
        .expect("test frame size")
        .to_be_bytes();
    let result: Result<ClientHello, _> = read_frame(&mut Cursor::new(header));
    assert!(matches!(result, Err(FrameError::TooLarge { .. })));
}

#[test]
fn absolute_frame_deadline_rejects_slow_byte_drips() {
    let mut reader = SlowByteReader {
        inner: Cursor::new(128_u32.to_be_bytes().to_vec()),
        delay: Duration::from_millis(15),
    };
    let deadline = Instant::now() + Duration::from_millis(20);

    let result: Result<ClientHello, _> =
        read_frame_with_deadline(&mut reader, deadline);
    assert!(matches!(
        result,
        Err(FrameError::Io(error))
            if error.kind() == io::ErrorKind::TimedOut
    ));
}

#[test]
fn absolute_frame_deadline_rejects_slow_write_progress() {
    let mut writer = SlowByteWriter {
        delay: Duration::from_millis(15),
    };
    let deadline = Instant::now() + Duration::from_millis(20);

    let result = write_frame_with_deadline(
        &mut writer,
        &ClientHello::current(),
        deadline,
    );
    assert!(matches!(
        result,
        Err(FrameError::Io(error))
            if error.kind() == io::ErrorKind::TimedOut
    ));
}

#[test]
fn frame_write_cancellation_is_checked_before_progress() {
    let mut writer = SlowByteWriter {
        delay: Duration::from_millis(1),
    };
    let result = write_frame_with_deadline_and_cancel(
        &mut writer,
        &ClientHello::current(),
        Instant::now() + Duration::from_secs(1),
        || true,
    );
    assert!(matches!(
        result,
        Err(FrameError::Io(error))
            if error.kind() == io::ErrorKind::ConnectionAborted
    ));
}

#[test]
fn frame_read_cancellation_is_checked_before_progress() {
    let mut reader = SlowByteReader {
        inner: Cursor::new(128_u32.to_be_bytes().to_vec()),
        delay: Duration::from_millis(1),
    };
    let result = read_frame_with_deadline_and_cancel::<ClientHello, _, _>(
        &mut reader,
        Instant::now() + Duration::from_secs(1),
        || true,
    );
    assert!(matches!(
        result,
        Err(FrameError::Io(error))
            if error.kind() == io::ErrorKind::ConnectionAborted
    ));
}

#[test]
fn truncated_frame_is_reported() {
    let mut bytes = vec![0_u8, 0, 0, 10];
    bytes.extend_from_slice(b"short");
    let result: Result<ClientHello, _> = read_frame(&mut Cursor::new(bytes));
    assert!(matches!(result, Err(FrameError::Io(_))));
}

#[test]
fn secret_redaction_happens_during_serialization() {
    let redacted = SecretValue::redacted("top-secret");
    let json = serde_json::to_string(&redacted).expect("serialize");
    assert_eq!(json, "\"[redacted]\"");
    assert!(!json.contains("top-secret"));

    let revealed = SecretValue::revealed("root-only");
    let json = serde_json::to_string(&revealed).expect("serialize");
    assert_eq!(json, "\"root-only\"");
    assert!(!format!("{revealed:?}").contains("root-only"));
}
