// SPDX-License-Identifier: Apache-2.0

use std::{
    io::{self, Read, Write},
    time::Instant,
};

use serde::{Serialize, de::DeserializeOwned};
use zyri::Error;

use crate::{constants::MAX_FRAME_BYTES, error::protocol_error};

/// Typed frame decoding and encoding failures.
#[derive(Debug)]
pub enum FrameError {
    Io(io::Error),
    ZeroLength,
    TooLarge { length: usize, maximum: usize },
    InvalidJson(serde_json::Error),
    TooLargeAfterEncoding { length: usize, maximum: usize },
}

impl FrameError {
    /// Maps framing failures to stable public errors.
    #[must_use]
    pub fn into_error(self, operation: impl Into<String>) -> Error {
        match self {
            Self::Io(error) => Error::from_io(operation, &error),
            Self::ZeroLength => protocol_error("frame length must not be zero"),
            Self::TooLarge { length, maximum } => protocol_error(format!(
                "frame length {length} exceeds maximum {maximum}"
            )),
            Self::InvalidJson(error) => {
                protocol_error(format!("invalid JSON frame: {error}"))
            }
            Self::TooLargeAfterEncoding { length, maximum } => {
                protocol_error(format!(
                    "encoded frame length {length} exceeds maximum {maximum}"
                ))
            }
        }
    }
}

impl std::fmt::Display for FrameError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => error.fmt(formatter),
            Self::ZeroLength => formatter.write_str("zero-length frame"),
            Self::TooLarge { length, maximum } => {
                write!(
                    formatter,
                    "frame length {length} exceeds maximum {maximum}"
                )
            }
            Self::InvalidJson(error) => {
                write!(formatter, "invalid JSON: {error}")
            }
            Self::TooLargeAfterEncoding { length, maximum } => write!(
                formatter,
                "encoded frame length {length} exceeds maximum {maximum}"
            ),
        }
    }
}

impl std::error::Error for FrameError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::InvalidJson(error) => Some(error),
            Self::ZeroLength
            | Self::TooLarge { .. }
            | Self::TooLargeAfterEncoding { .. } => None,
        }
    }
}

impl From<io::Error> for FrameError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

/// Reads one length-prefixed frame and decodes it directly into `T`.
pub fn read_frame<T, R>(reader: &mut R) -> Result<T, FrameError>
where
    T: DeserializeOwned,
    R: Read,
{
    let mut header = [0_u8; 4];
    reader.read_exact(&mut header)?;
    read_frame_body_until(reader, header, None, || false)
}

/// Reads one length-prefixed frame and enforces one absolute read deadline.
///
/// The caller must configure the underlying reader with a finite per-read
/// timeout so this function regains control to check the absolute deadline.
pub fn read_frame_with_deadline<T, R>(
    reader: &mut R,
    deadline: Instant,
) -> Result<T, FrameError>
where
    T: DeserializeOwned,
    R: Read,
{
    read_frame_with_deadline_and_cancel(reader, deadline, || false)
}

/// Reads one frame, enforcing an absolute deadline and cooperative
/// cancellation between every partial read.
pub fn read_frame_with_deadline_and_cancel<T, R, F>(
    reader: &mut R,
    deadline: Instant,
    cancelled: F,
) -> Result<T, FrameError>
where
    T: DeserializeOwned,
    R: Read,
    F: Fn() -> bool,
{
    let mut header = [0_u8; 4];
    read_exact_until(reader, &mut header, deadline, &cancelled)?;
    read_frame_body_until(reader, header, Some(deadline), &cancelled)
}

fn read_frame_body_until<T, R, F>(
    reader: &mut R,
    header: [u8; 4],
    deadline: Option<Instant>,
    cancelled: F,
) -> Result<T, FrameError>
where
    T: DeserializeOwned,
    R: Read,
    F: Fn() -> bool,
{
    let length = u32::from_be_bytes(header) as usize;
    if length == 0 {
        return Err(FrameError::ZeroLength);
    }
    if length > MAX_FRAME_BYTES {
        return Err(FrameError::TooLarge {
            length,
            maximum: MAX_FRAME_BYTES,
        });
    }

    let mut body = vec![0_u8; length];
    if let Some(deadline) = deadline {
        read_exact_until(reader, &mut body, deadline, cancelled)?;
    } else {
        reader.read_exact(&mut body)?;
    }
    serde_json::from_slice(&body).map_err(FrameError::InvalidJson)
}

fn read_exact_until<R, F>(
    reader: &mut R,
    buffer: &mut [u8],
    deadline: Instant,
    cancelled: F,
) -> Result<(), FrameError>
where
    R: Read,
    F: Fn() -> bool,
{
    let mut filled = 0;
    while filled < buffer.len() {
        if cancelled() {
            return Err(FrameError::Io(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "frame read cancelled",
            )));
        }
        if Instant::now() >= deadline {
            return Err(FrameError::Io(io::Error::new(
                io::ErrorKind::TimedOut,
                "absolute frame read deadline exceeded",
            )));
        }
        match reader.read(&mut buffer[filled..]) {
            Ok(0) => {
                return Err(FrameError::Io(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "frame ended before its declared length",
                )));
            }
            Ok(read) => filled += read,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::Interrupted
                        | io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                ) => {}
            Err(error) => return Err(FrameError::Io(error)),
        }
    }
    Ok(())
}

/// Encodes one typed value directly as a length-prefixed JSON frame.
pub fn write_frame<T, W>(writer: &mut W, value: &T) -> Result<(), FrameError>
where
    T: Serialize + ?Sized,
    W: Write,
{
    let (header, body) = encode_frame(value)?;
    writer.write_all(&header)?;
    writer.write_all(&body)?;
    writer.flush()?;
    Ok(())
}

/// Encodes one frame and enforces one absolute write deadline.
///
/// The caller must configure the underlying writer with a finite per-write
/// timeout so this function regains control to check the absolute deadline.
pub fn write_frame_with_deadline<T, W>(
    writer: &mut W,
    value: &T,
    deadline: Instant,
) -> Result<(), FrameError>
where
    T: Serialize + ?Sized,
    W: Write,
{
    let (header, body) = encode_frame(value)?;
    write_all_until(writer, &header, deadline, || false)?;
    write_all_until(writer, &body, deadline, || false)?;
    writer.flush()?;
    Ok(())
}

/// Encodes one frame, enforcing an absolute deadline and cooperative
/// cancellation on every partial write.
pub fn write_frame_with_deadline_and_cancel<T, W, F>(
    writer: &mut W,
    value: &T,
    deadline: Instant,
    cancelled: F,
) -> Result<(), FrameError>
where
    T: Serialize + ?Sized,
    W: Write,
    F: Fn() -> bool,
{
    let (header, body) = encode_frame(value)?;
    write_all_until(writer, &header, deadline, &cancelled)?;
    write_all_until(writer, &body, deadline, &cancelled)?;
    writer.flush()?;
    Ok(())
}

fn encode_frame<T>(value: &T) -> Result<([u8; 4], Vec<u8>), FrameError>
where
    T: Serialize + ?Sized,
{
    let body = serde_json::to_vec(value).map_err(FrameError::InvalidJson)?;
    if body.len() > MAX_FRAME_BYTES {
        return Err(FrameError::TooLargeAfterEncoding {
            length: body.len(),
            maximum: MAX_FRAME_BYTES,
        });
    }
    let length = u32::try_from(body.len()).map_err(|_| {
        FrameError::TooLargeAfterEncoding {
            length: body.len(),
            maximum: MAX_FRAME_BYTES,
        }
    })?;
    if length == 0 {
        return Err(FrameError::ZeroLength);
    }
    Ok((length.to_be_bytes(), body))
}

fn write_all_until<W, F>(
    writer: &mut W,
    buffer: &[u8],
    deadline: Instant,
    cancelled: F,
) -> Result<(), FrameError>
where
    W: Write,
    F: Fn() -> bool,
{
    let mut written = 0;
    while written < buffer.len() {
        if cancelled() {
            return Err(FrameError::Io(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "frame write cancelled",
            )));
        }
        if Instant::now() >= deadline {
            return Err(FrameError::Io(io::Error::new(
                io::ErrorKind::TimedOut,
                "absolute frame write deadline exceeded",
            )));
        }
        match writer.write(&buffer[written..]) {
            Ok(0) => {
                return Err(FrameError::Io(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "frame writer stopped making progress",
                )));
            }
            Ok(count) => written += count,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::Interrupted
                        | io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                ) => {}
            Err(error) => return Err(FrameError::Io(error)),
        }
    }
    Ok(())
}

/// Reads one typed frame from an asynchronous stream.
#[cfg(feature = "async")]
pub async fn read_frame_async<T, R>(reader: &mut R) -> Result<T, FrameError>
where
    T: DeserializeOwned,
    R: tokio::io::AsyncRead + Unpin,
{
    use tokio::io::AsyncReadExt;

    let mut header = [0_u8; 4];
    reader.read_exact(&mut header).await?;
    let length = u32::from_be_bytes(header) as usize;
    if length == 0 {
        return Err(FrameError::ZeroLength);
    }
    if length > MAX_FRAME_BYTES {
        return Err(FrameError::TooLarge {
            length,
            maximum: MAX_FRAME_BYTES,
        });
    }
    let mut body = vec![0_u8; length];
    reader.read_exact(&mut body).await?;
    serde_json::from_slice(&body).map_err(FrameError::InvalidJson)
}

/// Reads one typed frame with one absolute deadline.
#[cfg(feature = "async")]
pub async fn read_frame_async_with_deadline<T, R>(
    reader: &mut R,
    deadline: Instant,
) -> Result<T, FrameError>
where
    T: DeserializeOwned,
    R: tokio::io::AsyncRead + Unpin,
{
    tokio::time::timeout_at(
        tokio::time::Instant::from_std(deadline),
        read_frame_async(reader),
    )
    .await
    .map_err(|_| timeout_frame_error("frame read"))?
}

/// Writes one typed frame to an asynchronous stream.
#[cfg(feature = "async")]
pub async fn write_frame_async<T, W>(
    writer: &mut W,
    value: &T,
) -> Result<(), FrameError>
where
    T: Serialize + ?Sized,
    W: tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::AsyncWriteExt;

    let (header, body) = encode_frame(value)?;
    writer.write_all(&header).await?;
    writer.write_all(&body).await?;
    writer.flush().await?;
    Ok(())
}

/// Writes one typed frame with one absolute deadline.
#[cfg(feature = "async")]
pub async fn write_frame_async_with_deadline<T, W>(
    writer: &mut W,
    value: &T,
    deadline: Instant,
) -> Result<(), FrameError>
where
    T: Serialize + ?Sized,
    W: tokio::io::AsyncWrite + Unpin,
{
    tokio::time::timeout_at(
        tokio::time::Instant::from_std(deadline),
        write_frame_async(writer, value),
    )
    .await
    .map_err(|_| timeout_frame_error("frame write"))?
}

#[cfg(feature = "async")]
fn timeout_frame_error(operation: &str) -> FrameError {
    FrameError::Io(io::Error::new(
        io::ErrorKind::TimedOut,
        format!("absolute {operation} deadline exceeded"),
    ))
}
