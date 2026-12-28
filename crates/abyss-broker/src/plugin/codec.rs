//! Length-prefixed JSON framing shared by Unix sockets and Windows Named Pipes.

use std::io;

use abyss_plugin_protocol::MAX_JSON_FRAME_BYTES;
use serde::Serialize;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};

const FRAME_HEADER_BYTES: usize = 4;

/// Error raised while reading or writing one plugin protocol frame.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum PluginFrameError {
    /// A declared or encoded payload exceeds the protocol limit.
    #[error("plugin frame payload length {length} exceeds maximum {maximum}")]
    PayloadTooLarge {
        /// Declared or encoded payload length.
        length: u32,
        /// Protocol maximum.
        maximum: u32,
    },
    /// The peer closed after sending only part of a frame.
    #[error("unexpected EOF while reading plugin frame {part}")]
    UnexpectedEof {
        /// Frame portion being read.
        part: &'static str,
    },
    /// A stream operation failed.
    #[error("{operation}: {source}")]
    Io {
        /// Operation that failed.
        operation: &'static str,
        /// Operating-system error.
        #[source]
        source: io::Error,
    },
    /// A broker payload could not be encoded.
    #[error("encode plugin JSON frame: {source}")]
    Json {
        /// JSON serialization error.
        #[source]
        source: serde_json::Error,
    },
}

/// Reads one complete JSON payload, returning `None` for clean frame-boundary EOF.
pub async fn read_payload<R>(reader: &mut R) -> Result<Option<Vec<u8>>, PluginFrameError>
where
    R: AsyncRead + Unpin,
{
    let Some(header) = read_header(reader).await? else {
        return Ok(None);
    };
    let payload_length = payload_length(header)?;
    let mut payload = vec![0_u8; payload_length];
    reader
        .read_exact(&mut payload)
        .await
        .map_err(|source| map_read_error("payload", source))?;
    Ok(Some(payload))
}

/// Validated frame that can be shared across all selected inspection sessions.
pub(super) struct EncodedFrame {
    header: [u8; FRAME_HEADER_BYTES],
    payload: Vec<u8>,
}

/// Stop before allocating an entire over-limit context. Escaped strings can
/// expand sixfold even before structured fields are included.
struct FrameBuffer {
    bytes: Vec<u8>,
    length: u32,
    maximum: u32,
}

impl io::Write for FrameBuffer {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.length = self
            .length
            .saturating_add(u32::try_from(bytes.len()).unwrap_or(u32::MAX));
        if self.length > self.maximum {
            return Err(io::ErrorKind::FileTooLarge.into());
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl EncodedFrame {
    pub(super) fn new<T: Serialize + ?Sized>(
        value: &T,
        maximum: u32,
    ) -> Result<Self, PluginFrameError> {
        let mut buffer = FrameBuffer {
            bytes: Vec::new(),
            length: 0,
            maximum,
        };
        serde_json::to_writer(&mut buffer, value).map_err(|source| {
            if source.io_error_kind() == Some(io::ErrorKind::FileTooLarge) {
                PluginFrameError::PayloadTooLarge {
                    length: buffer.length,
                    maximum,
                }
            } else {
                PluginFrameError::Json { source }
            }
        })?;
        Ok(Self {
            header: header_bytes(buffer.length),
            payload: buffer.bytes,
        })
    }

    pub(super) async fn write<W: AsyncWrite + Unpin>(
        &self,
        writer: &mut W,
    ) -> Result<(), PluginFrameError> {
        write_section(writer, &self.header, &self.payload).await
    }
}

/// Write a prevalidated section without copying a large body into a JSON string.
pub(super) async fn write_section<W: AsyncWrite + Unpin>(
    writer: &mut W,
    header: &[u8; FRAME_HEADER_BYTES],
    bytes: &[u8],
) -> Result<(), PluginFrameError> {
    writer
        .write_all(header)
        .await
        .map_err(|source| PluginFrameError::Io {
            operation: "write plugin frame header",
            source,
        })?;
    writer
        .write_all(bytes)
        .await
        .map_err(|source| PluginFrameError::Io {
            operation: "write plugin frame payload",
            source,
        })
}

/// Serializes and writes one protocol payload.
pub async fn write_json<W, T>(writer: &mut W, value: &T) -> Result<(), PluginFrameError>
where
    W: AsyncWrite + Send + Unpin,
    T: Serialize + Sync + ?Sized,
{
    EncodedFrame::new(value, MAX_JSON_FRAME_BYTES)?
        .write(writer)
        .await
}

async fn read_header<R>(
    reader: &mut R,
) -> Result<Option<[u8; FRAME_HEADER_BYTES]>, PluginFrameError>
where
    R: AsyncRead + Unpin,
{
    let mut header = [0_u8; FRAME_HEADER_BYTES];
    let read = reader
        .read(&mut header[..1])
        .await
        .map_err(|source| PluginFrameError::Io {
            operation: "read plugin frame header",
            source,
        })?;
    if read == 0 {
        return Ok(None);
    }
    reader
        .read_exact(&mut header[1..])
        .await
        .map_err(|source| map_read_error("header", source))?;
    Ok(Some(header))
}

#[expect(
    clippy::big_endian_bytes,
    reason = "the published plugin protocol defines a big-endian u32 length"
)]
fn payload_length(header: [u8; FRAME_HEADER_BYTES]) -> Result<usize, PluginFrameError> {
    let payload_length = u32::from_be_bytes(header);
    validate_payload_length(payload_length)?;
    usize::try_from(payload_length).map_err(|_error| PluginFrameError::PayloadTooLarge {
        length: payload_length,
        maximum: MAX_JSON_FRAME_BYTES,
    })
}

#[expect(
    clippy::big_endian_bytes,
    reason = "the published plugin protocol defines a big-endian u32 length"
)]
pub(super) const fn header_bytes(payload_length: u32) -> [u8; FRAME_HEADER_BYTES] {
    payload_length.to_be_bytes()
}

const fn validate_payload_length(payload_length: u32) -> Result<(), PluginFrameError> {
    if payload_length > MAX_JSON_FRAME_BYTES {
        return Err(PluginFrameError::PayloadTooLarge {
            length: payload_length,
            maximum: MAX_JSON_FRAME_BYTES,
        });
    }
    Ok(())
}

fn map_read_error(part: &'static str, source: io::Error) -> PluginFrameError {
    if source.kind() == io::ErrorKind::UnexpectedEof {
        return PluginFrameError::UnexpectedEof { part };
    }
    PluginFrameError::Io {
        operation: "read plugin frame",
        source,
    }
}

#[cfg(test)]
mod tests {
    use abyss_plugin_protocol::message::BrokerHello;
    use tokio::io::{AsyncWriteExt as _, duplex};

    use super::{PluginFrameError, header_bytes, read_payload, write_json};

    #[test]
    fn bounds_encoded_json_including_escapes_before_writing() {
        let value = "\0";
        assert_eq!(
            super::EncodedFrame::new(value, 8).unwrap().payload,
            br#""\u0000""#
        );
        assert!(matches!(
            super::EncodedFrame::new(value, 7),
            Err(PluginFrameError::PayloadTooLarge { maximum: 7, .. })
        ));
    }

    #[tokio::test]
    async fn round_trips_one_length_prefixed_json_payload() {
        let (mut writer, mut reader) = duplex(256);
        write_json(&mut writer, &BrokerHello::v1())
            .await
            .expect("frame should encode");

        let payload = read_payload(&mut reader)
            .await
            .expect("frame should decode")
            .expect("one frame should be present");
        let hello: BrokerHello =
            serde_json::from_slice(&payload).expect("payload should decode as BrokerHello");

        assert_eq!(hello.protocol_version.wire_value(), 1_u16);
    }

    #[tokio::test]
    async fn rejects_oversized_payload_before_allocating_it() {
        let (mut writer, mut reader) = duplex(16);
        writer
            .write_all(&header_bytes(
                abyss_plugin_protocol::MAX_JSON_FRAME_BYTES + 1,
            ))
            .await
            .expect("test header should write");

        let error = read_payload(&mut reader)
            .await
            .expect_err("oversized frame must fail");

        assert!(matches!(error, PluginFrameError::PayloadTooLarge { .. }));
    }
}
