//! Bounded multipart requests. Validate every section before sending any bytes.
//! Share the original decoded capture until the last socket write.

use abyss_plugin_protocol::{
    MAX_STREAM_BODY_BYTES, MAX_STREAM_PROJECTION_BYTES, inspection::AgentRequestProjection,
};
use axum::body::Bytes;
use tokio::io::AsyncWrite;

use crate::plugin::codec::{EncodedFrame, PluginFrameError, header_bytes, write_section};

pub(super) struct RequestParts {
    body: Bytes,
    header: [u8; 4],
    projection: EncodedFrame,
}

impl RequestParts {
    pub(super) fn prepare(
        body: Bytes,
        projection: Option<&AgentRequestProjection>,
    ) -> Result<Self, PluginFrameError> {
        let length = u32::try_from(body.len()).unwrap_or(u32::MAX);
        if length > MAX_STREAM_BODY_BYTES {
            return Err(PluginFrameError::PayloadTooLarge {
                length,
                maximum: MAX_STREAM_BODY_BYTES,
            });
        }
        Ok(Self {
            body,
            header: header_bytes(length),
            projection: EncodedFrame::new(&projection, MAX_STREAM_PROJECTION_BYTES)?,
        })
    }

    pub(super) async fn write<W: AsyncWrite + Unpin>(
        &self,
        writer: &mut W,
    ) -> Result<(), PluginFrameError> {
        write_section(writer, &self.header, &self.body).await?;
        self.projection.write(writer).await
    }
}
