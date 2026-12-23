use std::{io, time::Duration};

use kiri_share_proto::{self as proto, Msg};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    time::timeout,
};

const WRITE_TIMEOUT: Duration = Duration::from_secs(10);

pub fn invalid_frame() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid publisher frame")
}

#[derive(Default)]
pub struct FrameReader {
    frame: Vec<u8>,
    filled: usize,
}

impl FrameReader {
    /// The read offset survives cancellation between reads.
    pub async fn read(&mut self, input: &mut (impl AsyncRead + Unpin)) -> io::Result<Msg<'_>> {
        if self.filled == self.frame.len() {
            self.frame.resize(4, 0);
            self.filled = 0;
        }
        while self.filled < self.frame.len() || self.frame.len() == 4 {
            let n = input.read(&mut self.frame[self.filled..]).await?;
            if n == 0 {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
            }
            self.filled += n;
            if self.frame.len() == 4 && self.filled == 4 {
                let header: &[u8; 4] = self.frame.as_slice().try_into().unwrap();
                if u32::from_le_bytes(*header) > (proto::MAX_FRAME - 4) as u32 {
                    return Err(invalid_frame());
                }
                let size = proto::frame_len(header).map_err(|_| invalid_frame())?;
                self.frame.resize(size, 0);
            }
        }
        let len = self.frame.len();
        let msg = proto::decode(&self.frame).map_err(|_| invalid_frame())?;
        let fixed_payload = match msg {
            Msg::Ping(_) | Msg::Pong(_) | Msg::Window { .. } => Some(8),
            Msg::Close { .. } | Msg::Reset { .. } => Some(4),
            _ => None,
        };
        if fixed_payload.is_some_and(|size| len != proto::HEADER + size) {
            return Err(invalid_frame());
        }
        Ok(msg)
    }
}

pub async fn send(output: &mut (impl AsyncWrite + Unpin), msg: Msg<'_>) -> io::Result<()> {
    let mut frame = Vec::new();
    msg.encode(&mut frame);
    send_encoded(output, &frame).await
}

pub async fn send_encoded(output: &mut (impl AsyncWrite + Unpin), frame: &[u8]) -> io::Result<()> {
    timeout(WRITE_TIMEOUT, async {
        output.write_all(frame).await?;
        output.flush().await
    })
    .await?
}
