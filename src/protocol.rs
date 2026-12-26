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

#[cfg(test)]
mod tests {
    use super::*;

    fn encode(msg: Msg<'_>) -> Vec<u8> {
        let mut frame = Vec::new();
        msg.encode(&mut frame);
        frame
    }

    /// Replace the length prefix so that it matches the edited frame.
    fn relength(mut frame: Vec<u8>) -> Vec<u8> {
        let len = (frame.len() - 4) as u32;
        frame[..4].copy_from_slice(&len.to_le_bytes());
        frame
    }

    async fn error(bytes: &[u8]) -> io::ErrorKind {
        let mut input = bytes;
        FrameReader::default()
            .read(&mut input)
            .await
            .unwrap_err()
            .kind()
    }

    #[tokio::test]
    async fn frames_survive_cancelled_reads() {
        let data = Msg::Data {
            stream: 7,
            data: b"hello",
        };
        let bytes = [encode(Msg::Ping(1)), encode(data)].concat();
        let (mut publisher, mut edge) = tokio::io::duplex(64);
        let mut frames = FrameReader::default();
        let mut received = Vec::new();
        for byte in bytes {
            publisher.write_all(&[byte]).await.unwrap();
            // Each pending read is dropped, as `select!` does.
            let read = timeout(Duration::from_millis(1), frames.read(&mut edge));
            if let Ok(msg) = read.await {
                received.push(encode(msg.unwrap()));
            }
        }
        assert_eq!(received, [encode(Msg::Ping(1)), encode(data)]);
    }

    #[tokio::test]
    async fn malformed_frames_are_rejected() {
        let invalid = io::ErrorKind::InvalidData;
        let oversized = (proto::MAX_FRAME as u32 - 3).to_le_bytes();
        assert_eq!(error(&oversized).await, invalid);
        for length in [0u32, 1, u32::MAX] {
            assert_eq!(error(&length.to_le_bytes()).await, invalid);
        }
        for msg in [
            Msg::Ping(1),
            Msg::Close { stream: 1 },
            Msg::Window {
                stream: 1,
                credit: 1,
            },
        ] {
            let mut frame = encode(msg);
            frame.push(0);
            assert_eq!(error(&relength(frame.clone())).await, invalid);
            frame.truncate(frame.len() - 2);
            assert_eq!(error(&relength(frame)).await, invalid);
        }
        let ping = encode(Msg::Ping(1));
        for cut in [0, 3, 4, ping.len() - 1] {
            assert_eq!(error(&ping[..cut]).await, io::ErrorKind::UnexpectedEof);
        }
    }
}
