use std::{
    future::Future,
    io,
    pin::Pin,
    task::{Context, Poll, ready},
    time::Duration,
};

use hyper::StatusCode;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    time::{Sleep, sleep, timeout},
};

pub const MAX_HEAD: usize = 32 * 1024;
const HEAD_TIMEOUT: Duration = Duration::from_secs(10);

pub async fn accept<I>(mut io: I, write_timeout: Duration) -> io::Result<Option<HttpIo<I>>>
where
    I: AsyncRead + AsyncWrite + Unpin,
{
    let result = timeout(HEAD_TIMEOUT, read_head(&mut io)).await;
    let status = match result {
        Ok(Ok(Ok(prefix))) => {
            return Ok(Some(HttpIo {
                io,
                prefix,
                offset: 0,
                write_timeout,
                stalled: None,
            }));
        }
        Ok(Ok(Err(status))) => status,
        Ok(Err(err)) => return Err(err),
        Err(_) => StatusCode::REQUEST_TIMEOUT,
    };
    let message = format!(
        "HTTP/1.1 {} {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        status.as_u16(),
        status.canonical_reason().unwrap()
    );
    let _ = timeout(Duration::from_secs(1), async {
        io.write_all(message.as_bytes()).await?;
        io.shutdown().await
    })
    .await;
    Ok(None)
}

async fn read_head(io: &mut (impl AsyncRead + Unpin)) -> io::Result<Result<Vec<u8>, StatusCode>> {
    let mut prefix = Vec::new();
    let mut buffer = [0; 4096];
    while prefix.len() < MAX_HEAD {
        let len = buffer.len().min(MAX_HEAD - prefix.len());
        let n = io.read(&mut buffer[..len]).await?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        let scan_start = prefix.len().saturating_sub(3);
        prefix.extend_from_slice(&buffer[..n]);
        if let Some(end) = prefix[scan_start..]
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
        {
            return Ok(check_head(&prefix[..scan_start + end + 4]).map(|()| prefix));
        }
    }
    Ok(Err(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE))
}

fn check_head(bytes: &[u8]) -> Result<(), StatusCode> {
    let mut headers = [httparse::EMPTY_HEADER; 100];
    let mut request = httparse::Request::new(&mut headers);
    let bad = StatusCode::BAD_REQUEST;
    let status = request.parse(bytes).map_err(|_| bad)?;
    if !status.is_complete() {
        return Err(bad);
    }
    let mut host = false;
    let mut length = false;
    let mut chunked = false;
    for header in request.headers {
        if header.name.eq_ignore_ascii_case("host") {
            if host {
                return Err(bad);
            }
            host = true;
        } else if header.name.eq_ignore_ascii_case("content-length") {
            let value = header.value;
            if length
                || value.is_empty()
                || !value.iter().all(u8::is_ascii_digit)
                || std::str::from_utf8(value)
                    .ok()
                    .and_then(|value| value.parse::<u64>().ok())
                    .is_none()
            {
                return Err(bad);
            }
            length = true;
        } else if header.name.eq_ignore_ascii_case("transfer-encoding") {
            if chunked
                || !header.value.eq_ignore_ascii_case(b"chunked")
                || request.version != Some(1)
            {
                return Err(bad);
            }
            chunked = true;
        }
    }
    if !host || (length && chunked) {
        return Err(bad);
    }
    Ok(())
}

/// Replay the validated head (and any bytes read alongside it) into Hyper.
/// Independently time out blocked TLS writes even if the HTTP body has ended.
pub struct HttpIo<I> {
    io: I,
    prefix: Vec<u8>,
    offset: usize,
    write_timeout: Duration,
    stalled: Option<Pin<Box<Sleep>>>,
}

impl<I: AsyncRead + Unpin> AsyncRead for HttpIo<I> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dest: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.offset < self.prefix.len() {
            let end = (self.offset + dest.remaining()).min(self.prefix.len());
            dest.put_slice(&self.prefix[self.offset..end]);
            self.offset = end;
            if end == self.prefix.len() {
                self.prefix = Vec::new();
                self.offset = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.io).poll_read(cx, dest)
    }
}

impl<I: AsyncWrite + Unpin> HttpIo<I> {
    fn poll_stall<T>(
        &mut self,
        cx: &mut Context<'_>,
        operation: impl FnOnce(Pin<&mut I>, &mut Context<'_>) -> Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        if let Poll::Ready(result) = operation(Pin::new(&mut self.io), cx) {
            self.stalled = None;
            return Poll::Ready(result);
        }
        let timer = self
            .stalled
            .get_or_insert_with(|| Box::pin(sleep(self.write_timeout)));
        ready!(timer.as_mut().poll(cx));
        Poll::Ready(Err(io::ErrorKind::TimedOut.into()))
    }
}

impl<I: AsyncWrite + Unpin> AsyncWrite for HttpIo<I> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.poll_stall(cx, |io, cx| io.poll_write(cx, bytes))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_stall(cx, AsyncWrite::poll_flush)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_stall(cx, AsyncWrite::poll_shutdown)
    }
}
