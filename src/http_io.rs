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

#[cfg(test)]
mod tests {
    use super::*;

    fn check(headers: &str) -> Result<(), StatusCode> {
        check_head(format!("POST / HTTP/1.1\r\n{headers}\r\n").as_bytes())
    }

    #[test]
    fn ambiguous_heads_are_rejected() {
        for headers in [
            "Host: a\r\n",
            "Host: a\r\nContent-Length: 5\r\n",
            "Host: a\r\nTransfer-Encoding: Chunked\r\n",
        ] {
            assert_eq!(check(headers), Ok(()), "{headers}");
        }
        for headers in [
            "",
            "Host: a\r\nhost: a\r\n",
            "Host: a\r\nContent-Length: 5\r\nContent-Length: 5\r\n",
            "Host: a\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n",
            "Host: a\r\nContent-Length:\r\n",
            "Host: a\r\nContent-Length: +5\r\n",
            "Host: a\r\nContent-Length: 5, 5\r\n",
            "Host: a\r\nContent-Length: 18446744073709551616\r\n",
            "Host: a\r\nTransfer-Encoding: gzip, chunked\r\n",
            "Host: a\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n",
            "Host: a\r\nContent-Length : 5\r\n",
            "Host: a\r\n folded: 1\r\n",
        ] {
            assert_eq!(check(headers), Err(StatusCode::BAD_REQUEST), "{headers}");
        }
        let old = b"POST / HTTP/1.0\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n";
        assert_eq!(check_head(old), Err(StatusCode::BAD_REQUEST));
    }

    #[test]
    fn header_count_is_limited() {
        assert_eq!(
            check(&format!("Host: a\r\n{}", "x: 1\r\n".repeat(99))),
            Ok(())
        );
        let excess = check(&format!("Host: a\r\n{}", "x: 1\r\n".repeat(100)));
        assert_eq!(excess, Err(StatusCode::BAD_REQUEST));
    }

    #[tokio::test]
    async fn head_is_read_up_to_its_limit() {
        let padded = |size: usize| {
            let start = "GET / HTTP/1.1\r\nHost: a\r\nx: ";
            format!("{start}{}\r\n\r\n", "a".repeat(size - start.len() - 4))
        };
        let largest = padded(MAX_HEAD);
        let read = read_head(&mut largest.as_bytes()).await.unwrap();
        assert_eq!(read.unwrap(), largest.as_bytes());
        let read = read_head(&mut padded(MAX_HEAD + 1).as_bytes()).await;
        assert_eq!(
            read.unwrap(),
            Err(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE)
        );
        let cut = read_head(&mut &b"GET / HTTP/1.1\r\n"[..]).await;
        assert_eq!(cut.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
    }

    #[tokio::test]
    async fn a_split_head_is_replayed_with_the_body_that_followed() {
        let (mut visitor, server) = tokio::io::duplex(1);
        let sent = b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\n\r\nbody";
        let writer = tokio::spawn(async move { visitor.write_all(sent).await });
        let accepted = accept(server, Duration::from_secs(1)).await.unwrap();
        let mut received = Vec::new();
        accepted.unwrap().read_to_end(&mut received).await.unwrap();
        writer.await.unwrap().unwrap();
        assert_eq!(received, sent);
    }
}
