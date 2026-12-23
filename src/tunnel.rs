use std::{
    collections::{HashMap, VecDeque},
    io,
    net::IpAddr,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU32, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use kiri_share_proto::{INITIAL_WINDOW, MAX_CHUNK, Msg};
use tokio::{
    io::{
        AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf, ReadHalf,
        WriteHalf, duplex, split,
    },
    sync::{Notify, OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch},
    time::{Instant, sleep, sleep_until, timeout},
};
use tokio_util::sync::CancellationToken;

use crate::{metrics::Usage, protocol::invalid_frame};

const PIPE_CAPACITY: usize = MAX_CHUNK;
const OUTGOING_CAPACITY: usize = 64;
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);
/// Heartbeat nonces start at one, so a probe reply never counts as a heartbeat.
const PROBE_NONCE: u64 = 0;

pub struct Outbound {
    pub frame: Vec<u8>,
    pub written: oneshot::Sender<()>,
    pub data_bytes: usize,
}

pub struct Tunnel {
    streams: Mutex<HashMap<u32, Arc<Stream>>>,
    next_id: AtomicU32,
    outgoing: mpsc::Sender<Outbound>,
    capacity: Arc<Semaphore>,
    share_capacity: Arc<Semaphore>,
    idle: Duration,
    usage: Arc<Usage>,
    pong: Notify,
    pub stop: CancellationToken,
}

pub enum OpenError {
    Capacity,
    Unavailable,
}

impl Tunnel {
    pub fn new(
        capacity: Arc<Semaphore>,
        share_limit: usize,
        idle: Duration,
        usage: Arc<Usage>,
    ) -> (Arc<Self>, mpsc::Receiver<Outbound>) {
        let (outgoing, writer) = mpsc::channel(OUTGOING_CAPACITY);
        let tunnel = Arc::new(Self {
            streams: Mutex::new(HashMap::new()),
            next_id: AtomicU32::new(1),
            outgoing,
            capacity,
            share_capacity: Arc::new(Semaphore::new(share_limit)),
            idle,
            usage,
            pong: Notify::new(),
            stop: CancellationToken::new(),
        });
        (tunnel, writer)
    }

    pub async fn send(&self, msg: Msg<'_>) -> io::Result<()> {
        let mut frame = Vec::new();
        msg.encode(&mut frame);
        let (written, ack) = oneshot::channel();
        let data_bytes = if let Msg::Data { data, .. } = msg {
            data.len()
        } else {
            0
        };
        self.outgoing
            .send(Outbound {
                frame,
                written,
                data_bytes,
            })
            .await
            .map_err(|_| disconnected())?;
        ack.await.map_err(|_| disconnected())
    }

    /// Whether the publisher still answers. A connection that vanished without
    /// a FIN otherwise looks alive until the heartbeat expires.
    pub async fn responds(&self) -> bool {
        let pong = self.pong.notified();
        tokio::pin!(pong);
        pong.as_mut().enable();
        let reply = async {
            self.send(Msg::Ping(PROBE_NONCE)).await?;
            pong.await;
            Ok::<_, io::Error>(())
        };
        tokio::select! {
            _ = self.stop.cancelled() => false,
            result = timeout(PROBE_TIMEOUT, reply) => matches!(result, Ok(Ok(()))),
        }
    }

    pub fn pong_received(&self) {
        self.pong.notify_waiters();
    }

    pub fn open(
        self: &Arc<Self>,
        remote: IpAddr,
        visitor_done: CancellationToken,
    ) -> Result<StreamPipe, OpenError> {
        if self.stop.is_cancelled() {
            return Err(OpenError::Unavailable);
        }
        let acquire = |limit: &Arc<Semaphore>| {
            limit
                .clone()
                .try_acquire_owned()
                .map_err(|_| OpenError::Capacity)
        };
        let permits = [acquire(&self.share_capacity)?, acquire(&self.capacity)?];
        let id = self
            .next_id
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
            .map_err(|_| OpenError::Capacity)?;
        let stream = Arc::new(Stream::new(id));
        self.streams.lock().unwrap().insert(id, stream.clone());
        let registration = OpenStream {
            tunnel: self.clone(),
            id,
            _permits: permits,
        };
        let (http, pipe) = duplex(PIPE_CAPACITY);
        let http = StreamPipe {
            pipe: http,
            stream: stream.clone(),
        };
        tokio::spawn(registration.run(stream, pipe, remote, visitor_done));
        Ok(http)
    }

    pub fn record_sent(&self, bytes: usize) {
        if bytes != 0 {
            self.usage.record(bytes);
        }
    }

    pub fn receive(&self, msg: WireStream<'_>) -> io::Result<()> {
        let id = msg.id();
        if id == 0 || id >= self.next_id.load(Ordering::Relaxed) {
            return Err(invalid_frame());
        }
        let stream = self.streams.lock().unwrap().get(&id).cloned();
        let Some(stream) = stream else {
            // Data sent before the peer saw a Reset can still be in flight.
            return Ok(());
        };
        match msg {
            WireStream::Data(_, data) => {
                let mut state = stream.state.lock().unwrap();
                if data.is_empty()
                    || data.len() > MAX_CHUNK
                    || state.remote_closed
                    || data.len() > state.receive_credit as usize
                {
                    return Err(invalid_frame());
                }
                state.receive_credit -= data.len() as u32;
                state.incoming.extend(data);
                stream.incoming.notify_one();
                drop(state);
                self.usage.record(data.len());
            }
            WireStream::Window(_, credit) => {
                if credit == 0 {
                    return Err(invalid_frame());
                }
                let mut state = stream.state.lock().unwrap();
                state.send_credit = state
                    .send_credit
                    .checked_add(credit)
                    .filter(|value| *value <= INITIAL_WINDOW)
                    .ok_or_else(invalid_frame)?;
                stream.credit.notify_one();
            }
            WireStream::Close(_) => {
                stream.state.lock().unwrap().remote_closed = true;
                stream.incoming.notify_one();
            }
            WireStream::Reset(_) => stream.reset.cancel(),
        }
        Ok(())
    }
}

pub enum WireStream<'a> {
    Data(u32, &'a [u8]),
    Window(u32, u32),
    Close(u32),
    Reset(u32),
}

impl WireStream<'_> {
    fn id(&self) -> u32 {
        match *self {
            Self::Data(id, _) | Self::Window(id, _) | Self::Close(id) | Self::Reset(id) => id,
        }
    }
}

struct Flow {
    incoming: VecDeque<u8>,
    receive_credit: u32,
    send_credit: u32,
    remote_closed: bool,
}

struct Stream {
    id: u32,
    state: Mutex<Flow>,
    incoming: Notify,
    credit: Notify,
    reset: CancellationToken,
    /// The publisher's Close was relayed after all of its data.
    finished: AtomicBool,
}

/// The HTTP side of a stream. Only a publisher Close reads as EOF. Any other
/// ending is an error, so a truncated body never looks complete.
pub struct StreamPipe {
    pipe: DuplexStream,
    stream: Arc<Stream>,
}

impl AsyncRead for StreamPipe {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dest: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = dest.filled().len();
        let result = Pin::new(&mut self.pipe).poll_read(cx, dest);
        if matches!(result, Poll::Ready(Ok(())))
            && dest.filled().len() == before
            && dest.remaining() != 0
            && !self.stream.finished.load(Ordering::Acquire)
        {
            return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()));
        }
        result
    }
}

impl AsyncWrite for StreamPipe {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.pipe).poll_write(cx, bytes)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.pipe).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.pipe).poll_shutdown(cx)
    }
}

impl Stream {
    fn new(id: u32) -> Self {
        Self {
            id,
            state: Mutex::new(Flow {
                incoming: VecDeque::new(),
                receive_credit: INITIAL_WINDOW,
                send_credit: INITIAL_WINDOW,
                remote_closed: false,
            }),
            incoming: Notify::new(),
            credit: Notify::new(),
            reset: CancellationToken::new(),
            finished: AtomicBool::new(false),
        }
    }

    async fn send_to_kiri(
        &self,
        tunnel: &Tunnel,
        mut pipe: ReadHalf<DuplexStream>,
        activity: &watch::Sender<Instant>,
    ) -> io::Result<()> {
        let mut buffer = vec![0; MAX_CHUNK];
        loop {
            let n = pipe.read(&mut buffer).await?;
            if n == 0 {
                return tunnel.send(Msg::Close { stream: self.id }).await;
            }
            let mut offset = 0;
            while offset < n {
                let allowed = {
                    let mut state = self.state.lock().unwrap();
                    let allowed = (state.send_credit as usize).min(n - offset);
                    state.send_credit -= allowed as u32;
                    allowed
                };
                if allowed == 0 {
                    self.credit.notified().await;
                    continue;
                }
                let end = offset + allowed;
                tunnel
                    .send(Msg::Data {
                        stream: self.id,
                        data: &buffer[offset..end],
                    })
                    .await?;
                offset = end;
                activity.send_replace(Instant::now());
            }
        }
    }

    async fn send_to_http(
        &self,
        tunnel: &Tunnel,
        mut pipe: WriteHalf<DuplexStream>,
        activity: &watch::Sender<Instant>,
    ) -> io::Result<()> {
        let mut buffer = Vec::with_capacity(MAX_CHUNK);
        loop {
            let closed = {
                let mut state = self.state.lock().unwrap();
                let n = state.incoming.len().min(MAX_CHUNK);
                buffer.extend(state.incoming.drain(..n));
                state.remote_closed
            };
            if buffer.is_empty() {
                if closed {
                    self.finished.store(true, Ordering::Release);
                    return pipe.shutdown().await;
                }
                self.incoming.notified().await;
                continue;
            }
            pipe.write_all(&buffer).await?;
            let credit = buffer.len() as u32;
            self.state.lock().unwrap().receive_credit += credit;
            tunnel
                .send(Msg::Window {
                    stream: self.id,
                    credit,
                })
                .await?;
            activity.send_replace(Instant::now());
            buffer.clear();
        }
    }
}

struct OpenStream {
    tunnel: Arc<Tunnel>,
    id: u32,
    _permits: [OwnedSemaphorePermit; 2],
}

impl OpenStream {
    async fn run(
        self,
        stream: Arc<Stream>,
        pipe: DuplexStream,
        remote: IpAddr,
        visitor_done: CancellationToken,
    ) {
        let (activity, watch) = watch::channel(Instant::now());
        let tunnel = &self.tunnel;
        let exchange = async {
            tunnel
                .send(Msg::Open {
                    stream: self.id,
                    remote: &remote.to_string(),
                })
                .await?;
            let (reader, writer) = split(pipe);
            tokio::try_join!(
                stream.send_to_kiri(tunnel, reader, &activity),
                stream.send_to_http(tunnel, writer, &activity)
            )?;
            Ok::<_, io::Error>(())
        };
        let needs_reset = tokio::select! {
            _ = tunnel.stop.cancelled() => false,
            _ = stream.reset.cancelled() => false,
            _ = inactive(watch, tunnel.idle) => true,
            _ = async {
                visitor_done.cancelled().await;
                // Let the pipe relay ordinary EOF before discarding a stalled peer.
                sleep(Duration::from_millis(100)).await;
            } => true,
            result = exchange => result.is_err(),
        };
        if needs_reset && !tunnel.stop.is_cancelled() && !stream.reset.is_cancelled() {
            let _ = tunnel.send(Msg::Reset { stream: self.id }).await;
        }
    }
}

impl Drop for OpenStream {
    fn drop(&mut self) {
        self.tunnel.streams.lock().unwrap().remove(&self.id);
    }
}

async fn inactive(mut watch: watch::Receiver<Instant>, idle: Duration) {
    loop {
        let deadline = *watch.borrow_and_update() + idle;
        tokio::select! {
            _ = sleep_until(deadline) => {
                if Instant::now().duration_since(*watch.borrow()) >= idle {
                    return;
                }
            }
            result = watch.changed() => {
                if result.is_err() {
                    return;
                }
            }
        }
    }
}

fn disconnected() -> io::Error {
    io::Error::from(io::ErrorKind::BrokenPipe)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn outbound_eof_does_not_wait_for_data_credit() {
        let (tunnel, mut outgoing) = Tunnel::new(
            Arc::new(Semaphore::new(1)),
            1,
            Duration::from_secs(1),
            Arc::new(Usage::default()),
        );
        let stream = Stream::new(1);
        stream.state.lock().unwrap().send_credit = 0;
        let (mut endpoint, pipe) = duplex(PIPE_CAPACITY);
        endpoint.shutdown().await.unwrap();
        let (reader, _) = split(pipe);
        let (activity, _) = watch::channel(Instant::now());
        let result = tokio::time::timeout(Duration::from_secs(1), async {
            tokio::join!(stream.send_to_kiri(&tunnel, reader, &activity), async {
                let command = outgoing.recv().await.unwrap();
                assert_eq!(
                    kiri_share_proto::decode(&command.frame).unwrap(),
                    Msg::Close { stream: 1 }
                );
                command.written.send(()).unwrap();
            })
        })
        .await
        .unwrap();
        result.0.unwrap();
    }
}
