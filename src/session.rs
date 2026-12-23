use std::{
    collections::{HashMap, VecDeque},
    io,
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::{Result, ensure};
use kiri_share_proto::{self as proto, Msg, Welcome};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt, split},
    net::TcpStream,
    sync::{Semaphore, mpsc},
    time::{Instant, MissedTickBehavior, interval_at, timeout},
};
use tokio_rustls::server::TlsStream;
use tokio_util::sync::CancellationToken;

use crate::{
    config::{Config, Token},
    metrics::Usage,
    protocol::{FrameReader, invalid_frame, send, send_encoded},
    tunnel::{Outbound, Tunnel, WireStream},
};

const HELLO_TIMEOUT: Duration = Duration::from_secs(10);
const HEARTBEAT: Duration = Duration::from_secs(30);
const HEARTBEAT_TIMEOUT: Duration = Duration::from_secs(90);

pub struct Publishers {
    names: Mutex<HashMap<String, Option<Arc<Tunnel>>>>,
    limit: Semaphore,
    streams: Arc<Semaphore>,
    pub usage: Arc<Usage>,
    max_sessions: usize,
    max_streams: usize,
}

impl Publishers {
    pub fn new(limit: usize, streams: usize) -> Self {
        Self {
            names: Mutex::new(HashMap::new()),
            limit: Semaphore::new(limit),
            streams: Arc::new(Semaphore::new(streams)),
            usage: Arc::new(Usage::default()),
            max_sessions: limit,
            max_streams: streams,
        }
    }

    pub fn route(&self, hostname: &str) -> Option<Arc<Tunnel>> {
        self.names.lock().unwrap().get(hostname).cloned().flatten()
    }

    pub fn active_sessions(&self) -> usize {
        self.max_sessions - self.limit.available_permits()
    }

    pub fn active_streams(&self) -> usize {
        self.max_streams - self.streams.available_permits()
    }

    fn register(&self, name: &str, domain: &str) -> Result<Registration<'_>> {
        let prefix = name_prefix(name);
        for _ in 0..16 {
            let mut random = [0; 8];
            getrandom::fill(&mut random).map_err(|_| anyhow::anyhow!("random source failed"))?;
            let value = u64::from_le_bytes(random);
            let alphabet = b"abcdefghijklmnopqrstuvwxyz234567";
            let suffix: String = (0..12)
                .map(|i| alphabet[((value >> (5 * i)) & 31) as usize] as char)
                .collect();
            let hostname = format!("{prefix}-{suffix}.{domain}");
            if let std::collections::hash_map::Entry::Vacant(entry) =
                self.names.lock().unwrap().entry(hostname.clone())
            {
                entry.insert(None);
                return Ok(Registration {
                    publishers: self,
                    hostname,
                });
            }
        }
        anyhow::bail!("visitor hostname allocation failed")
    }
}

struct Registration<'a> {
    publishers: &'a Publishers,
    hostname: String,
}

impl Registration<'_> {
    fn publish(&self, tunnel: Arc<Tunnel>) {
        let mut names = self.publishers.names.lock().unwrap();
        *names.get_mut(&self.hostname).unwrap() = Some(tunnel);
    }
}

impl Drop for Registration<'_> {
    fn drop(&mut self) {
        self.publishers.names.lock().unwrap().remove(&self.hostname);
    }
}

fn name_prefix(name: &str) -> String {
    let mut prefix = String::with_capacity(40);
    let mut separator = false;
    for byte in name.bytes() {
        if byte.is_ascii_alphanumeric() {
            if separator && !prefix.is_empty() && prefix.len() < 40 {
                prefix.push('-');
            }
            if prefix.len() == 40 {
                break;
            }
            prefix.push(byte.to_ascii_lowercase() as char);
            separator = false;
        } else {
            separator = true;
        }
    }
    prefix.truncate(prefix.trim_end_matches('-').len());
    if prefix.is_empty() {
        "app".into()
    } else {
        prefix
    }
}

pub async fn accept(
    mut tls: TlsStream<TcpStream>,
    config: &Config,
    token: &Token,
    publishers: &Publishers,
    stop: &CancellationToken,
) -> Result<()> {
    let mut frames = FrameReader::default();
    let msg = tokio::select! {
        _ = stop.cancelled() => return Ok(()),
        result = timeout(HELLO_TIMEOUT, frames.read(&mut tls)) => result??,
    };
    let Msg::Hello(hello) = msg else {
        return Err(invalid_frame().into());
    };
    let refusal = if hello.protocol != proto::PROTOCOL {
        Some("unsupported protocol version")
    } else if !token.matches(hello.token.as_bytes()) {
        Some("authentication failed")
    } else {
        None
    };
    if let Some(reason) = refusal {
        send(&mut tls, Msg::Refused(reason)).await?;
        let _ = timeout(Duration::from_secs(1), tls.shutdown()).await;
        tracing::debug!("publisher refused");
        return Ok(());
    }
    let Ok(_permit) = publishers.limit.try_acquire() else {
        return Ok(());
    };

    let registration = publishers.register(hello.name, &config.share_domain)?;
    let mut url = format!("https://{}", registration.hostname);
    if config.public_port != 443 {
        url.push_str(&format!(":{}", config.public_port));
    }
    send(
        &mut tls,
        Msg::Welcome(Welcome {
            url: &url,
            rate: 0,
            remaining: u64::MAX,
            warning: false,
            domains: "",
            lanes: 0,
            lane_key: "",
            window: 0,
        }),
    )
    .await?;
    let (tunnel, outgoing) = Tunnel::new(
        publishers.streams.clone(),
        Duration::from_secs(config.stream_idle_secs),
        publishers.usage.clone(),
    );
    let _cancel_streams = tunnel.stop.clone().drop_guard();
    registration.publish(tunnel.clone());
    tracing::info!("publisher connected");
    let result = run(tls, frames, &tunnel, outgoing, stop).await;
    tracing::info!("publisher disconnected");
    result
}

async fn run(
    tls: TlsStream<TcpStream>,
    frames: FrameReader,
    tunnel: &Tunnel,
    outgoing: mpsc::Receiver<Outbound>,
    stop: &CancellationToken,
) -> Result<()> {
    let (reader, writer) = split(tls);
    let heartbeat = Mutex::new(Heartbeat::new());
    tokio::select! {
        result = write_frames(writer, outgoing, tunnel, stop) => result,
        result = read_frames(reader, frames, tunnel, &heartbeat) => result,
        result = ping(tunnel, &heartbeat) => result,
    }
}

async fn write_frames(
    mut writer: impl AsyncWrite + Unpin,
    mut outgoing: mpsc::Receiver<Outbound>,
    tunnel: &Tunnel,
    stop: &CancellationToken,
) -> Result<()> {
    loop {
        let command = tokio::select! {
            biased;
            _ = stop.cancelled() => {
                let _ = send(&mut writer, Msg::Goodbye { reconnect: true, reason: "edge restarting" }).await;
                let _ = timeout(Duration::from_secs(1), writer.shutdown()).await;
                return Ok(());
            }
            command = outgoing.recv() => command,
        };
        let Some(command) = command else {
            return Ok(());
        };
        send_encoded(&mut writer, &command.frame).await?;
        tunnel.record_sent(command.data_bytes);
        let _ = command.written.send(());
    }
}

async fn read_frames(
    mut reader: impl AsyncRead + Unpin,
    mut frames: FrameReader,
    tunnel: &Tunnel,
    heartbeat: &Mutex<Heartbeat>,
) -> Result<()> {
    loop {
        match frames.read(&mut reader).await {
            Ok(Msg::Ping(nonce)) => tunnel.send(Msg::Pong(nonce)).await?,
            Ok(Msg::Pong(nonce)) => heartbeat.lock().unwrap().accept(nonce),
            Ok(Msg::Data { stream, data }) => tunnel.receive(WireStream::Data(stream, data))?,
            Ok(Msg::Window { stream, credit }) => {
                tunnel.receive(WireStream::Window(stream, credit))?
            }
            Ok(Msg::Close { stream }) => tunnel.receive(WireStream::Close(stream))?,
            Ok(Msg::Reset { stream }) => tunnel.receive(WireStream::Reset(stream))?,
            Ok(_) => return Err(invalid_frame().into()),
            Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(err) => return Err(err.into()),
        }
    }
}

struct Heartbeat {
    last_pong: Instant,
    nonce: u64,
    outstanding: VecDeque<u64>,
}

impl Heartbeat {
    fn new() -> Self {
        Self {
            last_pong: Instant::now(),
            nonce: 0,
            outstanding: VecDeque::new(),
        }
    }

    fn next(&mut self) -> Result<u64> {
        ensure!(
            self.last_pong.elapsed() < HEARTBEAT_TIMEOUT,
            "publisher heartbeat expired"
        );
        self.nonce += 1;
        self.outstanding.push_back(self.nonce);
        Ok(self.nonce)
    }

    fn accept(&mut self, nonce: u64) {
        if let Some(pos) = self.outstanding.iter().position(|id| *id == nonce) {
            self.outstanding.drain(..=pos);
            self.last_pong = Instant::now();
        }
    }
}

async fn ping(tunnel: &Tunnel, heartbeat: &Mutex<Heartbeat>) -> Result<()> {
    let mut tick = interval_at(Instant::now() + HEARTBEAT, HEARTBEAT);
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        let nonce = heartbeat.lock().unwrap().next()?;
        tunnel.send(Msg::Ping(nonce)).await?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn name_hint_is_a_bounded_dns_prefix() {
        assert_eq!(name_prefix(" - Foo::bar.42-"), "foo-bar-42");
        assert_eq!(name_prefix("☁️"), "app");
        assert_eq!(
            name_prefix(&format!("{}--x", "a".repeat(39))),
            "a".repeat(39)
        );
    }
}
