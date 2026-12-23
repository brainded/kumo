use std::{
    collections::{HashSet, VecDeque},
    io,
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::{Result, ensure};
use kiri_share_proto::{self as proto, Msg, Welcome};
use tokio::{
    io::{AsyncWriteExt, split},
    net::TcpStream,
    sync::Semaphore,
    time::{Instant, MissedTickBehavior, interval_at, timeout},
};
use tokio_rustls::server::TlsStream;
use tokio_util::sync::CancellationToken;

use crate::{
    config::{Config, Token},
    protocol::{FrameReader, invalid_frame, send},
};

const HELLO_TIMEOUT: Duration = Duration::from_secs(10);
const HEARTBEAT: Duration = Duration::from_secs(30);
const HEARTBEAT_TIMEOUT: Duration = Duration::from_secs(90);

pub struct Publishers {
    names: Mutex<HashSet<String>>,
    limit: Arc<Semaphore>,
}

impl Publishers {
    pub fn new(limit: usize) -> Self {
        Self {
            names: Mutex::new(HashSet::new()),
            limit: Arc::new(Semaphore::new(limit)),
        }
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
            if self.names.lock().unwrap().insert(hostname.clone()) {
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
    tracing::info!("publisher connected");
    let result = run(tls, frames, stop).await;
    tracing::info!("publisher disconnected");
    result
}

async fn run(
    tls: TlsStream<TcpStream>,
    mut frames: FrameReader,
    stop: &CancellationToken,
) -> Result<()> {
    let (mut reader, mut writer) = split(tls);
    let start = Instant::now();
    let mut tick = interval_at(start + HEARTBEAT, HEARTBEAT);
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut last_pong = start;
    let mut nonce = 0_u64;
    let mut outstanding = VecDeque::new();
    loop {
        tokio::select! {
            _ = stop.cancelled() => {
                let _ = send(&mut writer, Msg::Goodbye { reconnect: true, reason: "edge restarting" }).await;
                let _ = timeout(Duration::from_secs(1), writer.shutdown()).await;
                return Ok(());
            }
            _ = tick.tick() => {
                ensure!(last_pong.elapsed() < HEARTBEAT_TIMEOUT, "publisher heartbeat expired");
                nonce += 1;
                outstanding.push_back(nonce);
                send(&mut writer, Msg::Ping(nonce)).await?;
            }
            result = frames.read(&mut reader) => {
                match result {
                    Ok(Msg::Ping(nonce)) => send(&mut writer, Msg::Pong(nonce)).await?,
                    Ok(Msg::Pong(nonce)) => {
                        if let Some(pos) = outstanding.iter().position(|id| *id == nonce) {
                            outstanding.drain(..=pos);
                            last_pong = Instant::now();
                        }
                    }
                    Ok(_) => return Err(invalid_frame().into()),
                    Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
                    Err(err) => return Err(err.into()),
                }
                        }
        }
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
