use std::{
    collections::{HashMap, VecDeque},
    io,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use anyhow::{Result, ensure};
use kiri_share_proto::{self as proto, Msg, Welcome};
use subtle::ConstantTimeEq;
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
    metrics::{Refusal, Refusals, Usage},
    protocol::{FrameReader, invalid_frame, send, send_encoded},
    server::IpSlot,
    tunnel::{Outbound, Tunnel, WireStream},
};

const HELLO_TIMEOUT: Duration = Duration::from_secs(10);
/// An evicted or departing session may still be returning its permit.
const CAPACITY_WAIT: Duration = Duration::from_secs(1);
const HEARTBEAT: Duration = Duration::from_secs(30);
const HEARTBEAT_TIMEOUT: Duration = Duration::from_secs(90);

const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
const NONCE_CHARS: usize = 6;
const SUFFIX_CHARS: usize = 2 * NONCE_CHARS;
/// What a 63-character DNS label leaves for the name and user.
const PREFIX_CHARS: usize = 63 - 1 - SUFFIX_CHARS;
const NAME_CHARS: usize = 40;
/// The longest GitHub username.
const USER_CHARS: usize = 39;

struct Route {
    owner: u64,
    tunnel: Option<Arc<Tunnel>>,
}

pub struct Publishers {
    names: Mutex<HashMap<String, Route>>,
    next_owner: AtomicU64,
    limit: Semaphore,
    streams: Arc<Semaphore>,
    pub usage: Arc<Usage>,
    pub refusals: Refusals,
    max_sessions: usize,
    max_streams: usize,
    share_streams: usize,
}

impl Publishers {
    pub fn new(limit: usize, streams: usize, share_streams: usize) -> Self {
        Self {
            names: Mutex::new(HashMap::new()),
            next_owner: AtomicU64::new(0),
            limit: Semaphore::new(limit),
            streams: Arc::new(Semaphore::new(streams)),
            usage: Arc::new(Usage::default()),
            refusals: Refusals::default(),
            max_sessions: limit,
            max_streams: streams,
            share_streams,
        }
    }

    pub fn route(&self, hostname: &str) -> Option<Arc<Tunnel>> {
        self.names.lock().unwrap().get(hostname)?.tunnel.clone()
    }

    pub fn active_sessions(&self) -> usize {
        self.max_sessions - self.limit.available_permits()
    }

    pub fn active_streams(&self) -> usize {
        self.max_streams - self.streams.available_permits()
    }

    /// Reserve a hostname. A label Kumo issued earlier is returned to its
    /// publisher unless another live session holds it.
    async fn register(
        &self,
        name: &str,
        user: Option<&str>,
        domain: &str,
        token: &Token,
    ) -> Result<Registration<'_>> {
        let issued = issued_prefix(name, token).filter(|prefix| has_user(prefix, user));
        if issued.is_some() {
            let hostname = format!("{name}.{domain}");
            if let Some(registration) = self.claim(&hostname, None) {
                return Ok(registration);
            }
            if let Some(holder) = self.route(&hostname)
                && !holder.responds().await
            {
                holder.stop.cancel();
                if let Some(registration) = self.claim(&hostname, Some(&holder)) {
                    return Ok(registration);
                }
            }
        }
        let prefix = issued.map_or_else(|| name_prefix(name, user), str::to_owned);
        for _ in 0..16 {
            let mut random = [0; 4];
            getrandom::fill(&mut random).map_err(|_| anyhow::anyhow!("random source failed"))?;
            let suffix = label_suffix(token, &prefix, &encode(random));
            if let Some(registration) = self.claim(&format!("{prefix}-{suffix}.{domain}"), None) {
                return Ok(registration);
            }
        }
        anyhow::bail!("visitor hostname allocation failed")
    }

    /// Take a vacant hostname, or one still held by the `stale` tunnel.
    fn claim(&self, hostname: &str, stale: Option<&Arc<Tunnel>>) -> Option<Registration<'_>> {
        let mut names = self.names.lock().unwrap();
        if let Some(route) = names.get(hostname) {
            let holder = route.tunnel.as_ref()?;
            if !stale.is_some_and(|stale| Arc::ptr_eq(stale, holder)) {
                return None;
            }
        }
        let owner = self.next_owner.fetch_add(1, Ordering::Relaxed);
        let route = Route {
            owner,
            tunnel: None,
        };
        names.insert(hostname.to_owned(), route);
        Some(Registration {
            publishers: self,
            hostname: hostname.to_owned(),
            owner,
        })
    }
}

struct Registration<'a> {
    publishers: &'a Publishers,
    hostname: String,
    owner: u64,
}

impl Registration<'_> {
    fn publish(&self, tunnel: Arc<Tunnel>) {
        let mut names = self.publishers.names.lock().unwrap();
        // Unpublished routes are never taken over, so this replaces our own.
        let route = Route {
            owner: self.owner,
            tunnel: Some(tunnel),
        };
        names.insert(self.hostname.clone(), route);
    }
}

impl Drop for Registration<'_> {
    fn drop(&mut self) {
        let mut names = self.publishers.names.lock().unwrap();
        if names
            .get(&self.hostname)
            .is_some_and(|route| route.owner == self.owner)
        {
            names.remove(&self.hostname);
        }
    }
}

/// Encode the low 30 bits as six base32 characters.
fn encode(bytes: [u8; 4]) -> String {
    let value = u32::from_le_bytes(bytes);
    (0..NONCE_CHARS)
        .map(|i| ALPHABET[((value >> (5 * i)) & 31) as usize] as char)
        .collect()
}

/// A random nonce and its keyed tag. Both are unpredictable without the token,
/// and the tag identifies issued labels without stored state.
fn label_suffix(token: &Token, prefix: &str, nonce: &str) -> String {
    let tag = token.sign_label(prefix, nonce);
    format!("{nonce}{}", encode([tag[0], tag[1], tag[2], tag[3]]))
}

fn issued_prefix<'a>(name: &'a str, token: &Token) -> Option<&'a str> {
    let (prefix, suffix) = name.rsplit_once('-')?;
    if suffix.len() != SUFFIX_CHARS
        || !suffix.bytes().all(|byte| ALPHABET.contains(&byte))
        || prefix.is_empty()
        || prefix != slug(prefix, PREFIX_CHARS)
    {
        return None;
    }
    let expected = label_suffix(token, prefix, &suffix[..NONCE_CHARS]);
    bool::from(expected.as_bytes().ct_eq(suffix.as_bytes())).then_some(prefix)
}

/// Whether an issued prefix carries the publisher's current user.
fn has_user(prefix: &str, user: Option<&str>) -> bool {
    user.is_none_or(|user| {
        prefix
            .strip_suffix(user)
            .is_some_and(|name| name.ends_with('-'))
    })
}

/// Lowercase letters and digits, with a hyphen for each run of anything else.
fn slug(name: &str, max: usize) -> String {
    let mut slug = String::with_capacity(max);
    let mut separator = false;
    for byte in name.bytes() {
        if byte.is_ascii_alphanumeric() {
            if separator && !slug.is_empty() && slug.len() < max {
                slug.push('-');
            }
            if slug.len() == max {
                break;
            }
            slug.push(byte.to_ascii_lowercase() as char);
            separator = false;
        } else {
            separator = true;
        }
    }
    slug.truncate(slug.trim_end_matches('-').len());
    slug
}

/// `NAME` or `NAME-USER`. A long user shortens the name, never the reverse.
fn name_prefix(name: &str, user: Option<&str>) -> String {
    let max = user.map_or(NAME_CHARS, |user| {
        NAME_CHARS.min(PREFIX_CHARS - 1 - user.len())
    });
    let mut prefix = slug(name, max);
    if prefix.is_empty() {
        prefix.push_str("app");
    }
    if let Some(user) = user {
        prefix.push('-');
        prefix.push_str(user);
    }
    prefix
}

/// The part of a share label that names a GitHub user. Enterprise-managed
/// usernames contain an underscore, which becomes a hyphen.
pub fn user_label(user: &str) -> Option<String> {
    let valid = user.len() <= USER_CHARS
        && user
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b));
    Some(slug(user, USER_CHARS)).filter(|label| valid && !label.is_empty())
}

pub async fn accept(
    mut tls: TlsStream<TcpStream>,
    config: &Config,
    token: &Token,
    publishers: &Publishers,
    ip_slot: IpSlot,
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
    let user = if hello.protocol != proto::PROTOCOL {
        Err("unsupported protocol version")
    } else {
        match token.login(hello.token) {
            Some(Some(user)) => user_label(user)
                .map(Some)
                .ok_or("KUMO_USER is not a valid GitHub username"),
            Some(None) => Ok(None),
            None => Err("authentication failed"),
        }
    };
    let user = match user {
        Ok(user) => user,
        Err(reason) => {
            publishers.refusals.record(Refusal::Login);
            send(&mut tls, Msg::Refused(reason)).await?;
            let _ = timeout(Duration::from_secs(1), tls.shutdown()).await;
            tracing::debug!("publisher refused");
            return Ok(());
        }
    };
    // Publishers count against max_sessions from here on. Many can share an address.
    drop(ip_slot);
    // Reclaim a hostname first, since evicting its stale session frees a permit.
    let registration = tokio::select! {
        _ = stop.cancelled() => return Ok(()),
        result = publishers.register(hello.name, user.as_deref(), &config.share_domain, token) => result?,
    };
    let Ok(Ok(_permit)) = timeout(CAPACITY_WAIT, publishers.limit.acquire()).await else {
        publishers.refusals.record(Refusal::SessionLimit);
        return Ok(());
    };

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
            warning: true,
            domains: "",
            lanes: 0,
            lane_key: "",
            window: 0,
        }),
    )
    .await?;
    let (tunnel, outgoing) = Tunnel::new(
        publishers.streams.clone(),
        publishers.share_streams,
        Duration::from_secs(config.stream_idle_secs),
        publishers.usage.clone(),
    );
    let _cancel_streams = tunnel.stop.clone().drop_guard();
    registration.publish(tunnel.clone());
    tracing::info!("publisher connected");
    let result = run(tls, frames, &tunnel, outgoing, stop).await;
    match &result {
        Ok(()) => tracing::info!("publisher disconnected"),
        Err(err) => tracing::warn!(error = %err, "publisher disconnected"),
    }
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
        // A reconnecting publisher took over this session's hostname.
        _ = tunnel.stop.cancelled() => Ok(()),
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
            Ok(Msg::Pong(nonce)) => {
                heartbeat.lock().unwrap().accept(nonce);
                tunnel.pong_received();
            }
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
        assert_eq!(name_prefix(" - Foo::bar.42-", None), "foo-bar-42");
        assert_eq!(name_prefix("☁️", None), "app");
        assert_eq!(
            name_prefix(&format!("{}--x", "a".repeat(39)), None),
            "a".repeat(39)
        );
    }

    #[test]
    fn user_follows_the_name_within_one_label() {
        assert_eq!(name_prefix("Admin app", Some("ada")), "admin-app-ada");
        assert_eq!(name_prefix("", Some("ada")), "app-ada");
        for length in [1, 9, 10, 39] {
            let user = "u".repeat(length);
            let prefix = name_prefix(&"a".repeat(60), Some(&user));
            assert!(prefix.ends_with(&format!("a-{user}")));
            assert!(prefix.len() + 1 + SUFFIX_CHARS <= 63);
        }
    }

    #[test]
    fn github_usernames_become_label_parts() {
        assert_eq!(user_label("Ada-L").as_deref(), Some("ada-l"));
        assert_eq!(user_label("ada_corp").as_deref(), Some("ada-corp"));
        let long = "a".repeat(40);
        for user in ["", "-", "a.b", "a b", "adá", &long] {
            assert_eq!(user_label(user), None);
        }
    }

    #[tokio::test]
    async fn issued_labels_keep_their_user() {
        let token = Token([b'a'; 64]);
        let publishers = Publishers::new(4, 4, 4);
        let register = |name: String, user: &'static str| {
            let (publishers, token) = (&publishers, &token);
            async move {
                let issued = publishers.register(&name, Some(user), "s.test", token);
                issued.await.unwrap()
            }
        };
        // The longest name and user still fit a label that can be reclaimed.
        let user = "uuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuu";
        let first = register("a".repeat(60), user).await;
        let hostname = first.hostname.clone();
        let label = hostname.strip_suffix(".s.test").unwrap().to_owned();
        assert_eq!(label.len(), 63);
        // A live label yields a sibling that names the user once.
        let sibling = register(label.clone(), user).await;
        assert_eq!(sibling.hostname.matches(user).count(), 1);
        drop(first);
        // Another user gets a label of their own.
        assert!(
            register(label.clone(), "bob")
                .await
                .hostname
                .contains("-bob-")
        );
        assert_eq!(register(label, user).await.hostname, hostname);
    }

    #[tokio::test]
    async fn issued_labels_are_reclaimed_only_with_a_valid_tag() {
        let token = Token([b'a'; 64]);
        let publishers = Publishers::new(4, 4, 4);
        let register = |name: String| {
            let (publishers, token) = (&publishers, &token);
            async move {
                publishers
                    .register(&name, None, "s.test", token)
                    .await
                    .unwrap()
            }
        };
        let first = register("a-b".into()).await;
        let hostname = first.hostname.clone();
        let label = hostname.strip_suffix(".s.test").unwrap().to_owned();
        assert_eq!(issued_prefix(&label, &token), Some("a-b"));
        assert_eq!(issued_prefix(&label, &Token([b'b'; 64])), None);
        assert_eq!(issued_prefix("web-abcdefghijkl", &token), None);

        // An occupied label yields a sibling of the same length.
        let second = register(label.clone()).await;
        assert_ne!(second.hostname, hostname);
        assert!(second.hostname.starts_with("a-b-"));
        assert_eq!(second.hostname.len(), hostname.len());

        drop(first);
        assert_eq!(register(label).await.hostname, hostname);
    }
}
