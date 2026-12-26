use std::{
    collections::HashMap,
    net::{IpAddr, Ipv6Addr},
    sync::{Arc, Mutex, RwLock},
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use rustls::{
    ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject},
};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::Semaphore,
    task::JoinSet,
    time::{Instant, MissedTickBehavior, interval_at, timeout},
};
use tokio_rustls::{LazyConfigAcceptor, server::TlsStream};
use tokio_util::sync::CancellationToken;
use x509_cert::{Certificate, der::Decode};

use crate::{
    config::{Config, Token, read_file, under_domain},
    http,
    metrics::Refusal,
    session::{self, Publishers},
};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);
/// Refusals are logged as one summary, so a flood cannot fill the log.
const REFUSAL_REPORT: Duration = Duration::from_secs(60);

struct TlsConfigs {
    http: Arc<ServerConfig>,
    publisher: Arc<ServerConfig>,
}

impl TlsConfigs {
    fn load(config: &Config) -> Result<Self> {
        let mut http = tls_config(config)?;
        let mut publisher = http.clone();
        http.alpn_protocols = vec![b"http/1.1".to_vec()];
        publisher.alpn_protocols = vec![kiri_share_proto::ALPN.to_vec()];
        Ok(Self {
            http: Arc::new(http),
            publisher: Arc::new(publisher),
        })
    }
}

/// Connections held by each remote address, excluding authenticated publishers.
struct IpLimits {
    active: Mutex<HashMap<IpAddr, usize>>,
    limit: usize,
}

pub struct IpSlot {
    limits: Arc<IpLimits>,
    address: IpAddr,
}

impl IpLimits {
    fn acquire(self: &Arc<Self>, remote: IpAddr) -> Option<IpSlot> {
        // One IPv6 host usually controls a whole /64.
        let address = match remote {
            IpAddr::V4(_) => remote,
            IpAddr::V6(ip) => Ipv6Addr::from_bits(ip.to_bits() & (u128::MAX << 64)).into(),
        };
        let mut active = self.active.lock().unwrap();
        let count = active.entry(address).or_default();
        if *count >= self.limit {
            return None;
        }
        *count += 1;
        Some(IpSlot {
            limits: self.clone(),
            address,
        })
    }
}

impl Drop for IpSlot {
    fn drop(&mut self) {
        let mut active = self.limits.active.lock().unwrap();
        if let Some(count) = active.get_mut(&self.address) {
            *count -= 1;
            if *count == 0 {
                active.remove(&self.address);
            }
        }
    }
}

fn tls_config(config: &Config) -> Result<ServerConfig> {
    let cert_pem = read_file(&config.cert_file, 2 * 1024 * 1024).context("read TLS chain")?;
    let key_pem =
        zeroize::Zeroizing::new(read_file(&config.key_file, 128 * 1024).context("read TLS key")?);
    let certs = CertificateDer::pem_slice_iter(&cert_pem)
        .collect::<std::result::Result<Vec<_>, _>>()
        .context("parse TLS chain")?;
    let key = PrivateKeyDer::from_pem_slice(&key_pem).context("parse TLS key")?;
    let leaf = certs.first().context("missing TLS certificate")?;
    let cert = webpki::EndEntityCert::try_from(leaf).context("parse TLS certificate")?;
    let name = ServerName::try_from(config.edge_host.clone()).context("invalid TLS DNS name")?;
    cert.verify_is_valid_for_subject_name(&name)
        .context("TLS certificate does not cover edge_host")?;
    let wildcard = format!("*.{}", config.share_domain);
    ensure!(
        cert.valid_dns_names()
            .any(|name| name.eq_ignore_ascii_case(&wildcard)),
        "TLS certificate is missing the share_domain wildcard"
    );
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?;
    for der in &certs {
        let cert = Certificate::from_der(der).context("parse certificate in TLS chain")?;
        let validity = cert.tbs_certificate.validity;
        ensure!(
            (validity.not_before.to_unix_duration()..=validity.not_after.to_unix_duration())
                .contains(&now),
            "certificate in TLS chain is outside its validity period"
        );
    }

    let mut tls = ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_no_client_auth()
    .with_single_cert(certs, key)?;
    // The two ALPN routes use distinct configurations and no ticket resumption.
    tls.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    tls.send_tls13_tickets = 0;
    Ok(tls)
}

struct State {
    config: Config,
    token: Token,
    tls: RwLock<TlsConfigs>,
    publishers: Publishers,
    connections: Arc<Semaphore>,
    /// Smaller than `connections`, so visitors leave room for publishers.
    http_connections: Semaphore,
    addresses: Arc<IpLimits>,
    stop: CancellationToken,
}

enum Route {
    Publisher,
    Http { hostname: String, edge: bool },
}

impl State {
    async fn handshake(&self, socket: TcpStream) -> Result<(TlsStream<TcpStream>, Route)> {
        let hello = LazyConfigAcceptor::new(rustls::server::Acceptor::default(), socket).await?;
        let client = hello.client_hello();
        let hostname = client
            .server_name()
            .context("missing SNI")?
            .to_ascii_lowercase();
        let edge = hostname == self.config.edge_host;
        let offered = |protocol: &[u8]| {
            client
                .alpn()
                .is_some_and(|mut ids| ids.any(|id| id == protocol))
        };
        let (tls, route) = if edge && offered(kiri_share_proto::ALPN) {
            (self.tls.read().unwrap().publisher.clone(), Route::Publisher)
        } else if (edge && offered(b"http/1.1"))
            || (under_domain(&hostname, &self.config.share_domain)
                && (offered(b"http/1.1") || client.alpn().is_none()))
        {
            (
                self.tls.read().unwrap().http.clone(),
                Route::Http { hostname, edge },
            )
        } else {
            anyhow::bail!("unsupported TLS route");
        };
        Ok((hello.into_stream(tls).await?, route))
    }

    /// Keep the current certificate if its replacement is unusable.
    fn reload_tls(&self) {
        match TlsConfigs::load(&self.config) {
            Ok(tls) => {
                *self.tls.write().unwrap() = tls;
                tracing::info!("TLS certificate reloaded");
            }
            Err(err) => tracing::error!(error = %format!("{err:#}"), "TLS reload failed"),
        }
    }

    async fn handle(&self, socket: TcpStream, remote: IpAddr, ip_slot: IpSlot) {
        let _ = socket.set_nodelay(true);
        let accepted = tokio::select! {
            _ = self.stop.cancelled() => return,
            accepted = timeout(HANDSHAKE_TIMEOUT, self.handshake(socket)) => accepted,
        };
        let Ok(Ok((tls, route))) = accepted else {
            self.publishers.refusals.record(Refusal::Tls);
            tracing::debug!("TLS connection refused");
            return;
        };
        match route {
            Route::Publisher => {
                let session = session::accept(
                    tls,
                    &self.config,
                    &self.token,
                    &self.publishers,
                    ip_slot,
                    &self.stop,
                );
                if session.await.is_err() {
                    tracing::debug!("publisher connection failed");
                }
            }
            Route::Http { hostname, edge } => {
                let _ip_slot = ip_slot;
                let Ok(_permit) = self.http_connections.try_acquire() else {
                    self.publishers.refusals.record(Refusal::HttpLimit);
                    tracing::debug!("HTTP connection capacity exhausted");
                    return;
                };
                let context = http::RequestContext {
                    hostname: &hostname,
                    edge,
                    public_port: self.config.public_port,
                    remote,
                    token: &self.token,
                    abuse_contact: self.config.abuse_contact.as_deref(),
                    publishers: &self.publishers,
                    stop: &self.stop,
                    connections: &self.connections,
                    max_connections: self.config.max_connections,
                    write_timeout: if edge {
                        HANDSHAKE_TIMEOUT
                    } else {
                        Duration::from_secs(self.config.stream_idle_secs)
                    },
                };
                if http::serve(tls, context).await.is_err() {
                    tracing::debug!("HTTP connection failed");
                }
            }
        }
    }
}

pub async fn serve(config: Config) -> Result<()> {
    let token = Token::load(&config.token_file)?;
    let tls = TlsConfigs::load(&config)?;
    #[cfg(unix)]
    for (setting, path) in [
        ("token_file", &config.token_file),
        ("key_file", &config.key_file),
    ] {
        use std::os::unix::fs::PermissionsExt;
        if std::fs::metadata(path)?.permissions().mode() & 0o004 != 0 {
            tracing::warn!(setting, "secret file is readable by every local user");
        }
    }
    let mut reload = crate::ReloadSignal::new().context("install reload signal")?;
    let publisher_reserve = config.max_sessions.min(config.max_connections / 4);
    let listener = TcpListener::bind(config.listen)
        .await
        .context("bind TLS listener")?;
    let state = Arc::new(State {
        token,
        tls: RwLock::new(tls),
        publishers: Publishers::new(
            config.max_sessions,
            config.max_streams,
            config.max_streams_per_share,
        ),
        connections: Arc::new(Semaphore::new(config.max_connections)),
        http_connections: Semaphore::new(config.max_connections - publisher_reserve),
        addresses: Arc::new(IpLimits {
            active: Mutex::default(),
            limit: config.max_connections_per_ip,
        }),
        stop: CancellationToken::new(),
        config,
    });
    let mut tasks = JoinSet::new();
    let shutdown = crate::shutdown_signal();
    tokio::pin!(shutdown);
    let mut report = interval_at(Instant::now() + REFUSAL_REPORT, REFUSAL_REPORT);
    report.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut reported = Default::default();
    let mut report_refusals = || {
        if let Some(counts) = state.publishers.refusals.since(&mut reported) {
            tracing::warn!(counts, "requests refused");
        }
    };

    tracing::info!(listen = %listener.local_addr()?, "listening");
    let result = loop {
        tokio::select! {
            result = &mut shutdown => break result,
            _ = reload.recv() => state.reload_tls(),
            _ = report.tick() => report_refusals(),
            Some(result) = tasks.join_next(), if !tasks.is_empty() => {
                if result.is_err() {
                    tracing::warn!("connection task failed");
                }
            }
            accepted = listener.accept() => {
                let (socket, remote) = match accepted {
                    Ok(accepted) => accepted,
                    Err(err) => {
                        tracing::warn!(kind = ?err.kind(), "accept failed");
                        tokio::select! {
                            result = &mut shutdown => break result,
                            _ = tokio::time::sleep(Duration::from_millis(100)) => {}
                        }
                        continue;
                    }
                };
                let remote = remote.ip().to_canonical();
                let Some(ip_slot) = state.addresses.acquire(remote) else {
                    state.publishers.refusals.record(Refusal::AddressLimit);
                    tracing::debug!("address connection limit reached");
                    continue;
                };
                let Ok(permit) = state.connections.clone().try_acquire_owned() else {
                    state.publishers.refusals.record(Refusal::ConnectionLimit);
                    tracing::debug!("connection limit reached");
                    continue;
                };
                let state = state.clone();
                tasks.spawn(async move {
                    let _permit = permit;
                    state.handle(socket, remote, ip_slot).await;
                });
            }
        }
    };

    drop(listener);
    state.stop.cancel();
    if timeout(SHUTDOWN_TIMEOUT, async {
        while tasks.join_next().await.is_some() {}
    })
    .await
    .is_err()
    {
        tasks.shutdown().await;
    }
    report_refusals();
    tracing::info!("shutdown complete");
    result.context("wait for shutdown signal")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_limit_groups_ipv6_networks_and_releases_slots() {
        let limits = Arc::new(IpLimits {
            active: Mutex::default(),
            limit: 1,
        });
        let acquire = |ip: &str| limits.acquire(ip.parse().unwrap());
        let held = acquire("2001:db8::1");
        assert!(held.is_some());
        assert!(acquire("2001:db8::2").is_none());
        assert!(acquire("2001:db8:0:1::1").is_some());
        assert!(acquire("192.0.2.1").is_some());
        drop(held);
        assert!(acquire("2001:db8::2").is_some());
        assert!(limits.active.lock().unwrap().is_empty());
    }
}
