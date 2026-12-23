use std::{net::IpAddr, sync::Arc, time::Duration};

use anyhow::{Context, Result, ensure};
use rustls::{ServerConfig, pki_types::ServerName};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::Semaphore,
    task::JoinSet,
    time::timeout,
};
use tokio_rustls::{LazyConfigAcceptor, server::TlsStream};
use tokio_util::sync::CancellationToken;
use x509_cert::{Certificate, der::Decode};

use crate::{
    config::{Config, Token, read_file, under_domain},
    http,
    session::{self, Publishers},
};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

fn tls_config(config: &Config) -> Result<ServerConfig> {
    let cert_pem = read_file(&config.cert_file, 2 * 1024 * 1024).context("read TLS chain")?;
    let key_pem =
        zeroize::Zeroizing::new(read_file(&config.key_file, 128 * 1024).context("read TLS key")?);
    let certs = rustls_pemfile::certs(&mut cert_pem.as_slice())
        .collect::<std::io::Result<Vec<_>>>()
        .context("parse TLS chain")?;
    let key = rustls_pemfile::private_key(&mut key_pem.as_slice())
        .context("parse TLS key")?
        .context("missing TLS private key")?;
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
    http_tls: Arc<ServerConfig>,
    publisher_tls: Arc<ServerConfig>,
    publishers: Publishers,
    connections: Arc<Semaphore>,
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
            (self.publisher_tls.clone(), Route::Publisher)
        } else if edge && offered(b"http/1.1")
            || under_domain(&hostname, &self.config.share_domain)
                && (offered(b"http/1.1") || client.alpn().is_none())
        {
            (self.http_tls.clone(), Route::Http { hostname, edge })
        } else {
            anyhow::bail!("unsupported TLS route");
        };
        Ok((hello.into_stream(tls).await?, route))
    }

    async fn handle(&self, socket: TcpStream, remote: IpAddr) {
        let _ = socket.set_nodelay(true);
        let accepted = tokio::select! {
            _ = self.stop.cancelled() => return,
            accepted = timeout(HANDSHAKE_TIMEOUT, self.handshake(socket)) => accepted,
        };
        let Ok(Ok((tls, route))) = accepted else {
            tracing::debug!("TLS connection refused");
            return;
        };
        match route {
            Route::Publisher => {
                if session::accept(tls, &self.config, &self.token, &self.publishers, &self.stop)
                    .await
                    .is_err()
                {
                    tracing::debug!("publisher connection failed");
                }
            }
            Route::Http { hostname, edge } => {
                let context = http::RequestContext {
                    hostname: &hostname,
                    edge,
                    public_port: self.config.public_port,
                    remote,
                    token: &self.token,
                    publishers: &self.publishers,
                    stop: &self.stop,
                    active_connections: self.config.max_connections
                        - self.connections.available_permits(),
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
    let mut http_tls = tls_config(&config)?;
    let mut publisher_tls = http_tls.clone();
    http_tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    publisher_tls.alpn_protocols = vec![kiri_share_proto::ALPN.to_vec()];
    let listener = TcpListener::bind(config.listen)
        .await
        .context("bind TLS listener")?;
    let state = Arc::new(State {
        token,
        http_tls: Arc::new(http_tls),
        publisher_tls: Arc::new(publisher_tls),
        publishers: Publishers::new(config.max_sessions, config.max_streams),
        connections: Arc::new(Semaphore::new(config.max_connections)),
        stop: CancellationToken::new(),
        config,
    });
    let mut tasks = JoinSet::new();
    let shutdown = crate::shutdown_signal();
    tokio::pin!(shutdown);

    tracing::info!(listen = %listener.local_addr()?, "listening");
    let result = loop {
        tokio::select! {
            result = &mut shutdown => break result,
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
                let Ok(permit) = state.connections.clone().try_acquire_owned() else {
                    continue;
                };
                let state = state.clone();
                tasks.spawn(async move {
                    let _permit = permit;
                    state.handle(socket, remote.ip()).await;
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
    tracing::info!("shutdown complete");
    result.context("wait for shutdown signal")
}
