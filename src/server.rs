use std::{fs::File, io::BufReader, sync::Arc, time::Duration};

use anyhow::{Context, Result};
use rustls::{ServerConfig, pki_types::ServerName};
use tokio::{net::TcpListener, sync::Semaphore, task::JoinSet, time::timeout};
use tokio_rustls::LazyConfigAcceptor;
use tokio_util::sync::CancellationToken;

use crate::{
    config::{Config, Token, under_domain},
    http,
    session::{self, Publishers},
};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

fn tls_config(config: &Config) -> Result<ServerConfig> {
    let mut cert_file = BufReader::new(File::open(&config.cert_file).context("open TLS chain")?);
    let mut key_file = BufReader::new(File::open(&config.key_file).context("open TLS key")?);
    let certs = rustls_pemfile::certs(&mut cert_file)
        .collect::<std::io::Result<Vec<_>>>()
        .context("read TLS chain")?;
    let key = rustls_pemfile::private_key(&mut key_file)
        .context("read TLS key")?
        .context("missing TLS private key")?;

    let leaf = certs.first().context("missing TLS certificate")?;
    let cert = webpki::EndEntityCert::try_from(leaf).context("parse TLS certificate")?;
    for host in [
        config.edge_host.clone(),
        format!("kumo-check-a.{}", config.share_domain),
        format!("kumo-check-b.{}", config.share_domain),
    ] {
        let name = ServerName::try_from(host).context("invalid TLS DNS name")?;
        cert.verify_is_valid_for_subject_name(&name)
            .context("TLS certificate does not cover edge and visitor names")?;
    }

    let mut tls = ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_no_client_auth()
    .with_single_cert(certs, key)?;
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(tls)
}

pub async fn serve(config: Config) -> Result<()> {
    let token = Arc::new(Token::load(&config.token_file)?);
    let tls = tls_config(&config)?;
    let mut publisher_tls = tls.clone();
    publisher_tls.alpn_protocols = vec![kiri_share_proto::ALPN.to_vec()];
    let publisher_tls = Arc::new(publisher_tls);
    let http_tls = Arc::new(tls);
    let publishers = Arc::new(Publishers::new(config.max_sessions, config.max_streams));
    let listener = TcpListener::bind(config.listen)
        .await
        .context("bind TLS listener")?;
    let connections = Arc::new(Semaphore::new(config.max_connections));
    let stop = CancellationToken::new();
    let config = Arc::new(config);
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
                let Ok(permit) = connections.clone().try_acquire_owned() else {
                    continue;
                };
                let config = config.clone();
                let token = token.clone();
                let stop = stop.clone();
                let publishers = publishers.clone();
                let http_tls = http_tls.clone();
                let publisher_tls = publisher_tls.clone();
                tasks.spawn(async move {
                    let _permit = permit;
                    let _ = socket.set_nodelay(true);
                    let handshake = async {
                        let hello = LazyConfigAcceptor::new(rustls::server::Acceptor::default(), socket).await?;
                        let client = hello.client_hello();
                        let hostname = client.server_name().context("missing SNI")?.to_ascii_lowercase();
                        let edge = hostname == config.edge_host;
                        let publisher = edge && client.alpn().is_some_and(|mut ids| ids.any(|id| id == kiri_share_proto::ALPN));
                        let http = client.alpn().is_some_and(|mut ids| ids.any(|id| id == b"http/1.1"));
                        anyhow::ensure!(
                            publisher || (edge && http)
                                || (under_domain(&hostname, &config.share_domain)
                                    && (http || client.alpn().is_none())),
                            "unsupported TLS route"
                        );
                        let tls = hello.into_stream(if publisher { publisher_tls } else { http_tls }).await?;
                        anyhow::Ok((tls, hostname, edge, publisher))
                    };
                    let accepted = tokio::select! {
                        _ = stop.cancelled() => return,
                        accepted = timeout(HANDSHAKE_TIMEOUT, handshake) => accepted,
                    };
                    let Ok(Ok((tls, hostname, edge, publisher))) = accepted else {
                        tracing::debug!("TLS connection refused");
                        return;
                    };
                    if publisher {
                        if session::accept(tls, &config, &token, &publishers, &stop).await.is_err() {
                            tracing::debug!("publisher connection failed");
                        }
                    } else if http::serve(tls, http::RequestContext { hostname: &hostname, edge, public_port: config.public_port, remote: remote.ip(), token: &token, publishers: &publishers, stop: &stop }).await.is_err() {
                        tracing::debug!("HTTP connection failed");
                    }
                });
            }
        }
    };

    drop(listener);
    stop.cancel();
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
