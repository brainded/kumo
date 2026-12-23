use std::{fs::File, io::BufReader, sync::Arc, time::Duration};

use anyhow::{Context, Result};
use rustls::{ServerConfig, pki_types::ServerName};
use tokio::{io::AsyncWriteExt, net::TcpListener, sync::Semaphore, task::JoinSet, time::timeout};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;

use crate::config::{Config, Token};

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
    let _token = Token::load(&config.token_file)?;
    let acceptor = TlsAcceptor::from(Arc::new(tls_config(&config)?));
    let listener = TcpListener::bind(config.listen)
        .await
        .context("bind TLS listener")?;
    let connections = Arc::new(Semaphore::new(config.max_connections));
    let stop = CancellationToken::new();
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
                let (socket, _) = match accepted {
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
                let acceptor = acceptor.clone();
                let stop = stop.clone();
                tasks.spawn(async move {
                    let _permit = permit;
                    tokio::select! {
                        _ = stop.cancelled() => {}
                        Ok(Ok(mut tls)) = timeout(HANDSHAKE_TIMEOUT, acceptor.accept(socket)) => {
                            let _ = timeout(HANDSHAKE_TIMEOUT, tls.shutdown()).await;
                        }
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
