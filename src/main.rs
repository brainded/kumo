#![forbid(unsafe_code)]

mod config;
mod connect;
mod http;
mod http_io;
mod metrics;
mod protocol;
mod server;
mod session;
mod tunnel;
mod visitor;

use std::{io::Write, path::PathBuf};

use anyhow::Result;
use clap::{Parser, Subcommand};
use tracing_subscriber::{Layer, filter::filter_fn, prelude::*};

#[derive(Parser)]
#[command(version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Start the TLS listener.
    Serve {
        #[arg(long, default_value = "kumo.toml")]
        config: PathBuf,
    },
    /// Print a shell script that points Kiri at this server. It contains the token.
    Connect {
        #[arg(long, default_value = "kumo.toml")]
        config: PathBuf,
        /// A GitHub username to put in this person's URLs.
        #[arg(long)]
        user: Option<String>,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let Cli { command } = Cli::parse();
    let format = tracing_subscriber::fmt::layer()
        .json()
        .with_writer(std::io::stderr)
        .with_filter(filter_fn(|event| {
            event.target() == "kumo" || event.target().starts_with("kumo::")
        }));
    let levels = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| "kumo=info".into());
    tracing_subscriber::registry()
        .with(levels)
        .with(format)
        .init();
    match command {
        Command::Serve { config } => server::serve(config::Config::load(&config)?).await,
        Command::Connect { config, user } => {
            let config = config::Config::load(&config)?;
            let token = config::Token::load(&config.token_file)?;
            let script = connect::script(&config, &token, user.as_deref())?;
            std::io::stdout().write_all(script.as_bytes())?;
            Ok(())
        }
    }
}

async fn shutdown_signal() -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut terminate = signal(SignalKind::terminate())?;
        tokio::select! {
            result = tokio::signal::ctrl_c() => result,
            _ = terminate.recv() => Ok(()),
        }
    }
    #[cfg(not(unix))]
    tokio::signal::ctrl_c().await
}

/// SIGHUP asks the server to reload its certificate.
struct ReloadSignal {
    #[cfg(unix)]
    hangup: tokio::signal::unix::Signal,
}

impl ReloadSignal {
    fn new() -> std::io::Result<Self> {
        Ok(Self {
            #[cfg(unix)]
            hangup: tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())?,
        })
    }

    async fn recv(&mut self) {
        #[cfg(unix)]
        if self.hangup.recv().await.is_some() {
            return;
        }
        std::future::pending().await
    }
}
