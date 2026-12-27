//! The script that `kumo connect` prints to point a computer's Kiri at Kumo.

use anyhow::{Result, ensure};
use serde_json::json;
use zeroize::Zeroizing;

use crate::{
    config::{Config, Token},
    session::user_label,
};

const SCRIPT: &str = include_str!("connect.sh");

pub fn script(config: &Config, token: &Token, user: Option<&str>) -> Result<Zeroizing<String>> {
    if let Some(user) = user {
        ensure!(
            user_label(user).is_some(),
            "--user is not a valid GitHub username"
        );
    }
    // Validation limits every value to characters that need no shell quoting.
    let server = match config.public_port {
        443 => config.edge_host.clone(),
        port => format!("{}:{port}", config.edge_host),
    };
    let secret = std::str::from_utf8(&token.0)?;
    let credential = Zeroizing::new(match user {
        Some(user) => format!("{user}:{secret}"),
        None => secret.to_owned(),
    });
    let sign_in = Zeroizing::new(serde_json::to_string_pretty(&json!({
        "server": server,
        "token": *credential,
        "login": user.unwrap_or("kumo"),
    }))?);
    Ok(Zeroizing::new(
        SCRIPT
            .replace("@SERVER@", &server)
            .replace("@CONFIG@", &sign_in),
    ))
}
