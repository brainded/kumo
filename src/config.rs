use std::{
    env, fs,
    io::Read,
    net::SocketAddr,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use hmac::{Hmac, KeyInit, Mac};
use serde::Deserialize;
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default = "default_listen")]
    pub listen: SocketAddr,
    pub edge_host: String,
    pub share_domain: String,
    #[serde(default = "default_port")]
    pub public_port: u16,
    pub cert_file: PathBuf,
    pub key_file: PathBuf,
    pub token_file: PathBuf,
    /// An email address or HTTPS page for the "Report abuse" links.
    #[serde(default)]
    pub abuse_contact: Option<String>,
    #[serde(default = "default_connections")]
    pub max_connections: usize,
    /// Zero selects one eighth of max_connections.
    #[serde(default)]
    pub max_connections_per_ip: usize,
    #[serde(default = "default_sessions")]
    pub max_sessions: usize,
    #[serde(default = "default_streams")]
    pub max_streams: usize,
    /// Zero selects one quarter of max_streams.
    #[serde(default)]
    pub max_streams_per_share: usize,
    #[serde(default = "default_idle")]
    pub stream_idle_secs: u64,
}

fn default_listen() -> SocketAddr {
    ([0, 0, 0, 0], 443).into()
}
fn default_port() -> u16 {
    443
}
fn default_connections() -> usize {
    2048
}
fn default_sessions() -> usize {
    128
}
fn default_streams() -> usize {
    1024
}
fn default_idle() -> u64 {
    300
}

pub fn dns_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 63
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// Whether `host` is a share name, `LABEL.DOMAIN` or `LABEL.USER.DOMAIN`.
pub fn under_domain(host: &str, domain: &str) -> bool {
    host.strip_suffix(domain)
        .and_then(|prefix| prefix.strip_suffix('.'))
        .is_some_and(|prefix| match prefix.split_once('.') {
            Some((label, user)) => dns_label(label) && dns_label(user),
            None => dns_label(prefix),
        })
}

/// The DNS label for a GitHub username. Enterprise-managed usernames contain
/// an underscore, which hostnames cannot.
pub fn user_label(user: &str) -> Option<String> {
    let label = user.to_ascii_lowercase().replace('_', "-");
    (label.len() <= 39 && dns_label(&label)).then_some(label)
}

fn valid_contact(contact: &str) -> bool {
    if !contact.bytes().all(|b| b.is_ascii_graphic()) {
        return false;
    }
    if let Some(rest) = contact.strip_prefix("https://") {
        return !rest.is_empty();
    }
    contact.split_once('@').is_some_and(|(user, domain)| {
        !user.is_empty()
            && user
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b))
            && domain.split('.').all(dns_label)
    })
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let raw = String::from_utf8(read_file(path, 64 * 1024).context("read configuration")?)
            .map_err(|_| anyhow::anyhow!("configuration must be UTF-8"))?;
        let mut table: toml::Table =
            toml::from_str(&raw).map_err(|_| anyhow::anyhow!("invalid TOML configuration"))?;
        for field in [
            "listen",
            "edge_host",
            "share_domain",
            "public_port",
            "cert_file",
            "key_file",
            "token_file",
            "abuse_contact",
            "max_connections",
            "max_connections_per_ip",
            "max_sessions",
            "max_streams",
            "max_streams_per_share",
            "stream_idle_secs",
        ] {
            let key = format!("KUMO_{}", field.to_ascii_uppercase());
            match env::var(&key) {
                Ok(value) => {
                    let value = match field {
                        "public_port"
                        | "max_connections"
                        | "max_connections_per_ip"
                        | "max_sessions"
                        | "max_streams"
                        | "max_streams_per_share"
                        | "stream_idle_secs" => toml::Value::Integer(
                            value.parse().with_context(|| format!("invalid {key}"))?,
                        ),
                        _ => toml::Value::String(value),
                    };
                    table.insert(field.to_owned(), value);
                }
                Err(env::VarError::NotPresent) => {}
                Err(err) => return Err(err).with_context(|| format!("invalid {key}")),
            }
        }

        let mut config: Self = table.try_into().map_err(|err: toml::de::Error| {
            anyhow::anyhow!("invalid configuration field at {:?}", err.span())
        })?;
        config.validate()?;
        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        config.cert_file = parent.join(&config.cert_file);
        config.key_file = parent.join(&config.key_file);
        config.token_file = parent.join(&config.token_file);
        Ok(config)
    }

    fn validate(&mut self) -> Result<()> {
        self.edge_host.make_ascii_lowercase();
        self.share_domain.make_ascii_lowercase();
        for host in [&self.edge_host, &self.share_domain] {
            ensure!(
                host.len() <= 253
                    && host.contains('.')
                    && host.split('.').all(dns_label)
                    && host.parse::<std::net::IpAddr>().is_err(),
                "edge_host and share_domain must be DNS names"
            );
        }
        ensure!(
            self.share_domain.len() <= 199
                && self.edge_host != self.share_domain
                && !self.edge_host.ends_with(&format!(".{}", self.share_domain)),
            "edge_host must be outside a share_domain that leaves room for generated names"
        );
        if let Some(contact) = &self.abuse_contact {
            ensure!(
                valid_contact(contact),
                "abuse_contact must be an email address or an https:// URL"
            );
        }
        ensure!(self.public_port > 0, "public_port must be positive");
        if self.max_connections_per_ip == 0 {
            self.max_connections_per_ip = (self.max_connections / 8).max(1);
        }
        if self.max_streams_per_share == 0 {
            self.max_streams_per_share = (self.max_streams / 4).max(1);
        }
        for (name, limit) in [
            ("max_connections", self.max_connections),
            ("max_connections_per_ip", self.max_connections_per_ip),
            ("max_sessions", self.max_sessions),
            ("max_streams", self.max_streams),
            ("max_streams_per_share", self.max_streams_per_share),
        ] {
            ensure!(
                (1..=tokio::sync::Semaphore::MAX_PERMITS).contains(&limit),
                "{name} is outside the supported range"
            );
        }
        ensure!(
            (1..=86_400).contains(&self.stream_idle_secs),
            "stream_idle_secs must be between 1 and 86400"
        );
        Ok(())
    }
}

pub struct Token(pub(crate) [u8; 64]);

impl Token {
    pub fn load(path: &Path) -> Result<Self> {
        let raw = Zeroizing::new(read_file(path, 128).context("read token file")?);
        let raw = std::str::from_utf8(&raw).map_err(|_| anyhow::anyhow!("invalid token file"))?;
        let value = raw.trim();
        ensure!(
            value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit()),
            "token file must contain 64 hexadecimal digits"
        );
        Ok(Self(value.as_bytes().try_into()?))
    }

    fn matches(&self, value: &[u8]) -> bool {
        let Ok(value) = <&[u8; 64]>::try_from(value) else {
            return false;
        };
        bool::from(self.0.ct_eq(value))
    }

    /// Check a credential of the form `TOKEN` or `USER:TOKEN`, and return the
    /// user it names. The user is a claim: every publisher has the same token.
    pub fn login<'a>(&self, credential: &'a str) -> Option<Option<&'a str>> {
        let (user, token) = match credential.rsplit_once(':') {
            Some((user, token)) => (Some(user), token),
            None => (None, credential),
        };
        self.matches(token.as_bytes()).then_some(user)
    }

    /// Authenticate the issued share label made of `prefix` and `nonce`.
    pub fn sign_label(&self, prefix: &str, nonce: &str) -> [u8; 32] {
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.0).expect("HMAC accepts any key size");
        for part in ["kumo share label v1", prefix, nonce] {
            mac.update(part.as_bytes());
            mac.update(&[0]);
        }
        mac.finalize().into_bytes().into()
    }

    /// Derive the key that encrypts unlock cookies.
    pub fn unlock_key(&self) -> [u8; 32] {
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.0).expect("HMAC accepts any key size");
        mac.update(b"kumo unlock cookie v1\0");
        mac.finalize().into_bytes().into()
    }
}

impl Drop for Token {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

pub fn read_file(path: &Path, limit: u64) -> Result<Vec<u8>> {
    ensure!(fs::metadata(path)?.is_file(), "expected a regular file");
    let file = fs::File::open(path)?;
    let mut contents = Vec::new();
    file.take(limit + 1).read_to_end(&mut contents)?;
    ensure!(contents.len() as u64 <= limit, "file exceeds size limit");
    Ok(contents)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_domain_allows_a_label_and_a_user() {
        for host in ["demo.share.example.net", "demo.ada.share.example.net"] {
            assert!(under_domain(host, "share.example.net"));
        }
        for host in [
            "share.example.net",
            "notshare.example.net",
            "a.b.c.share.example.net",
            ".ada.share.example.net",
            "demo..share.example.net",
            "-demo.share.example.net",
            "demo.share.example.net.invalid",
        ] {
            assert!(!under_domain(host, "share.example.net"));
        }
    }

    #[test]
    fn abuse_contact_is_an_address_or_https_page() {
        for contact in [
            "abuse@example.net",
            "a.b+c@example.net",
            "https://example.net/r?a=1",
        ] {
            assert!(valid_contact(contact));
        }
        for contact in [
            "",
            "abuse",
            "@example.net",
            "a@b c",
            "https://",
            "http://example.net",
            "javascript:alert(1)",
            "a?cc=b@example.net",
        ] {
            assert!(!valid_contact(contact));
        }
    }

    #[test]
    fn github_usernames_become_dns_labels() {
        assert_eq!(user_label("Ada-L").as_deref(), Some("ada-l"));
        assert_eq!(user_label("ada_corp").as_deref(), Some("ada-corp"));
        let long = "a".repeat(40);
        for user in ["", "-ada", "ada-", "a.b", "a b", "adá", &long] {
            assert_eq!(user_label(user), None);
        }
    }

    #[test]
    fn login_separates_the_user_from_the_token() {
        let secret = "a".repeat(64);
        let token = Token([b'a'; 64]);
        assert_eq!(token.login(&secret), Some(None));
        assert_eq!(token.login(&format!("ada:{secret}")), Some(Some("ada")));
        assert_eq!(token.login(&format!(":{secret}")), Some(Some("")));
        for credential in ["", "ada", "ada:", "ada:wrong", &format!("{secret}:ada")] {
            assert_eq!(token.login(credential), None);
        }
    }

    #[test]
    fn token_match_is_exact() {
        let token = Token([b'a'; 64]);
        assert!(token.matches(&[b'a'; 64]));
        assert!(!token.matches(&[b'A'; 64]));
        assert!(!token.matches(&[b'a'; 63]));
    }
}
