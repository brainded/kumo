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

pub fn under_domain(host: &str, domain: &str) -> bool {
    host.strip_suffix(domain)
        .and_then(|prefix| prefix.strip_suffix('.'))
        .is_some_and(dns_label)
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
        let mut config = Self::parse(&raw, |key| env::var(key))?;
        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        config.cert_file = parent.join(&config.cert_file);
        config.key_file = parent.join(&config.key_file);
        config.token_file = parent.join(&config.token_file);
        Ok(config)
    }

    /// Read the TOML settings, replacing any that have a `KUMO_` variable.
    fn parse(raw: &str, var: impl Fn(&str) -> Result<String, env::VarError>) -> Result<Self> {
        // The full error would quote the file, which may hold a misplaced secret.
        let mut table: toml::Table = toml::from_str(raw).map_err(|err| {
            let line = err
                .span()
                .and_then(|span| raw.get(..span.start))
                .map_or(1, |before| before.matches('\n').count() + 1);
            anyhow::anyhow!("invalid TOML on line {line}: {}", err.message())
        })?;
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
            match var(&key) {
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
            anyhow::anyhow!("invalid configuration: {}", err.to_string().trim())
        })?;
        config.validate()?;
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
            self.share_domain.len() <= 189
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

    const MINIMAL: &str = r#"
edge_host = "Edge.example.net"
share_domain = "share.example.net"
cert_file = "cert.pem"
key_file = "key.pem"
token_file = "token"
"#;

    fn parse(raw: &str, vars: &[(&str, &str)]) -> Result<Config> {
        Config::parse(raw, |key| {
            vars.iter()
                .find(|(name, _)| *name == key)
                .map(|(_, value)| (*value).to_owned())
                .ok_or(env::VarError::NotPresent)
        })
    }

    fn error(raw: &str, vars: &[(&str, &str)]) -> String {
        format!("{:#}", parse(raw, vars).err().unwrap())
    }

    #[test]
    fn environment_overrides_the_file_before_defaults_are_derived() {
        let config = parse(MINIMAL, &[]).unwrap();
        assert_eq!(config.edge_host, "edge.example.net");
        assert_eq!(config.max_connections_per_ip, 256);
        assert_eq!(config.max_streams_per_share, 256);

        let raw = format!("{MINIMAL}max_connections = 64\n");
        let vars = [
            ("KUMO_MAX_CONNECTIONS", "80"),
            ("KUMO_LISTEN", "127.0.0.1:8443"),
        ];
        let config = parse(&raw, &vars).unwrap();
        assert_eq!(config.max_connections, 80);
        assert_eq!(config.max_connections_per_ip, 10);
        assert_eq!(config.listen.port(), 8443);
    }

    #[test]
    fn configuration_errors_name_the_setting() {
        for (key, value, setting) in [
            ("KUMO_MAX_SESSIONS", "-1", "max_sessions"),
            ("KUMO_MAX_SESSIONS", "0", "max_sessions"),
            ("KUMO_MAX_SESSIONS", "many", "KUMO_MAX_SESSIONS"),
            ("KUMO_PUBLIC_PORT", "65536", "public_port"),
            ("KUMO_LISTEN", "localhost", "listen"),
            ("KUMO_STREAM_IDLE_SECS", "0", "stream_idle_secs"),
            ("KUMO_EDGE_HOST", "a.share.example.net", "edge_host"),
        ] {
            let error = error(MINIMAL, &[(key, value)]);
            assert!(error.contains(setting), "{key}={value}: {error}");
        }
        assert!(error(&format!("{MINIMAL}max_conns = 1\n"), &[]).contains("max_conns"));
        let syntax = error(&format!("{MINIMAL}token = s3cret\n"), &[]);
        assert!(
            syntax.contains("line 7") && !syntax.contains("s3cret"),
            "{syntax}"
        );
    }

    #[test]
    fn route_domain_requires_one_dns_label() {
        assert!(under_domain("demo.share.example.net", "share.example.net"));
        for host in [
            "share.example.net",
            "notshare.example.net",
            "a.b.share.example.net",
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
