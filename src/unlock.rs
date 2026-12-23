//! A password page for shares published with `kiri share --auth`.
//!
//! Kiri checks every password. Kumo turns Kiri's Basic challenge into a page,
//! keeps the visitor's answer in an encrypted cookie, and presents it to Kiri on
//! later requests. It stores nothing about visitors or shares.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::aead::{AES_256_GCM, Aad, Nonce, RandomizedNonceKey};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use http_body_util::{BodyExt, Limited};
use hyper::{
    HeaderMap, Method, Request, Response, StatusCode,
    body::Incoming,
    header::{
        ACCEPT, AUTHORIZATION, CACHE_CONTROL, CONTENT_SECURITY_POLICY, COOKIE, HeaderValue,
        LOCATION, REFERRER_POLICY, SET_COOKIE, WWW_AUTHENTICATE, X_CONTENT_TYPE_OPTIONS,
    },
};
use tokio::time::timeout;

use crate::{
    config::Token,
    http::{Body, body_response},
};

/// The one path Kumo answers itself on a share hostname.
pub const PATH: &str = "/.kumo/unlock";

/// The challenge stock Kiri sends when `--auth` rejects a request.
const CHALLENGE: &[u8] = b"Basic realm=\"Kiri Share\", charset=\"UTF-8\"";
/// The `__Host-` prefix stops applications on sibling shares from setting it.
const COOKIE_NAME: &str = "__Host-kumo_unlock";
const LIFETIME: Duration = Duration::from_secs(12 * 60 * 60);
/// A cookie rejected this soon after it was issued never worked.
const FRESH: Duration = Duration::from_secs(60);
const MAX_PASSWORD: usize = 1024;
const MAX_RETURN_PATH: usize = 4096;
const MAX_FORM: usize = 16 * 1024;
const FORM_TIMEOUT: Duration = Duration::from_secs(10);
const PAGE: &str = include_str!("unlock.html");

#[derive(Clone, Copy, Debug, PartialEq)]
enum Notice {
    None,
    Wrong,
    Changed,
    Invalid,
}

impl Notice {
    fn text(self) -> &'static str {
        match self {
            Self::None => "",
            Self::Wrong => {
                "That password didn’t work. Check it for typos. If you were given a username too, enter both as user:password."
            }
            Self::Changed => {
                "The password for this share has changed. Ask whoever sent you the link for the new one."
            }
            Self::Invalid => "Enter the password you were given. It can be up to 1,024 bytes long.",
        }
    }
}

/// What Kumo needs to remember about a request in case Kiri challenges it.
pub struct Gate {
    page: bool,
    subresource: bool,
    return_path: String,
    /// The age of the unlock cookie presented to Kiri.
    presented: Option<Duration>,
}

impl Gate {
    /// Present the visitor's stored password to Kiri. The cookie itself never
    /// leaves Kumo, whether or not it is valid.
    pub fn admit(req: &mut Request<Incoming>, hostname: &str, token: &Token) -> Self {
        let headers = req.headers();
        let mode = headers.get("sec-fetch-mode").map(HeaderValue::as_bytes);
        let navigation = mode.is_none_or(|mode| mode == b"navigate");
        let page = navigation
            && headers.get_all(ACCEPT).iter().any(|value| {
                value
                    .to_str()
                    .is_ok_and(|value| value.to_ascii_lowercase().contains("text/html"))
            });
        let return_path = if matches!(*req.method(), Method::GET | Method::HEAD) {
            req.uri().path_and_query().map_or("/", |path| path.as_str())
        } else {
            "/"
        };
        let return_path = safe_return_path(return_path).to_owned();

        let mut presented = None;
        for sealed in take_cookies(req.headers_mut()) {
            if let Some((age, credentials)) = open(&sealed, hostname, token, now())
                && let Ok(mut value) =
                    HeaderValue::from_str(&format!("Basic {}", STANDARD.encode(credentials)))
            {
                value.set_sensitive(true);
                req.headers_mut().insert(AUTHORIZATION, value);
                presented = Some(age);
                break;
            }
        }
        Self {
            page,
            subresource: !navigation,
            return_path,
            presented,
        }
    }

    /// Replace Kiri's challenge with the page for browser navigation. Command-line
    /// clients still receive the original response.
    pub fn respond<B>(&self, res: &mut Response<B>, authority: &str) -> Option<Response<Body>> {
        if !challenged(res) {
            return None;
        }
        if self.page {
            let notice = match self.presented {
                None => Notice::None,
                Some(age) if age < FRESH => Notice::Wrong,
                Some(_) => Notice::Changed,
            };
            let mut page = page(authority, &self.return_path, notice);
            if self.presented.is_some() {
                page.headers_mut().insert(SET_COOKIE, cookie("", 0));
            }
            return Some(page);
        }
        if self.subresource {
            // The browser would open its own password prompt over the page.
            res.headers_mut().remove(WWW_AUTHENTICATE);
        }
        None
    }
}

/// Store the submitted password and send the visitor back. The next request
/// carries it to Kiri, which decides whether it is right.
pub async fn submit(
    req: Request<Incoming>,
    hostname: &str,
    authority: &str,
    token: &Token,
) -> Response<Body> {
    if req.method() != Method::POST {
        return redirect("/");
    }
    let foreign = req
        .headers()
        .get("sec-fetch-site")
        .is_some_and(|site| site != "same-origin" && site != "none");
    if foreign {
        return body_response(
            StatusCode::FORBIDDEN,
            "text/plain; charset=utf-8",
            "Open the share and enter its password there.\n".to_owned(),
        );
    }
    let body = timeout(
        FORM_TIMEOUT,
        Limited::new(req.into_body(), MAX_FORM).collect(),
    );
    let Ok(Ok(body)) = body.await else {
        return page(authority, "/", Notice::Invalid);
    };
    let body = body.to_bytes();
    let return_path = field(&body, "next").unwrap_or_default();
    let return_path = safe_return_path(&return_path);
    let sealed = field(&body, "password")
        .and_then(|password| credentials(&password))
        .and_then(|credentials| seal(&credentials, hostname, token, now()));
    let Some(sealed) = sealed else {
        return page(authority, return_path, Notice::Invalid);
    };
    let mut res = redirect(return_path);
    res.headers_mut()
        .insert(SET_COOKIE, cookie(&sealed, LIFETIME.as_secs()));
    res
}

fn challenged<B>(res: &Response<B>) -> bool {
    let mut challenges = res.headers().get_all(WWW_AUTHENTICATE).iter();
    res.status() == StatusCode::UNAUTHORIZED
        && challenges.next().is_some_and(|value| value == CHALLENGE)
        && challenges.next().is_none()
}

/// Kiri reads `--auth` values containing a colon as `USER:PASS`, so a passcode
/// never contains one and a single field can accept either form.
fn credentials(password: &str) -> Option<String> {
    if password.is_empty() || password.len() > MAX_PASSWORD || password.contains(['\r', '\n', '\0'])
    {
        return None;
    }
    Some(if password.contains(':') {
        password.to_owned()
    } else {
        format!(":{password}")
    })
}

/// Accept only a path on this host. Browsers read `//` and `/\` as another host.
fn safe_return_path(path: &str) -> &str {
    let local = path.starts_with('/')
        && !path.starts_with("//")
        && !path.contains('\\')
        && path.len() <= MAX_RETURN_PATH
        && path.bytes().all(|byte| byte.is_ascii_graphic());
    if local { path } else { "/" }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

fn key(token: &Token) -> RandomizedNonceKey {
    RandomizedNonceKey::new(&AES_256_GCM, &token.unlock_key()).expect("AES-256 key is 32 bytes")
}

/// Encrypt the credentials with their issue time, bound to one share hostname.
fn seal(credentials: &str, hostname: &str, token: &Token, now: u64) -> Option<String> {
    let mut data = now.to_be_bytes().to_vec();
    data.extend_from_slice(credentials.as_bytes());
    let nonce = key(token)
        .seal_in_place_append_tag(Aad::from(hostname.as_bytes()), &mut data)
        .ok()?;
    let mut sealed = nonce.as_ref().to_vec();
    sealed.append(&mut data);
    Some(URL_SAFE_NO_PAD.encode(sealed))
}

fn open(sealed: &[u8], hostname: &str, token: &Token, now: u64) -> Option<(Duration, Vec<u8>)> {
    let sealed = URL_SAFE_NO_PAD.decode(sealed).ok()?;
    let (nonce, data) = sealed.split_first_chunk::<12>()?;
    let mut data = data.to_vec();
    let plain = key(token)
        .open_in_place(
            Nonce::assume_unique_for_key(*nonce),
            Aad::from(hostname.as_bytes()),
            &mut data,
        )
        .ok()?;
    let (issued, credentials) = plain.split_first_chunk::<8>()?;
    let age = Duration::from_secs(now.saturating_sub(u64::from_be_bytes(*issued)));
    (age < LIFETIME).then(|| (age, credentials.to_vec()))
}

fn cookie(value: &str, max_age: u64) -> HeaderValue {
    HeaderValue::from_str(&format!(
        "{COOKIE_NAME}={value}; Path=/; Max-Age={max_age}; Secure; HttpOnly; SameSite=Lax"
    ))
    .expect("cookie is base64url")
}

/// Remove the unlock cookie from the request and return its values.
fn take_cookies(headers: &mut HeaderMap) -> Vec<Vec<u8>> {
    let mut taken = Vec::new();
    let mut kept = Vec::new();
    for value in headers.get_all(COOKIE) {
        let mut rest = Vec::new();
        for pair in value.as_bytes().split(|byte| *byte == b';') {
            let pair = pair.trim_ascii();
            match pair
                .strip_prefix(COOKIE_NAME.as_bytes())
                .and_then(|pair| pair.strip_prefix(b"="))
            {
                Some(value) => taken.push(value.to_vec()),
                None if !pair.is_empty() => rest.push(pair),
                None => {}
            }
        }
        if !rest.is_empty() {
            kept.push(rest.join(&b"; "[..]));
        }
    }
    if !taken.is_empty() {
        headers.remove(COOKIE);
        for value in kept {
            if let Ok(value) = HeaderValue::from_bytes(&value) {
                headers.append(COOKIE, value);
            }
        }
    }
    taken
}

/// Read one field from an `application/x-www-form-urlencoded` body.
fn field(body: &[u8], name: &str) -> Option<String> {
    let value = body.split(|byte| *byte == b'&').find_map(|pair| {
        pair.strip_prefix(name.as_bytes())
            .and_then(|pair| pair.strip_prefix(b"="))
    })?;
    let mut decoded = Vec::with_capacity(value.len());
    let mut bytes = value.iter();
    while let Some(&byte) = bytes.next() {
        decoded.push(match byte {
            b'+' => b' ',
            b'%' => {
                let mut digit = || char::from(*bytes.next()?).to_digit(16);
                (digit()? * 16 + digit()?) as u8
            }
            _ => byte,
        });
    }
    String::from_utf8(decoded).ok()
}

fn redirect(path: &str) -> Response<Body> {
    let mut res = body_response(
        StatusCode::SEE_OTHER,
        "text/plain; charset=utf-8",
        String::new(),
    );
    res.headers_mut().insert(
        LOCATION,
        HeaderValue::from_str(path).expect("path is visible ASCII"),
    );
    res.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    res
}

fn escape(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            _ => escaped.push(c),
        }
    }
    escaped
}

fn page(authority: &str, return_path: &str, notice: Notice) -> Response<Body> {
    let mut random = [0; 16];
    if getrandom::fill(&mut random).is_err() {
        return body_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "text/plain; charset=utf-8",
            "Random source failed.\n".to_owned(),
        );
    }
    let nonce = STANDARD.encode(random);
    let state = if notice == Notice::None {
        "waiting"
    } else {
        "refused"
    };
    // The return path comes from the visitor, so it goes in last and is never
    // searched for placeholders.
    let html = PAGE
        .replace("{{nonce}}", &nonce)
        .replace("{{host}}", &escape(authority))
        .replace("{{state}}", state)
        .replace("{{notice}}", notice.text())
        .replace("{{next}}", &escape(return_path));
    // There is no Basic challenge here, since it would open the browser's prompt.
    let mut res = body_response(StatusCode::UNAUTHORIZED, "text/html; charset=utf-8", html);
    let headers = res.headers_mut();
    // `form-action` is left out because browsers apply it to redirects too, which
    // would block an application that signs visitors in on another site.
    let policy = format!(
        "default-src 'none'; style-src 'nonce-{nonce}'; script-src 'nonce-{nonce}'; img-src data:; base-uri 'none'; frame-ancestors 'self'"
    );
    headers.insert(
        CONTENT_SECURITY_POLICY,
        HeaderValue::from_str(&policy).expect("nonce is base64"),
    );
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(REFERRER_POLICY, HeaderValue::from_static("same-origin"));
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert("x-robots-tag", HeaderValue::from_static("noindex"));
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOST: &str = "demo.share.example.net";

    #[test]
    fn cookie_opens_only_for_its_host_token_and_lifetime() {
        let token = Token([b'a'; 64]);
        let sealed = seal(":mist", HOST, &token, 1000).unwrap();
        let open_at = |host, token: &Token, now| open(sealed.as_bytes(), host, token, now);
        assert_eq!(
            open_at(HOST, &token, 1005),
            Some((Duration::from_secs(5), b":mist".to_vec()))
        );
        assert_eq!(open_at("other.share.example.net", &token, 1005), None);
        assert_eq!(open_at(HOST, &Token([b'b'; 64]), 1005), None);
        assert_eq!(open_at(HOST, &token, 1000 + LIFETIME.as_secs()), None);
        for damaged in ["", "AAAA", "not base64!", &sealed[1..]] {
            assert_eq!(open(damaged.as_bytes(), HOST, &token, 1005), None);
        }
        let largest = seal(&"p".repeat(MAX_PASSWORD + 1), HOST, &token, 0).unwrap();
        assert!(cookie(&largest, 43_200).len() < 4096);
    }

    #[test]
    fn one_field_accepts_a_passcode_or_a_user_and_password() {
        assert_eq!(credentials("mist").as_deref(), Some(":mist"));
        assert_eq!(credentials("reader:a:b").as_deref(), Some("reader:a:b"));
        for invalid in ["", "a\nb", &"p".repeat(MAX_PASSWORD + 1)] {
            assert_eq!(credentials(invalid), None);
        }
    }

    #[test]
    fn return_path_stays_on_the_share() {
        assert_eq!(safe_return_path("/app?q=1&r=//x"), "/app?q=1&r=//x");
        for path in [
            "",
            "app",
            "//evil.test",
            "/\\evil.test",
            "/\t/evil.test",
            "/a\r\nb",
            "https://evil.test",
        ] {
            assert_eq!(safe_return_path(path), "/");
        }
    }

    #[test]
    fn form_fields_decode() {
        let body = b"next=%2Fapp%3Fa%3D1&password=caf%C3%A9+%26+%2B";
        assert_eq!(field(body, "next").as_deref(), Some("/app?a=1"));
        assert_eq!(field(body, "password").as_deref(), Some("café & +"));
        assert_eq!(field(body, "missing"), None);
        assert_eq!(field(b"password=%f", "password"), None);
        assert_eq!(field(b"password=%ff", "password"), None);
    }

    #[test]
    fn unlock_cookie_is_removed_from_application_requests() {
        let mut headers = HeaderMap::new();
        headers.append(
            COOKIE,
            HeaderValue::from_static("a=1; __Host-kumo_unlock=x; b=2"),
        );
        headers.append(COOKIE, HeaderValue::from_static("__Host-kumo_unlock=y"));
        assert_eq!(take_cookies(&mut headers), [b"x", b"y"]);
        let rest: Vec<_> = headers.get_all(COOKIE).iter().collect();
        assert_eq!(rest, ["a=1; b=2"]);
    }

    #[tokio::test]
    async fn page_escapes_the_return_path() {
        let res = page(HOST, "/?q=\"><script>{{host}}", Notice::None);
        assert!(res.headers().get(WWW_AUTHENTICATE).is_none());
        let html = res.into_body().collect().await.unwrap().to_bytes();
        let html = std::str::from_utf8(&html).unwrap();
        assert!(html.contains("value=\"/?q=&quot;&gt;&lt;script&gt;{{host}}\""));
        assert_eq!(html.matches("{{").count(), 1);
    }
}
