//! The pages Kumo itself shows to people who open a share in a browser.
//!
//! A share without a passcode opens on a notice. A share published with
//! `kiri share --auth` opens on a passcode form in place of Kiri's Basic
//! challenge, and Kiri still checks every passcode. Kumo keeps the visitor's
//! answer in an encrypted cookie and stores nothing about visitors or shares.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::aead::{AES_256_GCM, Aad, Nonce, RandomizedNonceKey};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use bytes::Bytes;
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

const UNLOCK_PATH: &str = "/.kumo/unlock";
const CONTINUE_PATH: &str = "/.kumo/continue";
const INTER_PATH: &str = "/.kumo/inter.woff2";
const MONO_PATH: &str = "/.kumo/jetbrains-mono.woff2";

/// Lets a client that sends it skip the notice.
const SKIP_HEADER: &str = "kumo-skip-warning";
/// The challenge stock Kiri sends when `--auth` rejects a request.
const CHALLENGE: &[u8] = b"Basic realm=\"Kiri Share\", charset=\"UTF-8\"";
/// The `__Host-` prefix stops applications on sibling shares from setting these.
const UNLOCK_COOKIE: &str = "__Host-kumo_unlock";
const NOTICE_COOKIE: &str = "__Host-kumo_notice";
const LIFETIME: Duration = Duration::from_secs(12 * 60 * 60);
const MAX_PASSCODE: usize = 1024;
const MAX_NAME: usize = 256;
const MAX_RETURN_PATH: usize = 4096;
const MAX_FORM: usize = 16 * 1024;
const FORM_TIMEOUT: Duration = Duration::from_secs(10);
/// How far the clock may step back before unlock cookies stop working.
const CLOCK_SKEW: u64 = 60;

/// The share a visitor asked for.
pub struct Site<'a> {
    pub hostname: &'a str,
    /// The hostname with any nonstandard public port.
    pub authority: String,
    pub token: &'a Token,
    pub abuse_contact: Option<&'a str>,
}

/// Paths Kumo answers itself on every share hostname.
pub fn owns(path: &str) -> bool {
    [UNLOCK_PATH, CONTINUE_PATH, INTER_PATH, MONO_PATH].contains(&path)
}

pub async fn answer(req: Request<Incoming>, site: &Site<'_>) -> Response<Body> {
    let path = req.uri().path();
    match path {
        INTER_PATH => return font(include_bytes!("visitor/inter.woff2")),
        MONO_PATH => return font(include_bytes!("visitor/jetbrains-mono.woff2")),
        _ if req.method() != Method::POST => return redirect("/"),
        _ => {}
    }
    let unlocking = path == UNLOCK_PATH;
    let foreign = req
        .headers()
        .get("sec-fetch-site")
        .is_some_and(|value| value != "same-origin" && value != "none");
    if foreign {
        return body_response(
            StatusCode::FORBIDDEN,
            "text/plain; charset=utf-8",
            "Open the share itself to continue.\n",
        );
    }
    let body = timeout(
        FORM_TIMEOUT,
        Limited::new(req.into_body(), MAX_FORM).collect(),
    );
    let body = match body.await {
        Ok(Ok(body)) => body.to_bytes(),
        // The passcode form comes back when its fields are missing.
        _ if unlocking => Bytes::new(),
        // A form that never arrived in full is not the visitor's answer.
        failed => {
            let status = if failed.is_err() {
                StatusCode::REQUEST_TIMEOUT
            } else {
                StatusCode::BAD_REQUEST
            };
            return body_response(
                status,
                "text/plain; charset=utf-8",
                "The form could not be read. Go back and try again.\n",
            );
        }
    };
    let return_path = field(&body, "next").unwrap_or_default();
    let return_path = safe_return_path(&return_path);
    let cookie = if unlocking {
        let name = field(&body, "name").unwrap_or_default();
        let sealed = field(&body, "passcode")
            .and_then(|passcode| credentials(&name, &passcode))
            .and_then(|credentials| seal(&credentials, site.hostname, site.token, now()));
        let Some(sealed) = sealed else {
            return gate_page(site, return_path, Some(""));
        };
        cookie(UNLOCK_COOKIE, &sealed, LIFETIME.as_secs())
    } else {
        cookie(NOTICE_COOKIE, "1", LIFETIME.as_secs())
    };
    // The next request carries the cookie, and Kiri decides whether a passcode
    // is right.
    let mut res = redirect(return_path);
    res.headers_mut().insert(SET_COOKIE, cookie);
    res
}

/// What Kumo needs to remember about a request while it is with the publisher.
pub struct Visit {
    /// A browser is opening this as a page.
    navigation: bool,
    /// A script or element inside a page is loading this.
    subresource: bool,
    /// The visitor has yet to see the notice.
    unannounced: bool,
    return_path: String,
    /// The name sent with an unlock cookie, if there was one.
    presented: Option<String>,
}

impl Visit {
    /// Present the visitor's stored passcode to Kiri. Kumo's own cookies and
    /// header never reach the application.
    pub fn admit(req: &mut Request<Incoming>, site: &Site<'_>) -> Self {
        let navigation = is_navigation(req);
        let subresource = fetch_mode(req).is_some_and(|mode| mode != b"navigate");
        let return_path = return_path(req).to_owned();
        let headers = req.headers_mut();
        let skipped = headers.remove(SKIP_HEADER).is_some();
        let announced = !take_cookies(headers, NOTICE_COOKIE).is_empty();
        let mut presented = None;
        for sealed in take_cookies(headers, UNLOCK_COOKIE) {
            if let Some(credentials) = open(&sealed, site.hostname, site.token, now())
                && let Ok(mut value) =
                    HeaderValue::from_str(&format!("Basic {}", STANDARD.encode(&credentials)))
            {
                value.set_sensitive(true);
                headers.insert(AUTHORIZATION, value);
                let name = credentials.split(':').next().unwrap_or_default();
                presented = Some(name.to_owned());
                break;
            }
        }
        let unannounced = navigation
            && !skipped
            && !announced
            && !headers.contains_key(AUTHORIZATION)
            && req.method() == Method::GET;
        Self {
            navigation,
            subresource,
            unannounced,
            return_path,
            presented,
        }
    }

    pub fn unannounced(&self) -> bool {
        self.unannounced
    }

    /// The first page for a new visitor. The passcode form carries the same
    /// warning, so a locked share does not need the notice as well.
    pub fn first_page(&self, site: &Site<'_>, locked: bool) -> Response<Body> {
        if locked {
            gate_page(site, &self.return_path, None)
        } else {
            notice_page(site, &self.return_path)
        }
    }

    /// Replace Kiri's challenge with the passcode form for browser navigation.
    /// Command-line clients still receive the original response.
    pub fn respond<B>(&self, res: &mut Response<B>, site: &Site<'_>) -> Option<Response<Body>> {
        if !challenged(res) {
            return None;
        }
        if self.navigation {
            let mut page = gate_page(site, &self.return_path, self.presented.as_deref());
            if self.presented.is_some() {
                page.headers_mut()
                    .insert(SET_COOKIE, cookie(UNLOCK_COOKIE, "", 0));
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

fn fetch_mode<B>(req: &Request<B>) -> Option<&[u8]> {
    req.headers()
        .get("sec-fetch-mode")
        .map(HeaderValue::as_bytes)
}

/// Whether a browser is opening this request as a page.
pub fn is_navigation<B>(req: &Request<B>) -> bool {
    fetch_mode(req).is_none_or(|mode| mode == b"navigate")
        && req.headers().get_all(ACCEPT).iter().any(|value| {
            value
                .to_str()
                .is_ok_and(|value| value.to_ascii_lowercase().contains("text/html"))
        })
}

fn return_path<B>(req: &Request<B>) -> &str {
    if matches!(*req.method(), Method::GET | Method::HEAD) {
        safe_return_path(req.uri().path_and_query().map_or("/", |path| path.as_str()))
    } else {
        "/"
    }
}

/// Whether this is the answer Kiri gives when `--auth` rejects a request.
pub fn challenged<B>(res: &Response<B>) -> bool {
    let mut challenges = res.headers().get_all(WWW_AUTHENTICATE).iter();
    res.status() == StatusCode::UNAUTHORIZED
        && challenges.next().is_some_and(|value| value == CHALLENGE)
        && challenges.next().is_none()
}

/// Kiri reads `--auth` values containing a colon as `USER:PASS`, so a passcode
/// on its own never contains one, and `user:pass` pasted into the passcode field
/// can only mean both.
fn credentials(name: &str, passcode: &str) -> Option<String> {
    if passcode.is_empty()
        || passcode.len() > MAX_PASSCODE
        || name.len() > MAX_NAME
        || [name, passcode]
            .iter()
            .any(|value| value.contains(['\r', '\n', '\0']))
    {
        return None;
    }
    Some(if name.is_empty() && passcode.contains(':') {
        passcode.to_owned()
    } else {
        format!("{name}:{passcode}")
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

fn open(sealed: &[u8], hostname: &str, token: &Token, now: u64) -> Option<String> {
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
    let issued = u64::from_be_bytes(*issued);
    if issued > now.saturating_add(CLOCK_SKEW) || now.saturating_sub(issued) >= LIFETIME.as_secs() {
        return None;
    }
    String::from_utf8(credentials.to_vec()).ok()
}

fn cookie(name: &str, value: &str, max_age: u64) -> HeaderValue {
    HeaderValue::from_str(&format!(
        "{name}={value}; Path=/; Max-Age={max_age}; Secure; HttpOnly; SameSite=Lax"
    ))
    .expect("cookie is base64url")
}

/// Remove one of Kumo's cookies from the request and return its values.
fn take_cookies(headers: &mut HeaderMap, name: &str) -> Vec<Vec<u8>> {
    let mut taken = Vec::new();
    let mut kept = Vec::new();
    for value in headers.get_all(COOKIE) {
        let mut rest = Vec::new();
        for pair in value.as_bytes().split(|byte| *byte == b';') {
            let pair = pair.trim_ascii();
            match pair
                .strip_prefix(name.as_bytes())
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
    let mut res = body_response(StatusCode::SEE_OTHER, "text/plain; charset=utf-8", "");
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

fn font(data: &'static [u8]) -> Response<Body> {
    let mut res = body_response(StatusCode::OK, "font/woff2", data);
    res.headers_mut().insert(
        CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=604800"),
    );
    res
}

fn notice_page(site: &Site<'_>, return_path: &str) -> Response<Body> {
    let content =
        include_str!("visitor/notice.html").replace("{{abuse}}", &abuse_link(site, "button quiet"));
    page(
        site,
        StatusCode::OK,
        "You're about to visit a site shared from someone's computer",
        &content,
        include_str!("visitor/notice-footer.html"),
        &[("{{next}}", return_path)],
    )
}

/// `refused` holds the name sent with a passcode that did not work.
fn gate_page(site: &Site<'_>, return_path: &str, refused: Option<&str>) -> Response<Body> {
    let (invalid, error) = if refused.is_some() {
        (
            r#"aria-invalid="true" aria-describedby="error""#,
            r#"<div id="error" class="error" role="alert">That passcode didn't match. Check for typos, or ask the sender for the current one.</div>"#,
        )
    } else {
        ("", "")
    };
    let name = refused.unwrap_or_default();
    let content = include_str!("visitor/gate.html")
        .replace("{{abuse}}", &abuse_link(site, "report"))
        .replace("{{invalid}}", invalid)
        .replace("{{error}}", error)
        .replace("{{open}}", if name.is_empty() { "" } else { "open" });
    // There is no Basic challenge here, since it would open the browser's prompt.
    page(
        site,
        StatusCode::UNAUTHORIZED,
        "This site is locked with a passcode",
        &content,
        "",
        &[("{{next}}", return_path), ("{{name}}", name)],
    )
}

/// Tell a browser that nothing is publishing this share right now.
pub fn offline_page<B>(req: &Request<B>, site: &Site<'_>) -> Response<Body> {
    page(
        site,
        StatusCode::NOT_FOUND,
        "This share is offline",
        include_str!("visitor/offline.html"),
        "",
        &[("{{next}}", return_path(req))],
    )
}

fn abuse_link(site: &Site<'_>, class: &str) -> String {
    let Some(contact) = site.abuse_contact else {
        return String::new();
    };
    let href = if contact.starts_with("https://") {
        contact.to_owned()
    } else {
        format!(
            "mailto:{contact}?subject=Abuse%20report%20for%20{}",
            site.hostname
        )
    };
    format!(
        r#"<a class="{class}" href="{}">Report abuse</a>"#,
        escape(&href)
    )
}

/// Fill the shared layout. `values` come from the visitor, so they are escaped
/// and never searched for further placeholders.
fn page(
    site: &Site<'_>,
    status: StatusCode,
    title: &str,
    content: &str,
    footer: &str,
    values: &[(&str, &str)],
) -> Response<Body> {
    let mut random = [0; 16];
    if getrandom::fill(&mut random).is_err() {
        return body_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "text/plain; charset=utf-8",
            "Random source failed.\n",
        );
    }
    let nonce = STANDARD.encode(random);
    let template = include_str!("visitor/page.html")
        .replace("{{content}}", content)
        .replace("{{footer}}", footer)
        .replace("{{title}}", title)
        .replace("{{nonce}}", &nonce)
        .replace("{{host}}", &escape(&site.authority));
    let html = fill(&template, values);
    let mut res = body_response(status, "text/html; charset=utf-8", html);
    let headers = res.headers_mut();
    // `form-action` is left out because browsers apply it to redirects too, which
    // would block an application that signs visitors in on another site.
    let policy = format!(
        "default-src 'none'; style-src 'nonce-{nonce}'; script-src 'nonce-{nonce}'; font-src 'self'; img-src data:; base-uri 'none'; frame-ancestors 'self'"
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

/// Replace each placeholder in one pass, so a value cannot introduce another.
fn fill(template: &str, values: &[(&str, &str)]) -> String {
    let next = values
        .iter()
        .filter_map(|(key, value)| Some((template.find(key)?, *key, *value)))
        .min_by_key(|(at, ..)| *at);
    let Some((at, key, value)) = next else {
        return template.to_owned();
    };
    let (before, after) = template.split_at(at);
    format!(
        "{before}{}{}",
        escape(value),
        fill(&after[key.len()..], values)
    )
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
        assert_eq!(open_at(HOST, &token, 1005).as_deref(), Some(":mist"));
        assert_eq!(open_at("other.share.example.net", &token, 1005), None);
        assert_eq!(open_at(HOST, &Token([b'b'; 64]), 1005), None);
        assert_eq!(open_at(HOST, &token, 1000 + LIFETIME.as_secs()), None);
        // A clock that was corrected backwards must not extend the lifetime.
        assert!(open_at(HOST, &token, 1000 - CLOCK_SKEW).is_some());
        assert_eq!(open_at(HOST, &token, 999 - CLOCK_SKEW), None);
        for damaged in ["", "AAAA", "not base64!", &sealed[1..]] {
            assert_eq!(open(damaged.as_bytes(), HOST, &token, 1005), None);
        }
        let largest = seal(&"p".repeat(MAX_NAME + MAX_PASSCODE + 1), HOST, &token, 0).unwrap();
        assert!(cookie(UNLOCK_COOKIE, &largest, 43_200).len() < 4096);
    }

    #[test]
    fn a_name_is_optional_and_can_be_pasted_with_the_passcode() {
        assert_eq!(credentials("", "mist").as_deref(), Some(":mist"));
        assert_eq!(credentials("reader", "a:b").as_deref(), Some("reader:a:b"));
        assert_eq!(credentials("", "reader:a:b").as_deref(), Some("reader:a:b"));
        for (name, passcode) in [
            ("", ""),
            ("reader", ""),
            ("", "a\nb"),
            ("a\nb", "mist"),
            ("", &"p".repeat(MAX_PASSCODE + 1)),
            (&"n".repeat(MAX_NAME + 1), "mist"),
        ] {
            assert_eq!(credentials(name, passcode), None);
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
        assert_eq!(take_cookies(&mut headers, UNLOCK_COOKIE), [b"x", b"y"]);
        let rest: Vec<_> = headers.get_all(COOKIE).iter().collect();
        assert_eq!(rest, ["a=1; b=2"]);
    }

    async fn html(res: Response<Body>) -> String {
        assert!(res.headers().get(WWW_AUTHENTICATE).is_none());
        let body = res.into_body().collect().await.unwrap().to_bytes();
        String::from_utf8(body.to_vec()).unwrap()
    }

    #[tokio::test]
    async fn pages_fill_every_placeholder_and_escape_visitor_values() {
        let token = Token([b'a'; 64]);
        let mut site = Site {
            hostname: HOST,
            authority: HOST.to_owned(),
            token: &token,
            abuse_contact: None,
        };
        let offline = Request::builder().uri("/app?a='&b").body(()).unwrap();
        for page in [
            notice_page(&site, "/"),
            gate_page(&site, "/", None),
            gate_page(&site, "/", Some("")),
            offline_page(&offline, &site),
        ] {
            let html = html(page).await;
            assert!(html.contains(HOST) && !html.contains("{{") && !html.contains("Report abuse"));
        }
        let html_text = html(offline_page(&offline, &site)).await;
        assert!(html_text.contains(r#"href="/app?a=&#39;&amp;b""#));
        let refused = html(gate_page(&site, "/{{name}}", Some("\"><b>{{next}}"))).await;
        assert!(refused.contains(r#"value="/{{name}}""#));
        assert!(refused.contains(r#"value="&quot;&gt;&lt;b&gt;{{next}}""#));
        assert!(refused.contains("<details open>"));

        site.abuse_contact = Some("abuse@example.net");
        let mail = format!("mailto:abuse@example.net?subject=Abuse%20report%20for%20{HOST}");
        assert!(html(notice_page(&site, "/")).await.contains(&mail));
        site.abuse_contact = Some("https://example.net/report?a=1&b=2");
        let link = r#"href="https://example.net/report?a=1&amp;b=2""#;
        assert!(html(gate_page(&site, "/", None)).await.contains(link));
    }
}
