use std::{
    convert::Infallible,
    net::IpAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

use base64::{Engine, engine::general_purpose::STANDARD};
use bytes::Bytes;
use http_body_util::{BodyExt, Empty, Full, combinators::UnsyncBoxBody};
use hyper::{
    HeaderMap, Method, Request, Response, StatusCode, Version,
    body::Incoming,
    client::conn::http1 as client,
    header::{
        AUTHORIZATION, CONNECTION, CONTENT_TYPE, HOST, HeaderName, HeaderValue,
        SEC_WEBSOCKET_ACCEPT, SEC_WEBSOCKET_KEY, SEC_WEBSOCKET_VERSION, UPGRADE, USER_AGENT,
    },
    server::conn::http1,
    service::service_fn,
    upgrade::{self, OnUpgrade},
};
use hyper_util::rt::{TokioIo, TokioTimer};
use serde_json::json;
use sha1::{Digest, Sha1};
use tokio::{io::copy_bidirectional, net::TcpStream, sync::Semaphore, time::timeout};
use tokio_rustls::server::TlsStream;
use tokio_util::sync::CancellationToken;

use crate::{
    config::Token,
    http_io::{self, MAX_HEAD},
    metrics::Refusal,
    session::{Publishers, user_label},
    tunnel::{OpenError, Tunnel},
    visitor::{self, Site, Visit},
};

/// How long to wait for Kiri before treating a share as unlocked.
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);

pub type Body = UnsyncBoxBody<Bytes, hyper::Error>;

#[derive(Clone, Copy)]
pub struct RequestContext<'a> {
    pub hostname: &'a str,
    pub edge: bool,
    pub public_port: u16,
    pub remote: IpAddr,
    pub token: &'a Token,
    pub abuse_contact: Option<&'a str>,
    pub publishers: &'a Publishers,
    pub stop: &'a CancellationToken,
    pub connections: &'a Semaphore,
    pub max_connections: usize,
    pub write_timeout: Duration,
}

pub async fn serve(tls: TlsStream<TcpStream>, context: RequestContext<'_>) -> anyhow::Result<()> {
    let io = tokio::select! {
        _ = context.stop.cancelled() => return Ok(()),
        io = http_io::accept(tls, context.write_timeout) => io?,
    };
    let Some(io) = io else {
        return Ok(());
    };
    let upgrade = Mutex::new(None);
    let visitor_done = CancellationToken::new();
    let _cancel_stream = visitor_done.clone().drop_guard();
    let service = service_fn(|req| async {
        Ok::<_, Infallible>(respond(req, context, &upgrade, &visitor_done).await)
    });
    let connection = http1::Builder::new()
        .keep_alive(false)
        // Reading EOF cancels the exchange, so a departed visitor frees its stream
        // even while the application is silent.
        .half_close(false)
        .max_buf_size(MAX_HEAD)
        .timer(TokioTimer::new())
        .header_read_timeout(Duration::from_secs(10))
        .serve_connection(TokioIo::new(io), service)
        .with_upgrades();
    tokio::select! {
        _ = context.stop.cancelled() => return Ok(()),
        result = connection => result?,
    }
    if let Some(relay) = upgrade.into_inner().unwrap() {
        tokio::select! {
            _ = context.stop.cancelled() => {}
            _ = relay.run() => {}
        }
    }
    Ok(())
}

/// Whether the request names this share, and only this share, as its target.
fn valid_target<B>(req: &Request<B>, hostname: &str, public_port: u16) -> bool {
    single_header(req.headers(), HOST).is_some_and(|host| {
        host.eq_ignore_ascii_case(hostname.as_bytes())
            || host.eq_ignore_ascii_case(format!("{hostname}:{public_port}").as_bytes())
    }) && req.uri().authority().is_none()
        && req.uri().path().starts_with('/')
        && req.method() != Method::CONNECT
}

async fn respond(
    mut req: Request<Incoming>,
    context: RequestContext<'_>,
    upgrade: &Mutex<Option<UpgradeRelay>>,
    visitor_done: &CancellationToken,
) -> Response<Body> {
    if !valid_target(&req, context.hostname, context.public_port) {
        return response(StatusCode::BAD_REQUEST, json!({"error": "invalid request"}));
    }

    if context.edge {
        return account(&req, context);
    }
    let authority = if context.public_port == 443 {
        context.hostname.to_owned()
    } else {
        format!("{}:{}", context.hostname, context.public_port)
    };
    let site = Site {
        hostname: context.hostname,
        authority,
        token: context.token,
        abuse_contact: context.abuse_contact,
    };
    if visitor::owns(req.uri().path()) {
        return visitor::answer(req, &site).await;
    }
    let Some(tunnel) = context.publishers.route(context.hostname) else {
        return share_not_found(&req, &site);
    };
    let visit = Visit::admit(&mut req, &site);
    if visit.unannounced() {
        let locked = locked(&tunnel, context, visitor_done).await;
        return visit.first_page(&site, locked);
    }
    let mut websocket = None;
    if req.headers().contains_key(UPGRADE) || connection_has_upgrade(req.headers()) {
        let Some(accept) = websocket_accept(&req) else {
            return response(
                StatusCode::BAD_REQUEST,
                json!({"error": "invalid WebSocket upgrade"}),
            );
        };
        websocket = Some((upgrade::on(&mut req), accept));
    }
    if !strip_hop_headers(req.headers_mut()) {
        return response(
            StatusCode::BAD_REQUEST,
            json!({"error": "invalid Connection header"}),
        );
    }
    let forwarded: Vec<_> = req
        .headers()
        .keys()
        .filter(|name| {
            matches!(name.as_str(), "forwarded" | "x-real-ip")
                || name.as_str().starts_with("x-forwarded-")
        })
        .cloned()
        .collect();
    for name in forwarded {
        req.headers_mut().remove(name);
    }
    set_connection(req.headers_mut(), websocket.is_some());
    req.headers_mut().remove("expect");
    *req.version_mut() = Version::HTTP_11;

    let pipe = match tunnel.open(context.remote, visitor_done.clone()) {
        Ok(pipe) => pipe,
        Err(OpenError::Capacity) => {
            context.publishers.refusals.record(Refusal::StreamLimit);
            return response(
                StatusCode::SERVICE_UNAVAILABLE,
                json!({"error": "visitor capacity exhausted"}),
            );
        }
        Err(OpenError::Unavailable) => return share_not_found(&req, &site),
    };
    let Ok((mut send, connection)) = client::Builder::new()
        .max_buf_size(MAX_HEAD)
        .handshake(TokioIo::new(pipe))
        .await
    else {
        return bad_gateway();
    };
    tokio::spawn(async move {
        let _ = connection.with_upgrades().await;
    });
    let Ok(mut res) = send.send_request(req).await else {
        return bad_gateway();
    };
    if let Some(page) = visit.respond(&mut res, &site) {
        return page;
    }
    let switching = res.status() == StatusCode::SWITCHING_PROTOCOLS;
    if switching {
        let Some((visitor, accept)) = websocket else {
            return bad_gateway();
        };
        if !websocket_headers(res.headers())
            || single_header(res.headers(), SEC_WEBSOCKET_ACCEPT)
                .is_none_or(|value| value != accept.as_bytes())
        {
            return bad_gateway();
        }
        let upstream = upgrade::on(&mut res);
        *upgrade.lock().unwrap() = Some(UpgradeRelay { visitor, upstream });
    }
    let (mut parts, body) = res.into_parts();
    if !strip_hop_headers(&mut parts.headers) {
        *upgrade.lock().unwrap() = None;
        return bad_gateway();
    }
    set_connection(&mut parts.headers, switching);
    Response::from_parts(parts, body.boxed_unsync())
}

/// Ask whether Kiri wants a passcode, without forwarding the visitor's request.
/// A share without one passes this to its application as a plain `HEAD /`.
async fn locked(
    tunnel: &Arc<Tunnel>,
    context: RequestContext<'_>,
    visitor_done: &CancellationToken,
) -> bool {
    let done = visitor_done.child_token();
    let _release_stream = done.clone().drop_guard();
    let Ok(pipe) = tunnel.open(context.remote, done.clone()) else {
        return false;
    };
    let request = Request::head("/")
        .header(HOST, context.hostname)
        .header(USER_AGENT, "Kumo")
        .header(CONNECTION, "close")
        .body(Empty::<Bytes>::new())
        .expect("hostname is a valid header");
    let probe = async {
        let (mut send, connection) = client::handshake(TokioIo::new(pipe)).await.ok()?;
        tokio::spawn(async move {
            let _ = connection.await;
        });
        send.send_request(request).await.ok()
    };
    matches!(timeout(PROBE_TIMEOUT, probe).await, Ok(Some(res)) if visitor::challenged(&res))
}

fn share_not_found(req: &Request<Incoming>, site: &Site<'_>) -> Response<Body> {
    if visitor::is_navigation(req) {
        return visitor::offline_page(req, site);
    }
    response(StatusCode::NOT_FOUND, json!({"error": "share not found"}))
}

struct UpgradeRelay {
    visitor: OnUpgrade,
    upstream: OnUpgrade,
}

impl UpgradeRelay {
    async fn run(self) {
        if let Ok((visitor, upstream)) = tokio::try_join!(self.visitor, self.upstream) {
            let _ =
                copy_bidirectional(&mut TokioIo::new(visitor), &mut TokioIo::new(upstream)).await;
        }
    }
}

fn set_connection(headers: &mut HeaderMap, switching: bool) {
    if switching {
        headers.insert(CONNECTION, HeaderValue::from_static("upgrade"));
        headers.insert(UPGRADE, HeaderValue::from_static("websocket"));
    } else {
        headers.insert(CONNECTION, HeaderValue::from_static("close"));
    }
}

fn single_header(headers: &HeaderMap, name: HeaderName) -> Option<&[u8]> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?.as_bytes();
    values.next().is_none().then_some(value)
}

fn connection_has_upgrade(headers: &HeaderMap) -> bool {
    headers.get_all(CONNECTION).iter().any(|value| {
        value.to_str().is_ok_and(|value| {
            value
                .split(',')
                .any(|part| part.trim().eq_ignore_ascii_case("upgrade"))
        })
    })
}

fn websocket_headers(headers: &HeaderMap) -> bool {
    connection_has_upgrade(headers)
        && single_header(headers, UPGRADE)
            .is_some_and(|value| value.eq_ignore_ascii_case(b"websocket"))
}

fn websocket_accept<B: hyper::body::Body>(req: &Request<B>) -> Option<String> {
    if req.method() != Method::GET
        || req.version() != Version::HTTP_11
        || !req.body().is_end_stream()
        || !websocket_headers(req.headers())
        || single_header(req.headers(), SEC_WEBSOCKET_VERSION)? != b"13"
    {
        return None;
    }
    let key = single_header(req.headers(), SEC_WEBSOCKET_KEY)?;
    if STANDARD.decode(key).ok()?.len() != 16 {
        return None;
    }
    let mut sha = Sha1::new();
    sha.update(key);
    sha.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    Some(STANDARD.encode(sha.finalize()))
}

fn strip_hop_headers(headers: &mut HeaderMap) -> bool {
    let mut named = Vec::new();
    for value in headers.get_all(CONNECTION) {
        let Ok(value) = value.to_str() else {
            return false;
        };
        for name in value.split(',').map(str::trim) {
            let Ok(name) = HeaderName::from_bytes(name.as_bytes()) else {
                return false;
            };
            if matches!(
                name.as_str(),
                "host" | "content-length" | "transfer-encoding" | "authorization"
            ) {
                return false;
            }
            named.push(name);
        }
    }
    for name in named {
        headers.remove(name);
    }
    for name in [
        "connection",
        "keep-alive",
        "proxy-connection",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "transfer-encoding",
        "upgrade",
    ] {
        headers.remove(name);
    }
    true
}

fn metrics_text(context: &RequestContext<'_>, used: u64) -> String {
    let publishers = context.publishers;
    let mut text = String::new();
    for (name, help, value) in [
        (
            "kumo_active_connections",
            "Open connections, including TLS handshakes.",
            (context.max_connections - context.connections.available_permits()) as u64,
        ),
        (
            "kumo_active_sessions",
            "Authenticated publisher sessions.",
            publishers.active_sessions() as u64,
        ),
        (
            "kumo_active_streams",
            "Visitor streams across all shares.",
            publishers.active_streams() as u64,
        ),
        (
            "kumo_monthly_tunnel_bytes",
            "Tunneled bytes in both directions this UTC month.",
            used,
        ),
    ] {
        text.push_str(&format!(
            "# HELP {name} {help}\n# TYPE {name} gauge\n{name} {value}\n"
        ));
    }
    text.push_str(
        "# HELP kumo_refusals_total Connections and requests turned away since startup.\n\
         # TYPE kumo_refusals_total counter\n",
    );
    for (reason, total) in publishers.refusals.totals() {
        text.push_str(&format!(
            "kumo_refusals_total{{reason=\"{reason}\"}} {total}\n"
        ));
    }
    text
}

fn account(req: &Request<Incoming>, context: RequestContext<'_>) -> Response<Body> {
    let path = req.uri().path_and_query().map(|p| p.as_str());
    if req.method() != Method::GET {
        return response(StatusCode::NOT_FOUND, json!({"error": "not found"}));
    }
    match path {
        Some("/healthz") => return response(StatusCode::OK, json!({"status": "ok"})),
        Some("/readyz") if context.stop.is_cancelled() => {
            return response(
                StatusCode::SERVICE_UNAVAILABLE,
                json!({"status": "stopping"}),
            );
        }
        Some("/readyz") => return response(StatusCode::OK, json!({"status": "ready"})),
        Some("/v1/whoami" | "/metrics") => {}
        _ => return response(StatusCode::NOT_FOUND, json!({"error": "not found"})),
    }
    let login = single_header(req.headers(), AUTHORIZATION)
        .and_then(|value| std::str::from_utf8(value).ok())
        .and_then(|value| value.split_at_checked(7))
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("Bearer "))
        .and_then(|(_, credential)| context.token.login(credential))
        .and_then(|user| user.map_or_else(|| Some("kumo".to_owned()), user_label));
    let Some(login) = login else {
        context.publishers.refusals.record(Refusal::Login);
        return response(
            StatusCode::UNAUTHORIZED,
            json!({"error": "authentication failed"}),
        );
    };
    let publishers = context.publishers;
    let used = publishers.usage.current();
    if path == Some("/metrics") {
        let metrics = metrics_text(&context, used);
        return body_response(StatusCode::OK, "text/plain; version=0.0.4", metrics);
    }
    response(
        StatusCode::OK,
        json!({
            "login": login,
            "trust": 0,
            "limits": {"tunnels": null, "rate": 0, "warning": true},
            "usage": {"used": used, "cap": u64::MAX}
        }),
    )
}

fn bad_gateway() -> Response<Body> {
    response(
        StatusCode::BAD_GATEWAY,
        json!({"error": "upstream unavailable"}),
    )
}

fn response(status: StatusCode, value: serde_json::Value) -> Response<Body> {
    body_response(status, "application/json", value.to_string())
}

pub fn body_response(
    status: StatusCode,
    content_type: &'static str,
    value: impl Into<Bytes>,
) -> Response<Body> {
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, content_type)
        .header(CONNECTION, "close")
        .body(
            Full::new(value.into())
                .map_err(|never| match never {})
                .boxed_unsync(),
        )
        .unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHARE: &str = "demo.share.example.net";

    fn headers(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for (name, value) in pairs {
            headers.append(*name, HeaderValue::from_static(value));
        }
        headers
    }

    #[test]
    fn target_must_name_the_share_once() {
        let valid = |method: &str, uri: &str, hosts: &[&str]| {
            let mut req = Request::builder().method(method).uri(uri);
            for host in hosts {
                req = req.header(HOST, *host);
            }
            valid_target(&req.body(()).unwrap(), SHARE, 8443)
        };
        assert!(valid("GET", "/a?b", &[SHARE]));
        assert!(valid("GET", "/", &["DEMO.share.example.net:8443"]));
        for hosts in [
            &[][..],
            &[SHARE, SHARE],
            &["share.example.net"],
            &["demo.share.example.net:443"],
            &["demo.share.example.net."],
        ] {
            assert!(!valid("GET", "/", hosts));
        }
        assert!(!valid("GET", "https://demo.share.example.net/", &[SHARE]));
        assert!(!valid("OPTIONS", "*", &[SHARE]));
        assert!(!valid("CONNECT", "demo.share.example.net:8443", &[SHARE]));
    }

    #[test]
    fn hop_headers_are_stripped() {
        let mut map = headers(&[
            ("connection", "keep-alive, X-Private"),
            ("connection", "upgrade"),
            ("x-private", "1"),
            ("keep-alive", "1"),
            ("te", "trailers"),
            ("transfer-encoding", "chunked"),
            ("proxy-authorization", "x"),
            ("upgrade", "websocket"),
            ("x-kept", "1"),
        ]);
        assert!(strip_hop_headers(&mut map));
        assert_eq!(map, headers(&[("x-kept", "1")]));
        // Naming these would let a visitor remove what Kumo relies on.
        for name in [
            "Host",
            "content-length",
            "transfer-encoding",
            "close, Authorization",
            "not a name",
        ] {
            assert!(!strip_hop_headers(&mut headers(&[("connection", name)])));
        }
    }

    #[test]
    fn websocket_upgrades_are_validated() {
        let request = |changed: &str, value: &str| {
            let mut req = Request::builder().uri("/");
            for (name, original) in [
                ("connection", "keep-alive, Upgrade"),
                ("upgrade", "WebSocket"),
                ("sec-websocket-version", "13"),
                ("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ=="),
            ] {
                req = req.header(name, if name == changed { value } else { original });
            }
            req.body(Empty::<Bytes>::new()).unwrap()
        };
        // The example from RFC 6455, section 1.3.
        let accept = websocket_accept(&request("", ""));
        assert_eq!(accept.as_deref(), Some("s3pPLMBiTxaQ9kYGzzhZRbK+xOo="));
        for (name, value) in [
            ("connection", "keep-alive"),
            ("upgrade", "h2c"),
            ("sec-websocket-version", "8"),
            ("sec-websocket-key", "c2hvcnQ="),
        ] {
            assert_eq!(websocket_accept(&request(name, value)), None);
        }
        let mut post = request("", "");
        *post.method_mut() = Method::POST;
        assert_eq!(websocket_accept(&post), None);
    }
}
