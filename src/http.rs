use std::{convert::Infallible, time::Duration};

use bytes::Bytes;
use http_body_util::Full;
use hyper::{
    Method, Request, Response, StatusCode,
    body::Incoming,
    header::{AUTHORIZATION, CONNECTION, CONTENT_TYPE, HOST},
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use serde_json::json;
use tokio::net::TcpStream;
use tokio_rustls::server::TlsStream;
use tokio_util::sync::CancellationToken;

use crate::config::Token;

pub async fn serve(
    tls: TlsStream<TcpStream>,
    hostname: &str,
    edge: bool,
    public_port: u16,
    token: &Token,
    stop: &CancellationToken,
) -> Result<(), hyper::Error> {
    let service = service_fn(|req| async move {
        Ok::<_, Infallible>(respond(req, hostname, edge, public_port, token))
    });
    let connection = http1::Builder::new()
        .keep_alive(false)
        .max_buf_size(32 * 1024)
        .timer(TokioTimer::new())
        .header_read_timeout(Duration::from_secs(10))
        .serve_connection(TokioIo::new(tls), service);
    tokio::select! {
        _ = stop.cancelled() => Ok(()),
        result = connection => result,
    }
}

fn respond(
    req: Request<Incoming>,
    hostname: &str,
    edge: bool,
    public_port: u16,
    token: &Token,
) -> Response<Full<Bytes>> {
    let mut hosts = req.headers().get_all(HOST).iter();
    let valid_host = hosts.next().is_some_and(|host| {
        let expected_port = format!("{hostname}:{public_port}");
        let host = host.as_bytes();
        host.eq_ignore_ascii_case(hostname.as_bytes())
            || host.eq_ignore_ascii_case(expected_port.as_bytes())
    });
    if !valid_host
        || hosts.next().is_some()
        || req.uri().authority().is_some()
        || !req.uri().path().starts_with('/')
        || req.method() == Method::CONNECT
    {
        return response(StatusCode::BAD_REQUEST, json!({"error": "invalid request"}));
    }
    if !edge
        || req.method() != Method::GET
        || req.uri().path_and_query().map(|p| p.as_str()) != Some("/v1/whoami")
    {
        return response(StatusCode::NOT_FOUND, json!({"error": "not found"}));
    }
    let mut auth = req.headers().get_all(AUTHORIZATION).iter();
    let accepted = auth.next().is_some_and(|value| {
        let value = value.as_bytes();
        value
            .get(..7)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"Bearer "))
            && token.matches(&value[7..])
    });
    if !accepted || auth.next().is_some() {
        return response(
            StatusCode::UNAUTHORIZED,
            json!({"error": "authentication failed"}),
        );
    }
    response(
        StatusCode::OK,
        json!({
            "login": "kumo",
            "trust": 0,
            "limits": {"tunnels": null, "rate": 0, "warning": false},
            "usage": {"used": 0, "cap": u64::MAX}
        }),
    )
}

fn response(status: StatusCode, value: serde_json::Value) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "application/json")
        .header(CONNECTION, "close")
        .body(Full::new(Bytes::from(value.to_string())))
        .unwrap()
}
