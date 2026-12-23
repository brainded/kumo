use std::{convert::Infallible, net::IpAddr, time::Duration};

use bytes::Bytes;
use http_body_util::{BodyExt, Full, combinators::UnsyncBoxBody};
use hyper::{
    HeaderMap, Method, Request, Response, StatusCode, Version,
    body::Incoming,
    client::conn::http1 as client,
    header::{AUTHORIZATION, CONNECTION, CONTENT_TYPE, HOST, HeaderName, HeaderValue},
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use serde_json::json;
use tokio::net::TcpStream;
use tokio_rustls::server::TlsStream;
use tokio_util::sync::CancellationToken;

use crate::{config::Token, session::Publishers, tunnel::OpenError};

type Body = UnsyncBoxBody<Bytes, hyper::Error>;

#[derive(Clone, Copy)]
pub struct RequestContext<'a> {
    pub hostname: &'a str,
    pub edge: bool,
    pub public_port: u16,
    pub remote: IpAddr,
    pub token: &'a Token,
    pub publishers: &'a Publishers,
    pub stop: &'a CancellationToken,
}

pub async fn serve(
    tls: TlsStream<TcpStream>,
    context: RequestContext<'_>,
) -> Result<(), hyper::Error> {
    let service = service_fn(|req| async move { Ok::<_, Infallible>(respond(req, context).await) });
    let connection = http1::Builder::new()
        .keep_alive(false)
        .half_close(true)
        .max_buf_size(32 * 1024)
        .timer(TokioTimer::new())
        .header_read_timeout(Duration::from_secs(10))
        .serve_connection(TokioIo::new(tls), service);
    tokio::select! {
        _ = context.stop.cancelled() => Ok(()),
        result = connection => result,
    }
}

async fn respond(mut req: Request<Incoming>, context: RequestContext<'_>) -> Response<Body> {
    let mut hosts = req.headers().get_all(HOST).iter();
    let valid_host = hosts.next().is_some_and(|host| {
        let expected_port = format!("{}:{}", context.hostname, context.public_port);
        let host = host.as_bytes();
        host.eq_ignore_ascii_case(context.hostname.as_bytes())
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

    if context.edge {
        return account(&req, context.token);
    }
    let Some(tunnel) = context.publishers.route(context.hostname) else {
        return response(StatusCode::NOT_FOUND, json!({"error": "share not found"}));
    };
    if !strip_hop_headers(req.headers_mut()) {
        return response(
            StatusCode::BAD_REQUEST,
            json!({"error": "invalid Connection header"}),
        );
    }
    req.headers_mut()
        .insert(CONNECTION, HeaderValue::from_static("close"));
    req.headers_mut().remove("expect");
    *req.version_mut() = Version::HTTP_11;

    let pipe = match tunnel.open(context.remote) {
        Ok(pipe) => pipe,
        Err(OpenError::Capacity) => {
            return response(
                StatusCode::SERVICE_UNAVAILABLE,
                json!({"error": "visitor capacity exhausted"}),
            );
        }
        Err(OpenError::Unavailable) => {
            return response(StatusCode::NOT_FOUND, json!({"error": "share not found"}));
        }
    };
    let Ok((mut send, connection)) = client::Builder::new()
        .max_buf_size(32 * 1024)
        .handshake(TokioIo::new(pipe))
        .await
    else {
        return bad_gateway();
    };
    tokio::spawn(async move {
        let _ = connection.await;
    });
    match send.send_request(req).await {
        Ok(res) if res.status() != StatusCode::SWITCHING_PROTOCOLS => {
            let (mut parts, body) = res.into_parts();
            if !strip_hop_headers(&mut parts.headers) {
                return bad_gateway();
            }
            parts
                .headers
                .insert(CONNECTION, HeaderValue::from_static("close"));
            Response::from_parts(parts, body.boxed_unsync())
        }
        _ => bad_gateway(),
    }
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
    let forwarded: Vec<_> = headers
        .keys()
        .filter(|name| name.as_str() == "forwarded" || name.as_str().starts_with("x-forwarded-"))
        .cloned()
        .collect();
    for name in forwarded {
        headers.remove(name);
    }
    true
}

fn account(req: &Request<Incoming>, token: &Token) -> Response<Body> {
    if req.method() != Method::GET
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

fn bad_gateway() -> Response<Body> {
    response(
        StatusCode::BAD_GATEWAY,
        json!({"error": "upstream unavailable"}),
    )
}

fn response(status: StatusCode, value: serde_json::Value) -> Response<Body> {
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "application/json")
        .header(CONNECTION, "close")
        .body(
            Full::new(Bytes::from(value.to_string()))
                .map_err(|never| match never {})
                .boxed_unsync(),
        )
        .unwrap()
}
