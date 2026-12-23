# Security and operations

Kumo terminates visitor HTTPS and can read or change application requests and responses. Run it on infrastructure you trust. Keep the publisher token and TLS private key accessible only to the operator and the Kumo process. A publisher holding the token can create shares up to the configured process limits. Any visitor who knows a live URL can use the share unless the operator enables application authentication or Kiri's `--auth`.

Use a dedicated share domain. Applications on wildcard subdomains can set cookies scoped to their parent domain, so the share domain should carry no sensitive cookies or unrelated applications. Keep the edge hostname outside that wildcard. Kumo checks SNI and Host before opening a stream and strips visitor-provided forwarding headers. The application receives the validated visitor authority, path, query and end-to-end headers.

Both protocols share a TLS listener. Allow inbound TCP on the configured public port, with the original TLS connection reaching Kumo. Kumo accepts TLS 1.2 and 1.3, with HTTP/1.1 for HTTPS and `kiri-share/1` for publishers. Kumo checks the configured edge name, wildcard SAN, certificate dates and private key match at startup. Publisher and visitor clients verify the served certificate chain against their configured trust roots.

Generate the token with `openssl rand -hex 32`. The secret file contains the hex value and an optional trailing newline. To rotate it, write a replacement with the same permissions and restart Kumo. Active publishers and routes end, and clients must use the replacement token. A normal restart with the same token lets stock Kiri reconnect and receive a fresh URL.

## Resource limits

| Limit | Default | Behavior |
| --- | --- | --- |
| `max_connections` | 2048 | Includes TLS handshakes, publishers, API requests and visitors. Connections beyond the limit close before TLS. |
| `max_sessions` | 128 | Authenticated publisher sessions. Exhaustion triggers a retryable disconnect. |
| `max_streams` | 1024 | Active visitor streams across all publishers. Exhaustion returns 503. |
| `stream_idle_secs` | 300 | Idle upstream streams and stalled visitor writes. Raise this for applications with long periods of inactivity. |
| TLS handshake, publisher Hello, HTTP headers | 10 seconds each | Incomplete connections close. HTTP header timeout returns 408 when the TLS channel is writable. |
| HTTP request head | 32 KiB, up to 100 headers | Requests that exceed the byte limit return 431. Ambiguous requests are rejected before opening a stream. |
| Publisher heartbeat | Every 30 seconds | Kumo closes a session after 90 seconds without a valid reply. |

Each active stream has independent 256 KiB receive credit plus bounded HTTP and relay buffers. Window grants follow progress into the bounded HTTP pipe. Flow-control violations close the publisher session, which removes its route and cancels its streams. The limits bound simultaneous allocations. A single publisher link still carries all visitors to its share.

## Operational endpoints

Send these HTTPS requests to the edge hostname. They are independent of paths with the same names on visitor shares.

| Path | Authentication | Purpose |
| --- | --- | --- |
| `GET /healthz` | None | TLS and edge HTTP handler are serving. |
| `GET /readyz` | None | Edge listener is accepting work. |
| `GET /metrics` | Publisher bearer token | Prometheus-format gauges for active connections, publisher sessions, visitor streams and monthly tunnel bytes. |
| `GET /v1/whoami` | Publisher bearer token | Stock Kiri account status and usage. |

The byte gauge counts both directions of tunneled Data. It resets on restart and at the UTC month boundary. Logs are JSON on stderr. They contain lifecycle events and error categories. Only Kumo emits application logs, including when `RUST_LOG=kumo=debug` is enabled. The server has no request body or request header logging.
