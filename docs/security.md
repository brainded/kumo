# Security and operations

Kumo terminates visitor HTTPS and can read or change application requests and responses. Run it on infrastructure you trust. Keep the publisher token and TLS private key accessible only to the operator and the Kumo process. A publisher holding the token can create shares up to the configured process limits. Any visitor who knows a live URL can use the share unless the operator enables application authentication or Kiri's `--auth`.

Use a dedicated share domain. Applications on wildcard subdomains can set cookies scoped to their parent domain, so the share domain should carry no sensitive cookies or unrelated applications. Keep the edge hostname outside that wildcard. Kumo checks SNI and Host before opening a stream and strips visitor-provided forwarding headers. The application receives the validated visitor authority, path, query and end-to-end headers.

Both protocols share a TLS listener. Allow inbound TCP on the configured public port, with the original TLS connection reaching Kumo. Kumo accepts TLS 1.2 and 1.3, with HTTP/1.1 for HTTPS and `kiri-share/1` for publishers. Kumo checks the configured edge name, wildcard SAN, certificate dates and private key match at startup. Publisher and visitor clients verify the served certificate chain against their configured trust roots.

Generate the token with `openssl rand -hex 32`. The secret file contains the hex value and an optional trailing newline. To rotate it, write a replacement with the same permissions and restart Kumo. Active publishers and routes end, and clients must use the replacement token and receive new URLs. A normal restart with the same token lets stock Kiri reconnect and keep its URL.

Issued labels contain a tag keyed by the token. Any holder of the token can reclaim a released label it knows, so treat the token as authority over every share.

A publisher can send a username in front of the token to put [their name in their URLs](deployment.md#usernames-in-urls). The name is a label for telling shares apart, not an identity. Anyone with the token can use any name, and removing one person means rotating the token for everyone.

Send SIGHUP after replacing the certificate and key files. New connections use the new certificate and existing ones continue. If the files are unusable, Kumo logs the error and keeps the certificate it has.

## Visitor pages

Kumo shows its own pages to browsers that open a share. Requests that are not a page being opened, such as those from curl, webhooks and scripts, pass through without them.

- **Notice.** A share without a passcode opens on a notice that it comes from someone's computer. Continuing sets a cookie that hides the notice for 12 hours on that share. Clients can skip it by sending the `kumo-skip-warning` header.
- **Passcode form.** A share published with `kiri share --auth` opens on a form in place of Kiri's HTTP Basic challenge. It takes the passcode, and a name when the share uses `USER:PASS`.
- **Offline.** A hostname that nobody is publishing returns 404 with a page that says so.

To choose between the notice and the form, Kumo sends the publisher a `HEAD /` request with the user agent `Kumo`. An application without a passcode sees one for each browser visit that shows the notice. Kumo does not forward the visitor's own request until they continue.

Kiri checks the passcode on the publisher's machine. Kumo encrypts what the visitor entered into a cookie and presents it to Kiri on each request, so it keeps no list of passcodes or sessions. The cookie uses AES-256-GCM with a key derived from the publisher token and works only for the hostname that issued it. It expires after 12 hours, when the share's passcode changes, or when the publisher token is rotated. Browsers keep it from scripts, and Kumo removes it before forwarding. Kiri strips the passcode itself before the request reaches the application. If you turn protection off on a live share in the Kiri app, the application can receive the old passcode in the Authorization header from browsers that already unlocked it.

- Neither Kumo nor Kiri limits passcode attempts. Use a long random passcode, such as the output of `openssl rand -base64 18`.
- Kumo answers `/.kumo/unlock`, `/.kumo/continue`, `/.kumo/inter.woff2` and `/.kumo/jetbrains-mono.woff2` itself on every share hostname. Applications cannot use those paths.
- Kiri uses the Authorization header for the share passcode, so an application behind `--auth` cannot receive its own bearer tokens in that header.
- Browsers do not apply credentials written into a link, as in `https://user:password@host/`. Visitors enter them in the form.
- The "Report abuse" links appear only when `abuse_contact` is set.

## Resource limits

| Limit | Default | Behavior |
| --- | --- | --- |
| `max_connections` | 2048 | Includes TLS handshakes, publishers, API requests and visitors. Connections beyond the limit close before TLS. |
| `max_connections_per_ip` | An eighth of `max_connections` (256) | Connections from one IPv4 address or IPv6 /64. Authenticated publishers do not count. Excess connections close before TLS. |
| Publisher reserve | `max_sessions`, at most a quarter of `max_connections` (128) | Connections that HTTP clients cannot use, so publishers can still connect during a visitor surge. |
| `max_sessions` | 128 | Authenticated publisher sessions. Exhaustion triggers a retryable disconnect. |
| `max_streams` | 1024 | Active visitor streams across all publishers. Exhaustion returns 503. |
| `max_streams_per_share` | A quarter of `max_streams` (256) | Active visitor streams for one share. Exhaustion returns 503 for that share. |
| `stream_idle_secs` | 300 | Idle upstream streams and stalled visitor writes. Raise this for applications with long periods of inactivity. |
| TLS handshake, publisher Hello, HTTP headers | 10 seconds each | Incomplete connections close. HTTP header timeout returns 408 when the TLS channel is writable. |
| HTTP request head | 32 KiB, up to 100 headers | Requests that exceed the byte limit return 431. Ambiguous requests are rejected before opening a stream. |
| Publisher heartbeat | Every 30 seconds | Kumo closes a session after 90 seconds without a valid reply. |

The address limit relies on the source address Kumo sees. Behind a TCP load balancer, Docker's userland proxy or rootless Docker, all visitors can appear to share one address. Set `max_connections_per_ip` to `max_connections` in those deployments.

A visitor that closes its connection, or only its sending side, ends its request and releases the stream.

Each active stream has independent 256 KiB receive credit plus bounded HTTP and relay buffers. Window grants follow progress into the bounded HTTP pipe. Flow-control violations close the publisher session, which removes its route and cancels its streams. The limits bound simultaneous allocations. A single publisher link still carries all visitors to its share.

## Operational endpoints

Send these HTTPS requests to the edge hostname. They are independent of paths with the same names on visitor shares. The client must offer `http/1.1` through ALPN, so check that your monitoring tool does.

| Path | Authentication | Purpose |
| --- | --- | --- |
| `GET /healthz` | None | TLS and edge HTTP handler are serving. |
| `GET /readyz` | None | Edge listener is accepting work. |
| `GET /metrics` | Publisher bearer token | Prometheus-format gauges for active connections, publisher sessions, visitor streams and monthly tunnel bytes, and a counter of refusals by reason. |
| `GET /v1/whoami` | Publisher bearer token | Stock Kiri account status and usage. |

The byte gauge counts both directions of tunneled Data. It resets on restart and at the UTC month boundary. Logs are JSON on stderr. They contain lifecycle events and error categories. When Kumo has turned anything away, it logs one `requests refused` summary a minute with a count for each reason, such as `tls=3 stream_limit=12`. Internet scanners cause a steady trickle of `tls` refusals. Kumo also warns at startup if every local user can read the token or key file. Only Kumo emits application logs, including when `RUST_LOG=kumo=debug` is enabled. The server has no request body or request header logging.
