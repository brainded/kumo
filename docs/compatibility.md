# Kiri compatibility

The source baseline is [Kiri 5a82d85](https://github.com/libracoder/kiri/tree/5a82d857bfa58e1fe6ce03f87342c3c5a1ceb9f6). The protocol crate has an Apache-2.0 workspace licence, uses Rust edition 2024, and brings in RustCrypto HMAC and SHA-2 for optional attestation. Cargo can resolve the package from a pinned Git revision without building the client or needing a sibling checkout. Kumo reuses the frame codec and leaves attestation and extra lanes disabled through the documented negotiation.

| Client behavior | Kumo behavior |
| --- | --- |
| Kiri dials `KIRI_SHARE_SERVER` and verifies its DNS name. `KIRI_SHARE_CONNECT` can override the socket address. | Loopback tests use the connect override while preserving the certificate name, SNI and HTTP Host. Visitor tests can use a client-side DNS override. |
| Kiri merges `KIRI_SHARE_CA` with its usual trust roots. | Tests generate an isolated CA and an edge certificate with edge and wildcard SANs. |
| The account API sends a bare Host even on a custom port, reads to EOF, and uses a separate TLS connection. | The edge accepts the bare hostname and closes the HTTP connection after the response. |
| A refusal is terminal. An EOF or reconnect-enabled Goodbye is retried. The issued first label becomes the next requested name. | Capacity closes without a refusal. A reconnect with the issued label reclaims the same hostname. Kumo verifies the label's keyed tag and treats other names as hints. |
| `--name` may trigger the cloud-style reservation request. | Use `--name demo --no-reserve`. Bare targets work with no naming flags. |
| A zero Welcome window becomes 256 KiB. Kiri can return credit in batches and stop granting it after EOF. | Each direction carries independent credit. Residual unacknowledged bytes at teardown are expected. |
| Kiri dials the local service after Open. It can Reset when the target is unreachable. | The gateway returns 502 if the stream fails before response headers. |
| Kiri's `--auth` parses the request locally and consumes Basic credentials. The FakeEdge tests exercise headers, rejected upgrades, chunk boundaries and half-close behavior. | Kumo delegates every credential check to Kiri. It preserves Authorization on visitor requests unless the visitor has an unlock cookie, and replaces Kiri's exact challenge with a passcode form for browser navigation. |
| Kiri treats a nonnumeric tunnel quota as unlimited. | The edge sends `null` for `limits.tunnels` and enforces configurable infrastructure limits independently. |

Source review covers configuration, API requests and response rendering, reconnect handling, feature negotiation, the stream paths with and without local authentication, protocol framing, optional attestation, and FakeEdge. FakeEdge drives Kiri's internal session loop and cannot establish CLI compatibility by itself. The release test runs the installed, unmodified CLI and records its version separately from the source baseline.

The stock macOS CLI `kiri 0.3.4` passed the authenticated text and JSON status commands and emitted a live share URL over loopback with the generated CA. The simulated publisher covered refusal, framing, ping/pong, and shutdown.

The same CLI forwarded a loopback HTTPS request byte-for-byte for the response body, preserving the path, query and visitor Host. SNI/Host mismatch returned 400, an unknown share returned 404, and an unreachable application returned 502. A visitor that omitted ALPN could also reach the share.

Five stock CLI sessions used the same token and preferred name against separate local services. Twenty concurrent requests returned the appropriate service markers. The configured sixth publisher was refused by closing its connection without a terminal protocol refusal. Stopping one live share removed only its route. All four remaining routes continued to serve concurrent visitors.

Stock Kiri 0.3.4 passed GET, POST, PUT, PATCH, DELETE and HEAD, 10 MiB binary download and upload verification, chunked request and response bodies, progressive SSE, authenticated and unauthenticated WebSocket echo, and concurrent traffic while a visitor stalled. An abrupt visitor disconnect released the only configured stream slot. With `--auth`, missing and wrong credentials returned 401 before reaching the app, and correct credentials were stripped before forwarding. A simulated publisher verified an EOF-delimited response and protocol half-close.

A running stock Kiri session reconnected after Kumo restarted and served the application at the same URL. Simulated clients verified socket and header deadlines, invalid credit and stream Reset, route removal, and rejection of the old token after rotation.

The Docker Compose test built Kumo on Linux with only the project build context, served as UID 65532 with read-only mounts and filesystem, and carried a request through stock Kiri on the published loopback port. The client and visitor both used the generated CA.

`kumo connect` relies on Kiri reading `server` and `token` from `~/.kiri/share.json`. A Kiri CLI built from the source baseline used that file for its status and a live share. The desktop app reads the same file in that source, but has not been tested with it.

The final Compose run also verified container-name resolution with stock Kiri 0.3.4. Kiri found a running BusyBox HTTP container through its engine socket and forwarded the published local port to the Kumo HTTPS URL.
