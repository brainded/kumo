# Kumo v0.1 specification

**Status** Implemented for v0.1.0 · **Target** One operator, one public server, unmodified Kiri CLI

## Outcome

An operator can run five or more simultaneous shares with one Kumo token, receive a distinct public HTTPS URL for each, and stop one without interrupting the others. The local machine opens only outbound connections. Kumo operates independently of Kiri Cloud.

A **share** is a registered public hostname backed by one Kiri TLS session. A **stream** carries one visitor connection within that session. Many visitors can use a single share.

## Operator experience

Deploy a single Rust process on a VPS. Provide a container image and a Compose example with read-only mounts for secrets and certificates. The operator provisions DNS and renews certificates externally. Send SIGHUP to reload the certificate and key. Restart Kumo to load other changes in v0.1.

| Proposed server setting | Example | Meaning |
| --- | --- | --- |
| `listen` | `0.0.0.0:443` | TCP listener for both protocols |
| `edge_host` | `edge.example.net` | Tunnel and account API hostname |
| `share_domain` | `share.example.net` | Dedicated parent for visitor hostnames |
| `cert_file`, `key_file` | `/run/tls/fullchain.pem`, `/run/tls/key.pem` | PEM chain and private key |
| `token_file` | `/run/secrets/kumo_token` | One operator-generated random token, at least 32 random bytes encoded as hex |
| `public_port` | `443` | HTTPS port in visitor URLs and accepted Host values, independent of the bind port |
| `abuse_contact` | `abuse@example.net` | Optional email address or HTTPS page for "Report abuse" links |
| `max_connections` | `2048` | Combined TLS, publisher, API and visitor connection capacity |
| `stream_idle_secs` | `300` | Idle stream and blocked visitor write timeout in seconds |
| `max_sessions` | `128` | Process capacity, configurable |
| `max_streams` | `1024` | Concurrent visitor streams across all sessions, configurable |
| `max_connections_per_ip` | `256` | Connections per IPv4 address or IPv6 /64, excluding authenticated publishers. Defaults to an eighth of `max_connections` |
| `max_streams_per_share` | `256` | Concurrent visitor streams for one share. Defaults to a quarter of `max_streams` |

Point the edge host and wildcard `*.share.example.net` at the VPS. Supply a certificate covering both names. Keep the edge outside the wildcard. Fail startup for overlapping names, invalid configuration, missing secrets or unusable TLS material. Never start a plaintext fallback. A proxy in front must pass the original TLS connection through to Kumo.

### Client walkthrough

Use a separate shell and config for Kumo. Supply the same private token through a secret manager or protected file. The guard prevents falling back to an existing cloud token.

```sh
export KIRI_SHARE_CONFIG="$HOME/.kiri/kumo.json"
export KIRI_SHARE_SERVER=edge.example.net:443
KIRI_SHARE_TOKEN="$(cat "$HOME/.config/kumo/token")"
export KIRI_SHARE_TOKEN
: "${KIRI_SHARE_TOKEN:?Missing Kumo token}"
kiri share status
kiri share 3000 --name demo --no-reserve --json
```

Expect a live event with a URL such as `https://demo-g7k4p2fr6wm5.share.example.net`. A bare port or container name works without naming flags. Use `--no-reserve` with explicit names to skip Kiri's reservation API. Use `KIRI_SHARE_CA` for a private test CA and `KIRI_SHARE_CONNECT` to override the TCP destination without changing SNI or the API Host. Visitor browsers must also trust the certificate.

**Exposure:** Anyone with the URL can access a share by default. The Kumo token authorizes publishers. Browsers see a notice before a share without a passcode. For visitor authentication use Kiri's local `--auth` option. Kumo terminates HTTPS and can see application data. Only use an edge you trust. Kiri's server override also redirects diagnostic submissions. Kumo rejects them without storing bodies.

## Connection routing

```text
Kiri CLI  ── outbound TLS, kiri-share/1 ──► Kumo ◄── HTTPS ── visitor
   │                                         │
   └── local port or container               └── in-memory hostname → session
```

Select by TLS SNI and ALPN before reading application data.

| SNI | ALPN | Action |
| --- | --- | --- |
| Edge host | `kiri-share/1` | Accept a publisher handshake |
| Edge host | `http/1.1` | Serve account and operational endpoints |
| Single label under share domain, or label and username | `http/1.1` or absent | Route to the live share |
| Other combinations | Any | Reject |

Never negotiate HTTP/2 in v0.1. Match DNS names case-insensitively. Require one HTTP Host matching SNI after allowing a bare hostname or its configured public HTTPS port. Reject missing, duplicate or conflicting authorities before forwarding. Unknown shares return 404, with an offline page for browser navigation. Kumo answers `/.kumo/unlock`, `/.kumo/continue` and its two font paths itself on every share. A visitor request for `/v1/whoami` goes to the shared application only.

## Publisher protocol

Pin the upstream Rust `kiri-share-proto` crate at the revision below. Use its codec and constants. Do not rely on a sibling checkout or Kiri's private build keys.

1. Require `Hello` within 10 seconds of TLS establishment. Check protocol 1 and compare the supplied token in constant time. The credential is `TOKEN` or `USER:TOKEN`. Lowercase the user and replace underscores with hyphens. The result must be a DNS label of at most 39 characters. Treat device, machine, host, target and client as untrusted metadata. Never dial the target from Kumo.
2. Return `Refused` and close for unsupported versions, invalid tokens, invalid usernames, or a user whose `*.USER.` wildcard under the share domain is not in the current certificate. On temporary capacity exhaustion close before Welcome so the client can retry. Never allocate a route before authentication.
3. Lowercase the requested name, replace runs outside ASCII letters and digits with a hyphen, truncate to 40 characters and trim edge hyphens. Fall back to `app`. Append a hyphen and 12 lowercase base32 characters, made of a 30-bit random nonce and a 30-bit HMAC-SHA-256 tag over the prefix and nonce, keyed by the token. The hostname is that label under the share domain, or under `USER.` in the share domain. The username is an unverified claim. Claim the hostname atomically and retry collisions. A requested name with a valid tag was issued earlier, so return it unchanged when vacant. If a session holds it, ping that session and replace it after 5 seconds without a reply. Otherwise issue a new suffix for the same prefix. Any other name is a hint.
4. Send `Welcome` with the public HTTPS URL and the fields below. Write it before publishing the route. Release the hostname on write failure. Skip optional build challenges and extra lanes even when offered.
5. Send `Ping` every 30 seconds and echo peer pings with matching `Pong`. Close a session after 90 seconds without a valid reply. On shutdown stop admissions, send `Goodbye` with reconnect enabled and close sessions.
6. On every exit remove only the departing session's own route, cancel its streams and release capacity. Kiri requests the last issued first label when it reconnects, which reclaims its URL. This also works after a restart with the same token, without stored state.

| Welcome field | Value |
| --- | --- |
| `rate` | 0, no bandwidth quota |
| `remaining` | 18446744073709551615, no transfer quota |
| `warning` | true, browsers see a notice first |
| `domains`, `lane_key` | Empty strings |
| `lanes`, `window` | 0, single connection and default credit |

### Visitor traffic and backpressure

Use a maintained HTTP/1.1 parser. Bind each visitor connection to one route. For v0.1 serve one request per connection with `Connection: close`, except a valid WebSocket upgrade. Reject CONNECT, ambiguous framing and pipelined requests beyond the first. Stream request and response bodies, including chunked transfers. Preserve Host, path, query and Authorization for the local application or Kiri authentication. Remove untrusted forwarding headers. After a successful 101 upgrade relay bytes in both directions.

- Allocate a fresh nonzero u32 stream ID per visitor within a session. Send `Open` with the peer IP before request bytes. Never reuse a live ID.
- Parse length-prefixed frames incrementally. Reject lengths above `MAX_FRAME` (64 KiB) before allocation. Split `Data` into at most 32 KiB payloads.
- Track independent 256 KiB initial credit in each direction per stream. Deduct payload bytes before sending. Grant `Window` only as bytes drain into the destination’s bounded HTTP pipe. Check arithmetic and enforce receive credit. Bound queues and schedule streams fairly so one stalled visitor cannot block other streams or heartbeats.
- `Close` ends one direction after queued data drains. Release after both halves close. `Reset` cancels both directions immediately. Only `Close` ends a response body cleanly. After any other ending, abort the visitor response so a truncated body is detectable. Cancel the stream when the visitor closes its side of the connection. Ignore in-flight frames from allocated streams that already completed or reset. Terminate a session on malformed framing or illegal session messages.
- Return 502 on upstream failure before response headers, otherwise close the visitor connection. Return 503 when the share or process stream capacity is exhausted. Keep connections in reserve for publishers. Bound TLS handshakes, incomplete headers and idle streams with timeouts. Limit headers to 32 KiB and allow 10 seconds to receive them.

## Account API

Support `GET /v1/whoami` on the edge hostname with `Authorization: Bearer <token>`. Use HTTP/1.1, JSON, explicit Content-Length and Connection: close. Return 401 with a generic JSON error for failed authentication and 404 for unsupported routes. Accept the same `USER:TOKEN` credential and return the normalized user as `login`, or `kumo` without one.

Example 200 response at the start of a month:

```json
{
  "login": "kumo",
  "trust": 0,
  "limits": { "tunnels": null, "rate": 0, "warning": true },
  "usage": { "used": 0, "cap": 18446744073709551615 }
}
```

Count Data payload bytes in both directions since the later of process start or the start of the UTC month. This counter is informational and resets on restart. The CLI interprets a nonnumeric tunnel limit as unlimited. Process capacity still applies. Plain `kiri share status` shows limits. Its JSON mode reports sign-in, server and login only.

## Operations and release tests

The edge also serves unauthenticated `GET /healthz` and `GET /readyz` and a bearer-authenticated `GET /metrics`. The metrics expose current connection, publisher and stream counts and the monthly Data byte gauge. The account and operational paths have no special meaning on visitor hostnames. See the [security and operations guide](docs/security.md).

Keep state in memory. Log session lifecycle, aggregate counts and error categories. Never log credentials, request contents, query strings, device identifiers or raw protocol frames. Rotate the token by replacing the secret and restarting. All old sessions end, the previous token must fail and previously issued names are no longer recognized.

Run integration tests against the pinned CLI with a local test CA and local DNS. No test should require a cloud account or public DNS.

| Gate | Passing result |
| --- | --- |
| 1. Handshake | Stock CLI reports signed in and no share quota. Wrong token, unsupported version and timeout leave zero routes. |
| 2. First share | A visitor receives the exact response from a local HTTP service via the URL in the live event. Unknown names and Host mismatches never reach it. |
| 3. Concurrency | Start five shares with the same token and preferred name against distinct services. All URLs differ. Concurrent requests return the correct marker. Stop one and verify 404 there and continued service on the other four. |
| 4. Streaming | Upload and download 10 MiB byte-for-byte. Stall one visitor and confirm another completes. Exercise WebSocket echo, half-close, reset and malformed frames. |
| 5. Authentication | With Kiri `--auth`, missing or wrong credentials never reach the app. Correct credentials work and Kiri strips the password before forwarding. |
| 6. Recovery | Drop the tunnel, restart Kumo, rotate secrets and exhaust configured capacity. Check route cleanup, stable URLs on reconnect, certificate reload, bounded memory and secret-free logs. |

## Deferred work

Exact or reserved names, custom visitor domains, multiple accounts, OAuth, desktop account management, live tunnel listing and revocation, HTTP/2, automatic certificate issuance, extra lanes, build attestation and clustering are outside v0.1.

## Compatibility references

Upstream baseline is libracoder/kiri at `5a82d857bfa58e1fe6ce03f87342c3c5a1ceb9f6`. Kumo's deployment settings, naming policy, limits and timeouts are design choices. Verify interoperability before claiming support for other revisions.

- [Wire format, feature flags and session messages](https://github.com/libracoder/kiri/blob/5a82d857bfa58e1fe6ce03f87342c3c5a1ceb9f6/crates/kiri-share-proto/src/lib.rs)
- [Client configuration and API transport](https://github.com/libracoder/kiri/blob/5a82d857bfa58e1fe6ce03f87342c3c5a1ceb9f6/crates/kiri/src/share.rs#L457-L617)
- [Tunnel negotiation](https://github.com/libracoder/kiri/blob/5a82d857bfa58e1fe6ce03f87342c3c5a1ceb9f6/crates/kiri/src/share.rs#L3004-L3044)
- [Status rendering](https://github.com/libracoder/kiri/blob/5a82d857bfa58e1fe6ce03f87342c3c5a1ceb9f6/crates/kiri/src/share.rs#L3541-L3578)
- [FakeEdge test fixture](https://github.com/libracoder/kiri/blob/5a82d857bfa58e1fe6ce03f87342c3c5a1ceb9f6/crates/kiri/src/share.rs#L4051)
