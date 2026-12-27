# Changelog

## 0.2.0 (2026-12-27)

- Add `kumo connect`, which prints a script that saves the server and token as Kiri's sign-in and keeps a copy of the previous one.
- Publish a prebuilt image for amd64 and arm64 with each release. Compose now uses it by default and builds from source when it cannot download it.

## 0.1.0 (2026-12-26)

- Accept stock Kiri Share publishers with TLS ALPN, a self-managed token, and the account status API.
- Issue ephemeral wildcard HTTPS URLs with five independent shares verified using the same token.
- Stream HTTP/1.1 requests and responses with bounded flow control. Support SSE, WebSocket upgrades, and Kiri's local `--auth`.
- Enforce per-process infrastructure limits and expose health, readiness, and authenticated metrics.
- Return an issued URL to its publisher on reconnect and replace stale sessions that no longer answer.
- Reload the TLS certificate on SIGHUP without interrupting shares.
- Release a visitor's stream when it disconnects, and fail interrupted responses instead of ending them cleanly.
- Limit streams per share and connections per address, and reserve connections for publishers.
- Provide a non-root Docker image, Compose configuration, generated-CA test suites, and deployment and operations guides.
- Show browsers a passcode form for shares published with `--auth`, and remember the passcode in an encrypted cookie for 12 hours.
- Show browsers a notice before a share without a passcode, and a page when a share is offline. Clients can skip the notice with the `kumo-skip-warning` header.
- Accept a username with the token, as `USER:TOKEN`, and put it in that publisher's URLs.
- Add an optional `abuse_contact` setting for "Report abuse" links.
- Add a walkthrough for running Kumo on Vultr and sharing local containers.
- Document using Kumo from the Kiri app and every terminal, and updating with a way back.
- Count refused connections and requests by reason in `/metrics` and in a log summary each minute.
- Name the setting and the reason in configuration errors, and warn when every local user can read the token or key file.
- Reject a notice form that never arrives in full, and unlock cookies dated in the future.
