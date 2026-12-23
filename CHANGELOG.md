# Changelog

## 0.1.0 (unreleased)

- Accept stock Kiri Share publishers with TLS ALPN, a self-managed token, and the account status API.
- Issue ephemeral wildcard HTTPS URLs with five independent shares verified using the same token.
- Stream HTTP/1.1 requests and responses with bounded flow control. Support SSE, WebSocket upgrades, and Kiri's local `--auth`.
- Enforce per-process infrastructure limits and expose health, readiness, and authenticated metrics.
- Provide a non-root Docker image, Compose configuration, generated-CA test suites, and deployment and operations guides.
