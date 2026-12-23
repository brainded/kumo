# Kumo

Kumo is a proposed self-hosted server for Kiri Share. Run it on a public host you control and use the existing `kiri share` command to publish local services under your own domain.

**Design stage.** No server is available yet. The [v0.1 specification](SPEC.md) defines the first milestone, the wire protocol and the tests for compatibility with Kiri.

The first release targets a single operator on one server. There is no per-account share quota. Available capacity depends on the host and its configured resource limits.

Kumo is an independent project. It requires no Kiri Cloud account.
