# v0.1 implementation checklist

| Phase | Acceptance | Status |
| --- | --- | --- |
| 0 | Reconcile the specification with the pinned Kiri client and define architecture | Complete |
| 1 | Build Rust project and verify a configured TLS listener starts and shuts down | Complete |
| 2 | Authenticate a stock CLI, verify status, and obtain a live URL over loopback | Complete |
| 3 | Fetch a local service over HTTPS through a real CLI tunnel | Complete |
| 4 | Route at least five concurrent shares and isolate cleanup | Complete |
| 5 | Automate HTTP methods, streaming, WebSocket, cancellations and local auth | Complete |
| 6 | Verify timeouts, resource limits, rotation, health and metrics | Complete |
| 7 | Verify Docker and Compose and document deployment | Complete |
| 8 | Run release gates and prepare release documentation | Complete |

The implementation branch starts at specification commit `94b318f`. Verification stayed on loopback.

| Check | Evidence |
| --- | --- |
| Native quality gates | Rust 1.96 formatting and Clippy passed. Five unit tests passed. A clean locked release build passed. |
| Simulated protocol and HTTP | Verified rejection and cleanup, Hello and request deadlines, ping/pong, Goodbye, credit enforcement, half-close, token rotation, and metrics. |
| Unmodified Kiri 0.3.4 | Verified live HTTPS, five independent shares, streaming, WebSocket, authentication, cancellation, and reconstruction of routes on reconnect. |
| Docker Compose | Clean Linux build, loopback visitor traffic on a custom port, non-root UID, read-only mounts and filesystem, and a live URL for a local container shared by name. |
| Dependency review | `cargo deny --locked check advisories licenses sources` passed after replacing the archived PEM wrapper with the maintained rustls API. |
