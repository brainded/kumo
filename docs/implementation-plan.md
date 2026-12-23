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
| 8 | Run release gates and publish local release documentation | Pending |

Work from the specification baseline on `feat/kumo-server`. Verify each gate and commit each completed phase. Exercise protocol rejection paths with a simulated publisher and check interoperability separately with the installed Kiri CLI. All test listeners bind to loopback.
