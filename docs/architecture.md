# Architecture

Kumo is one Tokio process with one rustls listener, a shared publisher token, and an in-memory route table. The Kiri client opens the connection to the local service. Kumo treats the target sent in Hello as metadata and never uses it as a network address.

```mermaid
flowchart LR
    V[HTTPS visitor] --> L[TLS listener]
    K[Kiri CLI] -->|kiri-share/1| L
    K --> A[Local application]
    L -->|Edge HTTP| E[Operator API]
    L -->|Publisher| S[Publisher session]
    L -->|Visitor HTTP| H[HTTP gateway]
    S --> R[In-memory routes]
    H --> R
    H -->|One stream per visitor| S
```

`main` owns the CLI and shutdown signals. `config` validates settings and loads the secret. `server` owns TLS admission, connection limits, and task lifetimes. `protocol` reads and writes upstream frames. `session` authenticates publishers and owns route registration, stream IDs, and heartbeat state. `http` validates and routes HTTP requests. A bounded byte pipe connects the HTTP gateway to each multiplexed stream so HTTP parsing and socket writes cannot block the publisher reader.

```mermaid
sequenceDiagram
    participant K as Kiri CLI
    participant E as Kumo
    participant V as Visitor
    participant A as Local application
    K->>E: TLS on edge hostname with kiri-share/1
    K->>E: Hello with token and preferred name
    E->>E: Authenticate and claim hostname
    E-->>K: Welcome with HTTPS URL
    V->>E: HTTPS request with matching SNI and Host
    E->>K: Open with stream ID and visitor IP
    K->>A: Connect to configured local target
    E->>K: Data within byte credit
    K->>A: Request bytes
    K-->>E: Response Data
    E-->>V: HTTP response
    Note over K,E: Window replenishes credit as bytes drain
    K-->>E: Close or Reset
    Note over K,E: Disconnect releases the route and every stream
```

The TLS ClientHello determines the application protocol. Edge connections require an explicit publisher or HTTP/1.1 ALPN. Visitor connections accept HTTP/1.1 or no ALPN and must match a single label beneath the configured share domain, or a label and a username. No request can move between hosts on an existing connection.

A session reserves a name before sending Welcome and publishes the route after Welcome is written. A registration guard removes the route on every exit. Issued labels carry a keyed tag, so a reconnecting publisher can reclaim its hostname without stored state. If the previous session still holds the name, Kumo pings it and replaces it when it does not answer. Stream IDs increase monotonically for the lifetime of a session. A reader can enqueue at most the receive window per stream and never waits for visitor I/O. Outgoing data is split into protocol-sized frames and sent through the same bounded FIFO as control traffic. Each producer waits for its turn before enqueuing another frame.

The gateway parses both sides as HTTP/1.1, serializes one validated request per stream, and switches to a bidirectional byte relay after a confirmed WebSocket upgrade. Parser and pipe buffers are bounded. Connection, per-address, session, per-share stream, and global stream limits apply independently. HTTP connections leave part of the pool free for publishers. The stream pipe reports an error unless the publisher sent Close, so HTTP framing exposes truncation. A slow stream consumes its own buffer and credit. Publisher TLS failure still drops every stream on that publisher because they share the transport.
