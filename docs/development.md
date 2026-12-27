# Local development

Use Rust 1.96 or newer with rustfmt and Clippy, Python 3, and OpenSSL. Cargo resolves the pinned protocol crate directly from upstream. A Kiri binary is optional for the simulated suite and required for stock-client interoperability checks.

```sh
cargo fmt --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked --all-features
cargo build --locked --release
python3 tests/loopback.py
python3 tests/loopback.py --kiri "$(command -v kiri)"
```

The Python suite creates an ephemeral CA, wildcard certificate, private operator token and isolated Kiri configuration. The optional stock-client matrix launches publishers and local HTTP services on loopback. `KIRI_SHARE_CONNECT` changes the TCP destination without changing TLS SNI. Visitor sockets dial loopback and send the allocated SNI and Host directly. The suite needs no DNS edits or Kiri Cloud credentials.

For a manual HTTPS check with a configured local instance, send the live share's name as SNI and Host using curl's `--resolve` and trust the test CA with `--cacert`. Configure `public_port` to the externally visible port for the instance.

The Compose smoke test launches its own loopback-bound service and removes the test container and network when it exits.

```sh
python3 tests/compose-smoke.py --kiri "$(command -v kiri)"
```

Use `--skip-build` to reuse the locally built smoke-test image. On a machine running Kiri's Docker engine, provide its socket with `--engine-socket` to also start a disposable HTTP container and share it by name.

```sh
python3 tests/compose-smoke.py --kiri "$(command -v kiri)" \
  --engine-socket "$HOME/.kiri/run/docker.sock"
```

Pushing a `v` tag that matches the version in `Cargo.toml` runs the Compose smoke test on amd64 and arm64, then publishes the image. A prerelease tag such as `v0.2.0-rc.1` does not move `latest`.

Run the release dependency checks with [cargo-deny](https://embarkstudios.github.io/cargo-deny/).

```sh
cargo deny --locked check advisories licenses sources
```
