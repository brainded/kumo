<div align="center">
<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="brand/logo/kumo-logo-on-dark.svg">
    <img src="brand/logo/kumo-logo-on-light.svg" alt="Kumo" width="340">
  </picture>
</h1>
<p>A self-hosted server for Kiri Share, written in Rust.</p>
<p align="center">
  <strong>
    <a href="#start-kumo">Start</a> ·
    <a href="docs/walkthrough.md">Walkthrough</a> ·
    <a href="docs/deployment.md">Deployment</a> ·
    <a href="docs/security.md">Security</a> ·
    <a href="https://github.com/libracoder/kiri">Kiri</a>
  </strong>
</p>
</div>

---

Kumo is an independent, Apache-2.0 self-hosted server for [Kiri](https://github.com/libracoder/kiri) Share. Publish local ports and containers over HTTPS with the existing `kiri share` CLI, your own domain, and one publisher token. Available capacity depends on your server and its configured connection, session, and stream limits.

## Start Kumo

Point the edge hostname and a dedicated wildcard share domain at your VPS. Provide a TLS certificate that covers both, and generate an operator token. The [VPS deployment guide](docs/deployment.md) walks through DNS, Let's Encrypt, secret permissions, Compose, and certificate renewal. For a complete example, follow the [Vultr and Namecheap walkthrough](docs/walkthrough.md).

```sh
cp kumo.example.toml kumo.toml
cp .env.example .env
# Set the domain names and install the certificate, key, and token.
docker compose up -d
```

For a native installation, build with `cargo build --locked --release` and run `kumo serve --config kumo.toml`. Every TOML setting has a same-named uppercase `KUMO_` environment override. For example, `max_sessions` maps to `KUMO_MAX_SESSIONS`. The variables in `.env.example` configure Docker Compose instead.

## Publish a local app

With [Kiri](https://github.com/libracoder/kiri#install) installed and your local service listening on port 3000, use a separate Kiri configuration and the token from your VPS.

```sh
export KIRI_SHARE_SERVER=edge.example.net
export KIRI_SHARE_CONFIG="$HOME/.kiri/kumo.json"
KIRI_SHARE_TOKEN="$(cat "$HOME/.config/kumo/token")"
export KIRI_SHARE_TOKEN
: "${KIRI_SHARE_TOKEN:?Missing Kumo token}"

kiri share status
kiri share 3000 --name demo --no-reserve
```

To tell a team's URLs apart, as in `https://demo-ada-g7k4p2fr6wm5.share.example.net`, see [usernames in URLs](docs/deployment.md#usernames-in-urls).

Open the HTTPS URL that Kiri prints. Run more `kiri share` processes against other local ports or containers with the same token. Visitor traffic is public by default. Use Kiri's `--auth PASSWORD` or `--auth USER:PASS`, or application authentication, when the share should require credentials. Browsers first see a [page from Kumo](docs/security.md#visitor-pages): a notice on open shares, or a passcode form with `--auth`. Tools such as curl skip the notice and use HTTP Basic.

## Compatibility

Kumo supports HTTP/1.1, streaming uploads and downloads, chunked bodies, SSE, and WebSocket upgrades. The local release matrix used unmodified Kiri 0.3.4, including five simultaneous shares and a Docker Compose tunnel for a container shared by name. The [compatibility notes](docs/compatibility.md) describe the pinned protocol revision and test evidence.

A running `kiri share` keeps its URL when it reconnects, including after a Kumo restart with the same token. Starting a new share allocates a new URL. Kumo v0.1 targets one operator and one server. Exact or reserved names, custom visitor domains, multi-user accounts, HTTP/2, certificate automation, and distribution across multiple servers are outside this release.

[Walkthrough](docs/walkthrough.md) · [VPS deployment](docs/deployment.md) · [Local development](docs/development.md) · [Security and operations](docs/security.md) · [Specification](SPEC.md) · [Changelog](CHANGELOG.md) · [Roadmap](docs/roadmap.md) · [License](LICENSE)
