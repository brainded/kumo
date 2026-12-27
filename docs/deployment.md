# Deploy Kumo on a VPS

Use a Linux VPS with Docker Engine, the Docker Compose plugin, and an internet-facing TCP port. The running service uses the files you mount and runs as UID and GID 65532. The [walkthrough](walkthrough.md) applies these steps to a specific server and DNS provider.

## DNS and firewall

Pick an edge name and a dedicated share domain. For the examples below, replace both names with domains you control.

| Record | Type | Value |
| --- | --- | --- |
| `edge.example.net` | A | VPS public IPv4 address |
| `*.share.example.net` | A | Same public IPv4 address |

Use DNS-only records. If you run a TCP load balancer, pass through the original TLS connection so Kumo receives the client SNI and ALPN. Open TCP 443 in your VPS firewall or security group. Publish AAAA records after configuring and testing IPv6 on the same port.

## Certificate

Obtain one certificate with both `edge.example.net` and `*.share.example.net` as subject alternative names. Let's Encrypt uses the DNS-01 challenge for wildcards. Certbot can either use a DNS provider plugin or prompt you to add TXT records manually. [Let's Encrypt challenge types](https://letsencrypt.org/docs/challenge-types/) · [Certbot user guide](https://eff-certbot.readthedocs.io/en/stable/using.html)

For manual DNS validation, install Certbot for your OS and run the following command.

```sh
sudo certbot certonly --manual --preferred-challenges dns \
  --cert-name kumo-edge \
  -d edge.example.net -d '*.share.example.net'
```

Add the requested TXT records and wait for DNS to propagate before continuing each prompt. For automatic renewal use a supported DNS plugin and a deploy hook. Manual certificates require repeating DNS validation unless you set up authentication hooks. [Certbot renewal guide](https://eff-certbot.readthedocs.io/en/stable/using.html#renewing-certificates)

## Install and run

```sh
git clone https://github.com/brainded/kumo.git
cd kumo
cp kumo.example.toml kumo.toml
cp .env.example .env
```

Set `edge_host` and `share_domain` in `kumo.toml`. Compose binds port 8443 inside the container and publishes TCP 443 on the host. To change the public port, set `KUMO_HTTPS_PORT` in `.env` and use that port in the Kiri server address. Compose passes the port to Kumo so visitor URLs include it. See the [Docker Compose service reference](https://docs.docker.com/reference/compose-file/services/).

In the repository directory, install the certificate, key and token.

```sh
sudo install -d -o root -g 65532 -m 0750 tls secrets
sudo install -o root -g 65532 -m 0640 \
  /etc/letsencrypt/live/kumo-edge/fullchain.pem tls/fullchain.pem
sudo install -o root -g 65532 -m 0640 \
  /etc/letsencrypt/live/kumo-edge/privkey.pem tls/key.pem

token_tmp="$(mktemp)"
openssl rand -hex 32 > "$token_tmp"
sudo install -o root -g 65532 -m 0640 "$token_tmp" secrets/kumo_token
rm "$token_tmp"
```

The commands assume a standard rootful Docker daemon. For rootless Docker or user namespace remapping, use host IDs that allow the container's UID or GID 65532 to read the mounted files. Transfer the token to each publishing machine through a protected channel and store it in a file readable only by that user.

```sh
docker compose up -d
docker compose logs --tail=40 kumo
curl --fail https://edge.example.net/readyz
```

Copy renewed certificates into the mounted `tls` directory and reload them without interrupting shares. Use the same command in your Certbot deploy hook, after the two certificate `install` commands above.

```sh
docker compose kill -s HUP kumo
```

The log reports `TLS certificate reloaded`, or the reason Kumo kept the old certificate. To rotate the token, replace `secrets/kumo_token` with a newly generated value using the same permissions, update the publishing machines, and restart. Kumo loads the token and configuration only at process start. See [security and operations](security.md).

## Container image

Each release publishes `ghcr.io/brainded/kumo` for amd64 and arm64, tagged with its version and `latest`. Compose uses `latest` unless you set `KUMO_IMAGE` in `.env`, for example to stay on one version. To update, run `docker compose pull` and `docker compose up -d`.

If Compose cannot download the image, `docker compose up -d` builds it from the source in the repository directory. Run `docker compose build` to choose that yourself. Building needs the Docker Buildx plugin and downloads the Rust toolchain image and locked dependencies.

## Connect Kiri

On a Mac or Linux publishing machine, run this once. It assumes Kumo is in `/opt/kumo` and that you can use Docker on the server.

```sh
ssh you@edge.example.net 'cd /opt/kumo && docker compose exec -T kumo \
  kumo connect --config /etc/kumo/kumo.toml' | sh
kiri share status
kiri share 3000
```

`kumo connect` prints a shell script that contains the publisher token. Piping it to `sh` keeps the token off your screen and out of your shell history. The script saves the server and token in `~/.kiri/share.json`, readable only by you, which Kiri uses by default. It copies an existing Kiri Cloud sign-in to `~/.kiri/share.before-kumo.json` and prints the command that restores it. Add `--user ada` after `kumo.toml` to put a [username in URLs](#usernames-in-urls).

Someone without SSH access needs the script sent through a protected channel, because it holds the token. The script needs a Unix shell and has not been tested on Windows.

### Use environment variables

Variables override the saved sign-in. Use them in CI, or to keep Kiri Cloud as the default. Start a local service on port 3000 and run the following in a separate shell.

```sh
export KIRI_SHARE_SERVER=edge.example.net
export KIRI_SHARE_CONFIG="$HOME/.kiri/kumo.json"
KIRI_SHARE_TOKEN="$(cat "$HOME/.config/kumo/token")"
export KIRI_SHARE_TOKEN
: "${KIRI_SHARE_TOKEN:?Missing Kumo token}"

kiri share status
kiri share 3000
```

Open the live HTTPS URL printed by Kiri. Start additional shares in separate processes with the same token. Use `--name demo --no-reserve` for a preferred name, or `--auth reader:PASSCODE` to require credentials, which browsers enter on Kumo's [passcode form](security.md#visitor-pages). Set `abuse_contact` in `kumo.toml` to an email address or HTTPS page to add "Report abuse" links to the pages Kumo shows visitors. Each publisher process keeps its own share alive.

## Usernames in URLs

People who share one Kumo server can put their name in their URLs, as in `https://demo-ada-g7k4p2fr6wm5.share.example.net`. This needs no server setting, DNS record or certificate change.

Kiri has no username setting, so the name travels in front of the token as `ada:TOKEN`. With `kumo connect`, add `--user ada`. With environment variables, each person sets `KUMO_USER` to their GitHub username. `KUMO_USER` is a convention for this command. Neither Kiri nor Kumo reads it.

```sh
export KUMO_USER=ada
export KIRI_SHARE_TOKEN="${KUMO_USER:+${KUMO_USER}:}$(cat "$HOME/.config/kumo/token")"
kiri share status
```

The status shows the username as the account. Without `KUMO_USER`, URLs carry no name. Kumo lowercases the name and turns the underscore in an enterprise-managed GitHub username into a hyphen. A username longer than 9 characters leaves less than the usual 40 for the share name, down to 10.

Kumo does not verify the name. Anyone with the token can use any name.

## Troubleshooting

| Symptom | Check |
| --- | --- |
| Compose cannot start Kumo | Run `docker compose logs kumo`. Check that the three bind sources exist and the container can read the key and token. |
| TLS fails before Kiri connects | Verify the edge address, DNS, certificate chain and time. A TLS-terminating reverse proxy may remove the publisher ALPN. For a private CA set `KIRI_SHARE_CA`. |
| Status reports an invalid sign-in | Verify the protected token file and the `KIRI_SHARE_SERVER` and `KIRI_SHARE_CONFIG` overrides. Check whether the operator recently rotated the token. |
| Status reports an invalid sign-in only with `KUMO_USER` set | Check that the name is a valid GitHub username and that the server is new enough to accept one. |
| Live URL is unreachable | Verify wildcard DNS, the firewall and the wildcard SAN. The visitor must trust the same chain. |
| Visitor gets 400, 404, 502 or 503 | A 400 indicates an invalid HTTP request or mismatched Host. A 404 indicates an inactive route, which browsers show as "This share is offline". A 502 indicates a local service or tunnel failure. A 503 indicates exhausted stream capacity for the share or the server. |
| Visitors are disconnected during TLS under load | Check whether a proxy hides visitor addresses. If so, raise `max_connections_per_ip`. |
| A monitoring tool cannot connect to the edge | The edge requires the client to offer `http/1.1` through ALPN. |
| A URL changes | A new `kiri share` process or a rotated token allocates a new URL. Reconnects keep the existing one unless another live session holds it. |
