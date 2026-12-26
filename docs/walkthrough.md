# Walkthrough: run Kumo on Vultr and share containers

This guide goes from an empty Vultr account to local containers shared at public HTTPS addresses. It uses Vultr for the server, Namecheap for DNS, and a Mac with Kiri as the publishing machine. Other providers work the same way as long as TCP 443 reaches Kumo without a TLS-terminating proxy. The [deployment guide](deployment.md) is the provider-neutral reference.

Replace these example values throughout:

| Example | Meaning |
| --- | --- |
| `203.0.113.10` | Your server's public IPv4 address |
| `edge.example.net` | The name Kiri connects to |
| `share.example.net` | The parent of every share address |

You need a domain, a Vultr account with billing set up, and a checkout of this repository.

## 1. Create an SSH key

On the Mac:

```sh
ssh-keygen -t ed25519 -f ~/.ssh/kumo_vultr -C kumo-deploy
ssh-add --apple-use-keychain ~/.ssh/kumo_vultr
ssh-add -l
```

Save the passphrase in a password manager, because it cannot be recovered. Give the full path as shown. A bare filename puts the private key in the current directory, which may be a Git checkout.

Print the public key and add it in Vultr under **Orchestration → SSH Keys**:

```sh
cat ~/.ssh/kumo_vultr.pub
```

## 2. Create the server

In Vultr, choose **Compute → Create Instance** with these settings:

| Setting | Value |
| --- | --- |
| Type and plan | Shared CPU, `vc2-1c-2gb` (1 vCPU, 2 GB). It cost $10 a month in December 2026. |
| Location | The one closest to you |
| Image | Ubuntu 24.04 LTS |
| SSH key | The key from step 1 |
| Automatic backups | Optional. Kumo stores no share data, but the token, certificate and configuration live on this server. |

Check the total before you deploy. Vultr charges for the instance until you destroy it, even while it is stopped.

When it is running, note the IPv4 address and log in:

```sh
ssh -i ~/.ssh/kumo_vultr root@203.0.113.10
```

The first login shows the server's fingerprint and asks whether to trust it. To check it, open the instance's console in Vultr, log in there, and compare:

```sh
ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
```

SSH then remembers the server in `~/.ssh/known_hosts`. Save the fingerprint with your other server notes too, so you can recognise the server from another computer or if that file is lost. Reinstalling the server changes it.

## 3. Add the DNS records

In Namecheap, open **Domain List → Manage → Advanced DNS** and add two records. The Host column takes only the part before your domain.

| Type | Host | Value |
| --- | --- | --- |
| A Record | `edge` | `203.0.113.10` |
| A Record | `*.share` | `203.0.113.10` |

Check that both names return the server's address. Any label works for the wildcard.

```sh
dig +short edge.example.net @1.1.1.1
dig +short test.share.example.net @1.1.1.1
```

## 4. Prepare the server

On the server:

```sh
apt-get update
apt-get install -y docker.io docker-compose-v2 docker-buildx certbot
ufw allow 443/tcp
ufw status
```

The Vultr Ubuntu image starts with `ufw` enabled and only port 22 open. If yours reports `inactive`, run `ufw allow 22/tcp` before `ufw enable` so you keep SSH access.

## 5. Copy and build Kumo

From the repository on the Mac, copy the committed code. Uncommitted changes and untracked files are left out.

```sh
git archive --format=tar HEAD | \
  ssh -i ~/.ssh/kumo_vultr root@203.0.113.10 'mkdir -p /opt/kumo && tar -x -C /opt/kumo'
```

On the server, create the configuration and build the image. In the `sed` command, change only `YOUR_DOMAIN` and leave `example\.net` as it is, because it matches the text in the example file.

```sh
cd /opt/kumo
cp .env.example .env
sed 's/example\.net/YOUR_DOMAIN/' kumo.example.toml > kumo.toml
head -4 kumo.toml
docker compose build
```

The first build takes about five minutes on one vCPU. It can sit without output for a few minutes while it compiles the cryptography library.

## 6. Get the certificate

One Let's Encrypt certificate covers both names. Wildcards require DNS validation, so Certbot asks for two TXT records. On the server:

```sh
certbot certonly --manual --preferred-challenges dns \
  --cert-name kumo-edge \
  -d edge.example.net -d '*.share.example.net'
```

For each prompt, add a **TXT Record** in Namecheap with the value Certbot prints:

| Certbot asks for | Namecheap host |
| --- | --- |
| `_acme-challenge.edge.example.net` | `_acme-challenge.edge` |
| `_acme-challenge.share.example.net` | `_acme-challenge.share` |

Before you press Enter, check from another terminal that the value is live:

```sh
dig +short TXT _acme-challenge.edge.example.net @dns1.registrar-servers.com
dig +short TXT _acme-challenge.share.example.net @dns1.registrar-servers.com
```

You can delete both TXT records once the certificate is issued. Certbot may say it has scheduled automatic renewal, but that does not work for this manual method. See [Renew the certificate](#renew-the-certificate).

## 7. Start Kumo

On the server, install the certificate and create the publisher token:

```sh
cd /opt/kumo
install -d -o root -g 65532 -m 0750 tls secrets
install -o root -g 65532 -m 0640 \
  /etc/letsencrypt/live/kumo-edge/fullchain.pem tls/fullchain.pem
install -o root -g 65532 -m 0640 \
  /etc/letsencrypt/live/kumo-edge/privkey.pem tls/key.pem

token_tmp="$(mktemp)"
openssl rand -hex 32 > "$token_tmp"
install -o root -g 65532 -m 0640 "$token_tmp" secrets/kumo_token
rm "$token_tmp"

docker compose up -d
docker compose logs --tail=20 kumo
```

The log should show `listening`. From the Mac, check the public address:

```sh
curl --fail https://edge.example.net/readyz
```

It returns `{"status":"ready"}`.

## 8. Connect Kiri

On the Mac, copy the token into a file only you can read:

```sh
(umask 077; mkdir -p ~/.config/kumo
 ssh -i ~/.ssh/kumo_vultr root@203.0.113.10 'cat /opt/kumo/secrets/kumo_token' \
   > ~/.config/kumo/token)
```

Then point one terminal at Kumo:

```sh
export KIRI_SHARE_SERVER=edge.example.net
export KIRI_SHARE_CONFIG="$HOME/.kiri/kumo.json"
export KIRI_SHARE_TOKEN="$(cat "$HOME/.config/kumo/token")"
kiri share status
```

The status should name `edge.example.net`. If it names `edge.runkiri.com`, that terminal is using Kiri Cloud.

These settings last until you close that terminal, and every program you start from it can read the token. Other terminals and the Kiri app keep using Kiri Cloud. The separate `KIRI_SHARE_CONFIG` leaves an existing Kiri Cloud sign-in alone.

### Use Kumo in every terminal

To make the change permanent and give the token only to `kiri`, define a shell function instead of exporting the variables. Save this as `~/.config/kumo/kiri.zsh`:

```sh
kiri() {
  KIRI_SHARE_SERVER=edge.example.net \
  KIRI_SHARE_CONFIG="$HOME/.kiri/kumo.json" \
  KIRI_SHARE_TOKEN="${KUMO_USER:+${KUMO_USER}:}$(cat "$HOME/.config/kumo/token")" \
  command kiri "$@"
}
```

Load it from `~/.zshrc`, then open a new terminal:

```sh
echo 'source "$HOME/.config/kumo/kiri.zsh"' >> ~/.zshrc
```

If several people use the server, each can add `export KUMO_USER=their-github-username` to `~/.zshrc` to put [their name in their URLs](deployment.md#usernames-in-urls). Leave it unset otherwise.

Run `command kiri share ...` when you want Kiri Cloud. Scripts do not read `~/.zshrc`, so set the variables in the script instead. Remove the line from `~/.zshrc` to undo the change.

### Use Kumo in the Kiri app

The app does not read your shell settings. Quit it, then reopen it with the variables:

```sh
open --env KIRI_SHARE_SERVER=edge.example.net \
  --env KIRI_SHARE_CONFIG="$HOME/.kiri/kumo.json" \
  --env KIRI_SHARE_TOKEN="${KUMO_USER:+${KUMO_USER}:}$(cat "$HOME/.config/kumo/token")" \
  /Applications/Kiri.app
```

`open` ignores the variables if the app is already running. Containers keep running while the app is closed, unless you have set Kiri to stop them when it quits. The app returns to Kiri Cloud the next time it starts without these variables, including after you restart the Mac.

With Kiri 0.3.4, the Share page still says "Kiri Cloud" and "Signed in with GitHub" when it is using Kumo. Look at the figures instead: Kumo reports no monthly cap and no speed limit. The address of a share also tells you which server it uses. Kumo's end in your share domain and Kiri Cloud's end in `.runkiri.cloud`.

## 9. Share containers

A container must publish a port. This starts a small one to try:

```sh
docker run -d --rm --name hello -p 127.0.0.1::80 busybox:1.37.0 \
  sh -c 'mkdir /w; echo hello > /w/index.html; exec httpd -f -p 80 -h /w'
kiri share hello
```

Open the address Kiri prints, ideally from a phone on mobile data so the visit comes from another network. The browser first shows a notice from Kumo, or a passcode form if you used `--auth`.

Test in a browser to see what visitors see. `curl` skips the notice, and gets a 401 from a share with `--auth` unless you pass the credentials with `-u`. [Visitor pages](security.md#visitor-pages) explains the difference.

| Goal | Command |
| --- | --- |
| Share a container by name | `kiri share hello` |
| Share a local port | `kiri share 3000` |
| Suggest the start of the address | `kiri share hello --name demo --no-reserve` |
| Require a password | `kiri share hello --auth PASSWORD` |
| Require a username and password | `kiri share hello --auth USER:PASS` |
| Stop sharing | Ctrl-C |

Run each share in its own terminal, using the function or variables from step 8. Anyone with the address can open a share unless you use `--auth` or the application has its own login. A running share keeps its address through reconnects and Kumo restarts. Stopping it and starting it again gives a new address.

Remove the test container with `docker stop hello`.

## Day-to-day operation

Run these in `/opt/kumo` on the server.

| Task | Command |
| --- | --- |
| Status | `docker compose ps` |
| Follow the log | `docker compose logs -f kumo` |
| Restart | `docker compose restart kumo` |
| Certificate expiry | `openssl x509 -in tls/fullchain.pem -noout -enddate` |

### Renew the certificate

Shares stop working for visitors when the certificate expires, so set a reminder a few weeks ahead. Repeat step 6 with the new TXT values, then install the files and reload. Running shares stay connected.

```sh
cd /opt/kumo
install -o root -g 65532 -m 0640 \
  /etc/letsencrypt/live/kumo-edge/fullchain.pem tls/fullchain.pem
install -o root -g 65532 -m 0640 \
  /etc/letsencrypt/live/kumo-edge/privkey.pem tls/key.pem
docker compose kill -s HUP kumo
docker compose logs --tail=5 kumo
```

The log should report `TLS certificate reloaded`. To automate renewal, use a DNS provider with a Certbot plugin and put these commands in a deploy hook.

### Update Kumo

Restarting Kumo briefly interrupts running shares. On the Mac, check whether there are any:

```sh
curl -sS -H "Authorization: Bearer $(cat ~/.config/kumo/token)" \
  https://edge.example.net/metrics | grep '^kumo_active_sessions'
```

On the server, keep the current image so you can go back to it:

```sh
docker tag kumo:local kumo:previous
```

Repeat the `git archive` command from step 5 on the Mac. The configuration, certificate and token are not in the archive, so they stay in place. Then, on the server, build before you restart. The old version keeps serving during the build, which can take about six minutes on one vCPU.

```sh
cd /opt/kumo
docker compose build && docker compose up -d
docker compose logs --tail=5 kumo
```

The log should show `listening`. Shares reconnect at the same addresses when the new container starts. From the Mac, repeat the `readyz` check from step 7 and open a share.

To go back to the previous version, run this on the server:

```sh
cd /opt/kumo
docker tag kumo:previous kumo:local
docker compose up -d --no-build
```

This restores the program, not the source files or `kumo.toml`. Remove any setting you added for the new version first, because an older Kumo refuses to start with settings it does not know. If that version is too old to accept usernames, also unset `KUMO_USER` and restart your shares, because it refuses the combined credential.

### Remove the server

Destroy the instance in Vultr to stop the charges, and delete the two A records.

## Problems you may run into

| Problem | What to do |
| --- | --- |
| Vultr says `Failed to add SSH Key` or its order page stays empty | The console may be responding slowly. Reload and try again after a few minutes. |
| `Permission denied (publickey)` | Run `ssh-add -l` to check the key is loaded. Check that the instance was created with that key. |
| You lost the key's passphrase | Create a new key, add it to Vultr, and use **Settings → Reinstall SSH Keys** on the instance. This **erases the server** and keeps its IP address. If you can still log in another way, add the new key to `~/.ssh/authorized_keys` instead. |
| SSH warns that the host key changed | Expected after a reinstall. Run `ssh-keygen -R 203.0.113.10`, connect again, and check the new fingerprint as in step 2. If you did not reinstall, stop and find out why. |
| `curl` reaches the edge but a monitoring tool cannot connect | The edge name requires clients to offer `http/1.1` through ALPN. Some older clients do not, including Python 3.9's `urllib`. Share addresses do not have this requirement. |
| `kiri share` says you are not signed in to `edge.runkiri.com` | That terminal is using Kiri Cloud. Use the function or variables from step 8. |
| A share address ends in `.runkiri.cloud` | It went through Kiri Cloud. For the app, quit it and [reopen it with the Kumo settings](#use-kumo-in-the-kiri-app). |

The [deployment guide](deployment.md#troubleshooting) covers visitor error codes and Compose failures.
