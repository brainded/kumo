#!/usr/bin/env python3
"""Build and exercise the non-root Kumo Compose service on loopback."""

import argparse
import json
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import tempfile
from urllib.parse import urlsplit

from loopback import DOMAIN, EDGE, Fixture, eventually, https, kiri_environment, local_http, share

REPO = Path(__file__).resolve().parents[1]


def named_container(fixture, kiri, engine_socket, name):
    subprocess.run([
        "docker", "run", "-d", "--rm", "--name", name,
        "-p", "127.0.0.1::8080", "busybox:1.37.0", "sh", "-c",
        "mkdir -p /www && printf 'named-container\n' > /www/index.html && "
        "exec httpd -f -p 8080 -h /www",
    ], check=True, stdout=subprocess.DEVNULL)
    try:
        with share(fixture, kiri, name, engine_socket=engine_socket) as url:
            parsed = urlsplit(url)
            eventually(lambda: https(fixture, parsed.hostname, host=parsed.netloc)[2] == b"named-container\n")
    finally:
        subprocess.run(["docker", "stop", name], check=True, stdout=subprocess.DEVNULL)
    print("Compose: stock Kiri shared a running container by name")



def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--skip-build", action="store_true")
    parser.add_argument("--kiri", type=Path)
    parser.add_argument("--engine-socket", type=Path, help="also share a container by name via this engine socket")
    args = parser.parse_args()
    if args.engine_socket and not args.kiri:
        parser.error("--engine-socket requires --kiri")
    scratch = REPO / "target"
    scratch.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="compose-smoke-", dir=scratch) as temp:
        root = Path(temp)
        fixture = Fixture(root, REPO / "target" / "release" / "kumo")
        with socket.socket() as slot:
            slot.bind(("127.0.0.1", 0))
            fixture.port = slot.getsockname()[1]
        for folder, mounts in [
            ("tls", [("server.pem", "fullchain.pem"), ("server.key", "key.pem")]),
            ("secrets", [("token", "kumo_token")]),
        ]:
            (root / folder).mkdir()
            for source, target in mounts:
                path = root / folder / target
                shutil.copyfile(root / source, path)
                path.chmod(0o644)  # Isolated, ephemeral test key and token.
        fixture.config.write_text(
            f'edge_host = "{EDGE}"\nshare_domain = "{DOMAIN}"\n'
            'cert_file = "/run/tls/fullchain.pem"\nkey_file = "/run/tls/key.pem"\n'
            'token_file = "/run/secrets/kumo_token"\n'
        )
        env = fixture.env | {
            "KUMO_BIND_ADDRESS": "127.0.0.1",
            "KUMO_HTTPS_PORT": str(fixture.port),
            "KUMO_CONFIG_PATH": str(fixture.config),
            "KUMO_TLS_DIR": str(root / "tls"),
            "KUMO_SECRETS_DIR": str(root / "secrets"),
            "KUMO_IMAGE": "kumo:loopback-smoke",
        }
        project = "kumo-loopback-" + secrets.token_hex(4)

        def compose(*args, **opts):
            return subprocess.run(
                ["docker", "compose", "--env-file", "/dev/null", "-p", project, *args],
                cwd=REPO, env=env, check=True, **opts,
            )

        compose("config", "--quiet")
        if not args.skip_build:
            compose("build")

        def ready():
            try:
                return https(fixture, EDGE, "/readyz")[0] == 200
            except OSError:
                return False

        try:
            compose("up", "-d", "--no-build")
            eventually(ready, seconds=20)
            uid = compose("exec", "-T", "kumo", "id", "-u", capture_output=True).stdout.strip()
            assert uid == b"65532", uid
            container = compose("ps", "-q", "kumo", capture_output=True).stdout.decode().strip()
            def inspect(template):
                return subprocess.check_output(["docker", "inspect", "--format", template, container],
                                               cwd=REPO, env=env)
            assert inspect("{{.HostConfig.ReadonlyRootfs}}").strip() == b"true"
            mounts = json.loads(inspect("{{json .Mounts}}"))
            assert {mount["Destination"] for mount in mounts if not mount["RW"]} == {
                "/etc/kumo/kumo.toml", "/run/tls", "/run/secrets",
            }
            auth = [("Authorization", f"Bearer {fixture.token}")]
            assert https(fixture, EDGE, "/v1/whoami", headers=auth)[0] == 200
            script = compose("exec", "-T", "kumo", "kumo", "connect", "--config", "/etc/kumo/kumo.toml", capture_output=True).stdout
            assert f"{EDGE}:{fixture.port}".encode() in script
            if args.kiri:
                kiri = args.kiri.resolve()
                result = subprocess.check_output(
                    [kiri, "share", "status", "--json"], env=kiri_environment(fixture), timeout=8,
                )
                assert json.loads(result)["signed_in"]
                with local_http("container") as port, share(fixture, kiri, port) as url:
                    parsed = urlsplit(url)
                    assert parsed.port == fixture.port, url
                    status, _, body = https(fixture, parsed.hostname, host=parsed.netloc)
                    assert (status, body) == (200, f"container / {parsed.netloc}".encode())
                if args.engine_socket:
                    named_container(fixture, kiri, args.engine_socket.resolve(), project + "-app")
            print("Compose: loopback port, read-only mounts, UID 65532, readiness and authentication passed")
            if args.kiri:
                print("Compose: stock Kiri served HTTPS through the container on the configured public port")
        except BaseException:
            compose("logs", "--no-color")
            raise
        finally:
            compose("down")


if __name__ == "__main__":
    main()
