#!/usr/bin/env python3
"""Run Kumo's integration checks with an ephemeral CA and loopback sockets."""

import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import secrets
import select
import ssl
import subprocess
import tempfile
import time

EDGE = "edge.kumo.test"
DOMAIN = "share.kumo.test"


def openssl(*args):
    subprocess.run(["openssl", *map(str, args)], check=True, capture_output=True)


def certificates(root):
    openssl(
        "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
        "-subj", "/CN=Kumo Loopback CA", "-keyout", root / "ca.key",
        "-out", root / "ca.pem",
    )
    openssl(
        "req", "-new", "-newkey", "rsa:2048", "-nodes",
        "-subj", f"/CN={EDGE}", "-keyout", root / "server.key",
        "-out", root / "server.csr",
    )
    extension = root / "san.ext"
    extension.write_text(f"subjectAltName=DNS:{EDGE},DNS:*.{DOMAIN}\n")
    openssl(
        "x509", "-req", "-days", "1", "-in", root / "server.csr",
        "-CA", root / "ca.pem", "-CAkey", root / "ca.key", "-CAcreateserial",
        "-extfile", extension, "-out", root / "server.pem",
    )


def read_line(pipe, seconds=15):
    deadline = time.monotonic() + seconds
    line = bytearray()
    while True:
        remaining = max(0, deadline - time.monotonic())
        if not select.select([pipe], [], [], remaining)[0]:
            raise TimeoutError("timed out waiting for subprocess output")
        byte = os.read(pipe.fileno(), 1)
        if byte in (b"\n", b""):
            return line.decode()
        line.extend(byte)


class Fixture:
    def __init__(self, root, binary):
        self.root = root
        self.binary = binary
        self.token = secrets.token_hex(32)
        self.config = root / "kumo.toml"
        self.token_file = root / "token"
        self.token_file.touch(mode=0o600)
        self.token_file.write_text(self.token + "\n")
        self.config.write_text(
            f'listen = "127.0.0.1:0"\nedge_host = "{EDGE}"\n'
            f'share_domain = "{DOMAIN}"\ncert_file = "server.pem"\n'
            'key_file = "server.key"\ntoken_file = "token"\n'
        )
        self.env = {
            key: val for key, val in os.environ.items() if not key.startswith("KUMO_")
        }
        self.env["RUST_LOG"] = "kumo=info"
        certificates(root)

    def tls_context(self, *alpn):
        context = ssl.create_default_context(cafile=str(self.root / "ca.pem"))
        if alpn:
            context.set_alpn_protocols(alpn)
        return context

    @contextmanager
    def server(self, **overrides):
        env = self.env | overrides
        with subprocess.Popen(
            [self.binary, "serve", "--config", self.config],
            env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
        ) as process:
            try:
                while line := read_line(process.stderr):
                    fields = json.loads(line)["fields"]
                    if fields["message"] == "listening":
                        self.port = int(fields["listen"].rsplit(":", 1)[1])
                        break
                else:
                    raise AssertionError("Kumo exited before listening")
                yield process
            finally:
                if process.poll() is None:
                    process.terminate()
                try:
                    _, stderr = process.communicate(timeout=8)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.communicate()
                    raise
                assert self.token.encode() not in stderr, "token appeared in server logs"
                assert process.returncode == 0, stderr.decode()


def foundation(fixture):
    import socket

    with fixture.server(KUMO_MAX_CONNECTIONS="16"):
        with socket.create_connection(("127.0.0.1", fixture.port), timeout=5) as raw:
            with fixture.tls_context("http/1.1").wrap_socket(raw, server_hostname=EDGE) as tls:
                assert tls.selected_alpn_protocol() == "http/1.1"
    fixture.token_file.write_text("invalid\n")
    try:
        result = subprocess.run(
            [fixture.binary, "serve", "--config", fixture.config],
            env=fixture.env, capture_output=True, timeout=5,
        )
        assert result.returncode and b"64 hexadecimal digits" in result.stderr
    finally:
        fixture.token_file.write_text(fixture.token + "\n")
    print("Foundation: trusted TLS, invalid token rejection, and SIGTERM passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=Path("target/release/kumo"))
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="kumo-loopback-") as temp:
        foundation(Fixture(Path(temp), args.binary.resolve()))


if __name__ == "__main__":
    main()
