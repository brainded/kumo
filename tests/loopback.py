#!/usr/bin/env python3
"""Run Kumo's integration checks with an ephemeral CA and loopback sockets."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
import http.client
import http.server
import json
import os
from pathlib import Path
import secrets
import select
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
import time
from urllib.parse import urlsplit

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


def frame(kind, payload=b""):
    return struct.pack("<IH", len(payload) + 2, kind) + payload


def wire_string(value):
    raw = value.encode()
    return struct.pack("<I", len(raw)) + raw


def hello(token, version=1):
    return frame(1, struct.pack("<H", version) + b"".join(
        wire_string(field) for field in (token, "test", "demo", "local", "loopback")
    ))


def receive(tls):
    def exact(length):
        data = bytearray()
        while len(data) < length:
            chunk = tls.recv(length - len(data))
            if not chunk:
                raise EOFError("publisher closed")
            data.extend(chunk)
        return data

    length, kind = struct.unpack("<IH", exact(6))
    return kind, bytes(exact(length - 2))


def dial(fixture, hostname=EDGE, alpn="kiri-share/1"):
    raw = socket.create_connection(("127.0.0.1", fixture.port), timeout=5)
    context = fixture.tls_context(*([alpn] if alpn else []))
    try:
        return context.wrap_socket(raw, server_hostname=hostname)
    except BaseException:
        raw.close()
        raise


def protocol(fixture):
    with fixture.server() as server:
        for token, version, error in [
            ("invalid", 1, b"authentication failed"),
            (fixture.token, 2, b"unsupported protocol version"),
        ]:
            with dial(fixture) as tls:
                tls.sendall(hello(token, version))
                assert receive(tls) == (3, error)
                assert not tls.recv(1)
        with dial(fixture) as tls:
            tls.sendall(struct.pack("<I", 65536))
            try:
                assert not tls.recv(1)
            except ConnectionResetError:
                pass
        with dial(fixture) as tls:
            assert tls.selected_alpn_protocol() == "kiri-share/1"
            encoded = hello(fixture.token)
            tls.sendall(encoded[:3])
            tls.sendall(encoded[3:])
            assert receive(tls)[0] == 2
            nonce = struct.pack("<Q", 42)
            tls.sendall(frame(9, nonce))
            assert receive(tls) == (10, nonce)
            server.terminate()
            kind, payload = receive(tls)
            assert kind == 12 and payload[:1] == b"\x01" and not tls.recv(1)
    print("Simulated publisher: Refused, frame limit, fragmented Hello, Ping/Pong, and Goodbye passed")


def kiri_environment(fixture):
    env = {key: val for key, val in os.environ.items() if not key.startswith("KIRI_")}
    env.update(
        HOME=str(fixture.root),
        KIRI_SHARE_SERVER=f"{EDGE}:{fixture.port}",
        KIRI_SHARE_CONNECT=f"127.0.0.1:{fixture.port}",
        KIRI_SHARE_CA=str(fixture.root / "ca.pem"),
        KIRI_SHARE_CONFIG=str(fixture.root / "share.json"),
        KIRI_SHARE_TOKEN=fixture.token,
    )
    return env


@contextmanager
def share(fixture, kiri, port, *flags):
    env = kiri_environment(fixture)
    with subprocess.Popen(
        [kiri, "share", str(port), "--json", *flags], env=env,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    ) as process:
        try:
            deadline = time.monotonic() + 15
            while line := read_line(process.stdout, max(0, deadline - time.monotonic())):
                event = json.loads(line)
                if event["event"] == "live":
                    yield event["url"]
                    break
                if event["event"] == "ended":
                    raise AssertionError(f"share ended: {event.get('reason')}")
            else:
                raise AssertionError("Kiri exited without a live event")
        finally:
            if process.poll() is None:
                process.terminate()
            try:
                process.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.communicate()
                raise


def stock_handshake(fixture, kiri):
    with fixture.server():
        version = subprocess.check_output([kiri, "--version"], text=True).splitlines()[0]
        env = kiri_environment(fixture)
        status = subprocess.check_output([kiri, "share", "status"], env=env, text=True, timeout=8)
        assert "kumo" in status and "no limit" in status, status
        result = subprocess.check_output([kiri, "share", "status", "--json"], env=env, timeout=8)
        assert json.loads(result) == {"signed_in": True, "server": EDGE, "login": "kumo"}
        with share(fixture, kiri, 3000, "--name", "demo", "--no-reserve") as url:
            assert url.startswith("https://demo-") and url.endswith(f".{DOMAIN}"), url
    print(f"Stock {version}: authenticated status and live share URL passed")



@contextmanager
def local_http(marker, handler_class=None):
    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self):
            body = f"{marker} {self.path} {self.headers['Host']}".encode()
            assert "X-Forwarded-For" not in self.headers
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args):
            pass

    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler_class or Handler) as service:
        runner = threading.Thread(target=service.serve_forever, kwargs={"poll_interval": 0.01})
        runner.start()
        try:
            yield service.server_port
        finally:
            service.shutdown()
            runner.join(timeout=5)


def https(fixture, hostname, path="/", host=None, headers=(), method="GET", body=b"",
          alpn="http/1.1"):
    fields = [("Host", host or hostname), ("Connection", "close"), *headers]
    return raw_http(fixture, hostname, method, path, fields, body, alpn)


def raw_http(fixture, hostname, method, path, headers, body=b"", alpn="http/1.1"):
    with dial(fixture, hostname, alpn) as tls:
        head = f"{method} {path} HTTP/1.1\r\n" + "".join(
            f"{name}: {value}\r\n" for name, value in headers
        )
        tls.sendall(head.encode() + b"\r\n" + body)
        response = http.client.HTTPResponse(tls, method=method)
        response.begin()
        return response.status, response.headers, response.read()


def stock_http(fixture, kiri):
    with fixture.server(), local_http("local-marker") as port, share(fixture, kiri, port) as url:
        hostname = urlsplit(url).hostname
        path = "/demo?q=expected"
        status, _, body = https(fixture, hostname, path, headers=[("X-Forwarded-For", "192.0.2.1")])
        assert (status, body) == (200, f"local-marker {path} {hostname}".encode())
        assert https(fixture, hostname, "/v1/whoami", alpn=None)[0] == 200
        assert https(fixture, hostname, host=EDGE)[0] == 400
        assert https(fixture, f"unknown.{DOMAIN}")[0] == 404
        with socket.socket() as slot:
            slot.bind(("127.0.0.1", 0))
            with share(fixture, kiri, slot.getsockname()[1]) as broken:
                assert https(fixture, urlsplit(broken).hostname)[0] == 502
    print("Stock Kiri HTTP: exact upstream response, SNI/Host isolation, 404, and 502 passed")



def eventually(condition, seconds=5):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if condition():
            return
        time.sleep(0.025)
    raise AssertionError("condition did not become true")


def stock_concurrency(fixture, kiri):
    with fixture.server(KUMO_MAX_SESSIONS="5"), ExitStack() as cleanup:
        hosts = []
        sessions = []
        for index in range(5):
            port = cleanup.enter_context(local_http(f"service-{index}"))
            stack = cleanup.enter_context(ExitStack())
            url = stack.enter_context(share(fixture, kiri, port, "--name", "same", "--no-reserve"))
            hostname = urlsplit(url).hostname
            assert hostname.startswith("same-")
            hosts.append(hostname)
            sessions.append(stack)
        assert len(set(hosts)) == 5

        def check(task):
            index, visitor = task
            hostname = hosts[index]
            path = f"/visitor/{visitor}"
            status, _, body = https(fixture, hostname, path)
            assert (status, body) == (200, f"service-{index} {path} {hostname}".encode())

        with ThreadPoolExecutor(max_workers=20) as visitors:
            list(visitors.map(check, ((i, j) for i in range(5) for j in range(4))))
        with dial(fixture) as tls:
            tls.sendall(hello(fixture.token))
            try:
                assert not tls.recv(1), "capacity rejection must be retryable"
            except ConnectionResetError:
                pass
        sessions[2].close()
        eventually(lambda: https(fixture, hosts[2])[0] == 404)
        with ThreadPoolExecutor(max_workers=16) as visitors:
            list(visitors.map(check, ((i, j) for i in (0, 1, 3, 4) for j in range(4))))
    print("Stock Kiri concurrency: five same-name shares, concurrent visitors, capacity and isolated cleanup passed")



def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=Path("target/release/kumo"))
    parser.add_argument("--kiri", type=Path, help="also test the stock Kiri executable")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="kumo-loopback-") as temp:
        fixture = Fixture(Path(temp), args.binary.resolve())
        foundation(fixture)
        protocol(fixture)
        if args.kiri:
            stock_handshake(fixture, args.kiri.resolve())
            stock_http(fixture, args.kiri.resolve())
            stock_concurrency(fixture, args.kiri.resolve())


if __name__ == "__main__":
    main()
