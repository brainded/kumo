#!/usr/bin/env python3
"""Run Kumo's integration checks with an ephemeral CA and loopback sockets."""

import argparse
import base64
import hashlib
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
import http.client
import http.server
import json
import os
from pathlib import Path
import re
import secrets
import select
import signal
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
import time
from urllib.parse import urlencode, urlsplit

EDGE = "edge.kumo.test"
DOMAIN = "share.kumo.test"


def openssl(*args):
    subprocess.run(["openssl", *map(str, args)], check=True, capture_output=True)


def certificates(root):
    # Python 3.13 and later reject chains without these extensions.
    ca_config = root / "ca.cnf"
    ca_config.write_text(
        "[req]\ndistinguished_name = name\nx509_extensions = ca\n[name]\n[ca]\n"
        "basicConstraints = critical,CA:TRUE\nkeyUsage = critical,keyCertSign,cRLSign\n"
        "subjectKeyIdentifier = hash\n"
    )
    openssl(
        "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-config", ca_config,
        "-subj", "/CN=Kumo Loopback CA", "-keyout", root / "ca.key",
        "-out", root / "ca.pem",
    )
    openssl(
        "req", "-new", "-newkey", "rsa:2048", "-nodes",
        "-subj", f"/CN={EDGE}", "-keyout", root / "server.key",
        "-out", root / "server.csr",
    )
    extension = root / "san.ext"
    extension.write_text(
        f"subjectAltName = DNS:{EDGE},DNS:*.{DOMAIN}\nbasicConstraints = CA:FALSE\n"
        "keyUsage = critical,digitalSignature,keyEncipherment\nextendedKeyUsage = serverAuth\n"
        "subjectKeyIdentifier = hash\nauthorityKeyIdentifier = keyid\n"
    )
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
        context.verify_flags |= ssl.VERIFY_X509_STRICT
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
                    self.logs = stderr.decode()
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


def hello(token, version=1, name="demo"):
    return frame(1, struct.pack("<H", version) + b"".join(
        wire_string(field) for field in (token, "test", name, "local", "loopback")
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


def kiri_environment(fixture, user=None):
    env = {key: val for key, val in os.environ.items() if not key.startswith("KIRI_")}
    env.update(
        HOME=str(fixture.root),
        KIRI_SHARE_SERVER=f"{EDGE}:{fixture.port}",
        KIRI_SHARE_CONNECT=f"127.0.0.1:{fixture.port}",
        KIRI_SHARE_CA=str(fixture.root / "ca.pem"),
        KIRI_SHARE_CONFIG=str(fixture.root / "share.json"),
        KIRI_SHARE_TOKEN=f"{user}:{fixture.token}" if user else fixture.token,
    )
    return env


@contextmanager
def share_process(fixture, kiri, target, *flags, engine_socket=None, user=None, env=None):
    env = env or kiri_environment(fixture, user)
    if engine_socket is not None:
        env["KIRI_SOCKET"] = str(engine_socket)
    with subprocess.Popen(
        [kiri, "share", str(target), "--json", *flags], env=env,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    ) as process:
        try:
            yield process
        finally:
            if process.poll() is None:
                process.terminate()
            try:
                process.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.communicate()
                raise


def next_url(process):
    deadline = time.monotonic() + 15
    while line := read_line(process.stdout, max(0, deadline - time.monotonic())):
        event = json.loads(line)
        if event["event"] == "live":
            return event["url"]
        if event["event"] == "ended":
            raise AssertionError(f"share ended: {event.get('reason')}")
    raise AssertionError("Kiri exited without a live event")


@contextmanager
def share(fixture, kiri, target, *flags, engine_socket=None):
    with share_process(fixture, kiri, target, *flags, engine_socket=engine_socket) as process:
        yield next_url(process)



def connect(fixture, home, *flags, extra=None):
    command = [fixture.binary, "connect", "--config", fixture.config, *flags]
    env = fixture.env | {"KUMO_PUBLIC_PORT": str(fixture.port)}
    script = subprocess.run(command, env=env, check=True, capture_output=True).stdout
    env = {"HOME": str(home), "PATH": os.environ["PATH"]} | (extra or {})
    result = subprocess.run(["sh"], input=script, env=env, check=True, capture_output=True)
    output = (result.stdout + result.stderr).decode()
    assert fixture.token not in output, "token appeared in connect output"
    return output


def connect_script(fixture):
    fixture.port = 8443
    server = f"{EDGE}:8443"
    with tempfile.TemporaryDirectory(prefix="kumo home ") as temp:
        home = Path(temp)
        state = home / ".kiri"
        config = state / "share.json"
        backup = state / "share.before-kumo.json"

        assert "rm ~/.kiri/share.json" in connect(fixture, home)
        assert json.loads(config.read_text()) == {
            "server": server, "token": fixture.token, "login": "kumo",
        }
        assert config.stat().st_mode & 0o777 == 0o600
        connect(fixture, home, "--user", "Ada")
        assert json.loads(config.read_text())["token"] == f"Ada:{fixture.token}"
        assert not backup.exists(), "backed up Kumo's own sign-in"

        cloud = '{"token": "cloud", "device": "1"}'
        config.write_text(cloud)
        assert "mv ~/.kiri/share.before-kumo.json" in connect(fixture, home)
        connect(fixture, home)
        assert backup.read_text() == cloud
        assert backup.stat().st_mode & 0o777 == 0o600
        config.write_text('{"server": "other.example.net", "token": "other"}')
        connect(fixture, home)
        assert backup.read_text() == cloud, "another server replaced the Kiri Cloud backup"
        assert "override" in connect(fixture, home, extra={"KIRI_SHARE_TOKEN": "x"})
        assert sorted(path.name for path in state.iterdir()) == [backup.name, config.name]

    refused = subprocess.run(
        [fixture.binary, "connect", "--config", fixture.config, "--user", "a'b"],
        env=fixture.env, capture_output=True,
    )
    assert refused.returncode and not refused.stdout
    print("Connect: Kiri sign-in, private files, backup and username checks passed")


def stock_connect(fixture, kiri):
    with fixture.server(), local_http("connected") as port:
        home = fixture.root / "connected"
        home.mkdir()
        connect(fixture, home, "--user", "Ada")
        env = {
            key: val for key, val in kiri_environment(fixture).items()
            if key not in ("KIRI_SHARE_SERVER", "KIRI_SHARE_CONFIG", "KIRI_SHARE_TOKEN")
        } | {"HOME": str(home)}
        with share_process(fixture, kiri, port, env=env) as publisher:
            hostname = urlsplit(next_url(publisher)).hostname
            assert "-ada-" in hostname, hostname
            assert https(fixture, hostname)[0] == 200
    print("Stock Kiri connect: a share using only the saved sign-in passed")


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



def half_close(fixture):
    with fixture.server(), dial(fixture) as publisher:
        publisher.sendall(hello(fixture.token))
        kind, welcome = receive(publisher)
        assert kind == 2
        size = struct.unpack_from("<I", welcome)[0]
        hostname = urlsplit(welcome[4:4 + size].decode()).hostname
        with dial(fixture, hostname, "http/1.1") as visitor:
            visitor.sendall(f"GET / HTTP/1.1\r\nHost: {hostname}\r\n\r\n".encode())
            kind, opened = receive(publisher)
            assert kind == 4
            stream = opened[:4]
            request = bytearray()
            while b"\r\n\r\n" not in request:
                kind, payload = receive(publisher)
                assert kind == 5 and payload[:4] == stream
                request.extend(payload[4:])
            # An EOF-delimited response can only finish after publisher Close.
            publisher.sendall(frame(5, stream + b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\npartial")
                              + frame(6, stream + struct.pack("<I", len(request))))
            publisher.sendall(frame(5, stream + b"-suffix") + frame(7, stream))
            response = http.client.HTTPResponse(visitor)
            response.begin()
            assert response.read() == b"partial-suffix"
            credits = 0
            closed = False
            while not closed:
                kind, payload = receive(publisher)
                assert payload[:4] == stream
                if kind == 6:
                    credits += struct.unpack_from("<I", payload, 4)[0]
                else:
                    assert kind == 7, kind
                    closed = True
            assert credits >= len(b"partial")
    print("Simulated publisher: response half-close drained queued bytes and closed the visitor stream")


LARGE = bytes(range(256)) * 40960


class CompatibilityApp(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    first_event = threading.Event()
    release_event = threading.Event()
    stalled = threading.Event()
    auth_hits = 0

    def write_body(self, body, status=200):
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass

    def upload(self):
        if self.headers.get("Transfer-Encoding", "").lower() == "chunked":
            digest = hashlib.sha256()
            while size := int(self.rfile.readline().split(b";", 1)[0], 16):
                digest.update(self.rfile.read(size))
                assert self.rfile.read(2) == b"\r\n"
            assert self.rfile.readline() == b"\r\n"
            data = digest.hexdigest()
        else:
            incoming = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            data = hashlib.sha256(incoming).hexdigest()
        self.write_body(f"{self.command} {data}".encode())

    do_POST = do_PUT = do_PATCH = do_DELETE = upload

    def do_HEAD(self):
        self.write_body(b"metadata")

    def do_GET(self):
        if self.path == "/binary":
            self.write_body(LARGE)
        elif self.path == "/stalled":
            self.stalled.set()
            self.write_body(LARGE)
        elif self.path == "/chunked":
            self.send_response(200)
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            for chunk in (b"hello", b"\x00\xff", b"world"):
                self.wfile.write(f"{len(chunk):x}\r\n".encode() + chunk + b"\r\n")
            self.wfile.write(b"0\r\n\r\n")
        elif self.path == "/events":
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            event = b"data: first\n\n"
            self.wfile.write(f"{len(event):x}\r\n".encode() + event + b"\r\n")
            self.wfile.flush()
            self.first_event.set()
            assert self.release_event.wait(5)
            event = b"data: second\n\n"
            self.wfile.write(f"{len(event):x}\r\n".encode() + event + b"\r\n0\r\n\r\n")
        elif self.path == "/ws":
            key = self.headers["Sec-WebSocket-Key"]
            accepted = base64.b64encode(hashlib.sha1(
                (key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()
            ).digest()).decode()
            self.send_response(101)
            self.send_header("Upgrade", "websocket")
            self.send_header("Connection", "Upgrade")
            self.send_header("Sec-WebSocket-Accept", accepted)
            self.end_headers()
            header = self.rfile.read(2)
            assert len(header) == 2 and header[0] == 0x81 and header[1] & 0x80
            mask = self.rfile.read(4)
            masked = self.rfile.read(header[1] & 0x7F)
            payload = bytes(byte ^ mask[i % 4] for i, byte in enumerate(masked))
            self.wfile.write(bytes([0x81, len(payload)]) + payload)
            self.close_connection = True
        elif self.path == "/protected":
            self.__class__.auth_hits += 1
            assert "Authorization" not in self.headers
            self.write_body(b"authorized")
        else:
            self.write_body(b"fast")

    def log_message(self, *_args):
        pass


def websocket(fixture, hostname, headers=()):
    with dial(fixture, hostname, "http/1.1") as tls, tls.makefile("rb") as data:
        key = base64.b64encode(secrets.token_bytes(16)).decode()
        request = (
            f"GET /ws HTTP/1.1\r\nHost: {hostname}\r\n"
            "Connection: Upgrade\r\nUpgrade: websocket\r\n"
            f"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {key}\r\n"
        )
        for name, value in headers:
            request += f"{name}: {value}\r\n"
        tls.sendall(request.encode() + b"\r\n")
        status = data.readline()
        assert b" 101 " in status, status
        while (line := data.readline()) != b"\r\n":
            assert line, "upgrade response incomplete"
        payload = b"hello websocket"
        mask = secrets.token_bytes(4)
        masked = bytes(byte ^ mask[i % 4] for i, byte in enumerate(payload))
        tls.sendall(bytes([0x81, 0x80 | len(payload)]) + mask + masked)
        assert data.read(2) == bytes([0x81, len(payload)])
        assert data.read(len(payload)) == payload


def stock_reliability(fixture, kiri):
    app = CompatibilityApp
    with fixture.server(), local_http("", app) as port, share(fixture, kiri, port) as url:
        host = urlsplit(url).hostname
        for method in ["POST", "PUT", "PATCH", "DELETE"]:
            payload = LARGE if method == "POST" else b"sample"
            digest = hashlib.sha256(payload).hexdigest()
            status, _, body = https(fixture, host, method=method, body=payload,
                                    headers=[("Content-Length", str(len(payload)))])
            assert (status, body) == (200, f"{method} {digest}".encode())
        status, headers, body = https(fixture, host, method="HEAD")
        assert (status, headers["Content-Length"], body) == (200, "8", b"")
        assert https(fixture, host, "/binary")[2] == LARGE
        assert https(fixture, host, "/chunked")[2] == b"hello\x00\xffworld"
        chunks = b"3\r\none\r\n3\r\ntwo\r\n0\r\n\r\n"
        expected = f"POST {hashlib.sha256(b'onetwo').hexdigest()}".encode()
        assert https(fixture, host, method="POST", body=chunks,
                     headers=[("Transfer-Encoding", "chunked")])[2] == expected
        with dial(fixture, host, "http/1.1") as tls:
            tls.sendall(f"GET /events HTTP/1.1\r\nHost: {host}\r\n\r\n".encode())
            response = http.client.HTTPResponse(tls)
            response.begin()
            assert response.getheader("Content-Type") == "text/event-stream"
            first = b"data: first\n\n"
            assert response.read(len(first)) == first
            assert app.first_event.is_set()
            app.release_event.set()
            assert response.read() == b"data: second\n\n"
        websocket(fixture, host)
        with dial(fixture, host, "http/1.1") as slow:
            slow.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
            slow.sendall(f"GET /stalled HTTP/1.1\r\nHost: {host}\r\n\r\n".encode())
            assert app.stalled.wait(5)
            assert https(fixture, host)[2] == b"fast"
        assert https(fixture, host)[2] == b"fast"
        with share(fixture, kiri, port, "--auth", "reader:loopback-pass") as private_url:
            private = urlsplit(private_url).hostname
            assert https(fixture, private, "/protected")[0] == 401
            assert https(fixture, private, "/protected", headers=[("Authorization", "Basic eDp5")])[0] == 401
            assert app.auth_hits == 0
            auth = [("Authorization", "Basic " + base64.b64encode(b"reader:loopback-pass").decode())]
            assert https(fixture, private, "/protected", headers=auth)[2] == b"authorized"
            assert app.auth_hits == 1
            websocket(fixture, private, auth)
    print("Stock Kiri reliability: methods, 10 MiB transfers, chunking, SSE, WebSocket, slow visitors, and auth passed")

    with fixture.server(KUMO_MAX_STREAMS="1"), local_http("", app) as port, share(fixture, kiri, port) as url:
        host = urlsplit(url).hostname
        app.stalled.clear()
        with dial(fixture, host, "http/1.1") as slow:
            slow.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
            slow.sendall(f"GET /stalled HTTP/1.1\r\nHost: {host}\r\n\r\n".encode())
            assert app.stalled.wait(5)
            assert https(fixture, host)[0] == 503
        eventually(lambda: https(fixture, host)[2] == b"fast", seconds=3)
    print("Stock Kiri cancellation: abrupt visitor disconnect released the only stream slot")



def security(fixture):
    with fixture.server(RUST_LOG="trace"), dial(fixture) as publisher:
        auth = [("Authorization", f"Bearer {fixture.token}")]
        publisher.sendall(hello(fixture.token))
        _, welcome = receive(publisher)
        size = struct.unpack_from("<I", welcome)[0]
        host = urlsplit(welcome[4:4 + size].decode()).hostname

        assert https(fixture, EDGE, "/healthz")[0] == 200
        assert https(fixture, EDGE, "/readyz")[0] == 200
        assert https(fixture, EDGE, "/metrics")[0] == 401
        assert https(fixture, EDGE, "/v1/whoami", headers=[("Authorization", "Bearer invalid")])[0] == 401
        metrics = https(fixture, EDGE, "/metrics", headers=auth)[2]
        for line in metrics.decode().splitlines():
            assert re.fullmatch(r'# (HELP|TYPE) kumo_\w+ .+|kumo_\w+({reason="\w+"})? \d+', line), line
        assert b"kumo_active_connections 2\n" in metrics
        assert b'kumo_refusals_total{reason="login"} 2\n' in metrics
        assert b"kumo_active_sessions 1\n" in metrics
        assert b"kumo_active_streams 0\n" in metrics
        assert b"kumo_monthly_tunnel_bytes 0\n" in metrics
        assert https(fixture, EDGE, "/v1/report", method="POST")[0] == 404

        for headers in [
            [],
            [("Host", host), ("Host", host)],
            [("Host", EDGE)],
            [("Host", host), ("Content-Length", "5"), ("Content-Length", "5")],
            [("Host", host), ("Content-Length", "5"), ("Transfer-Encoding", "chunked")],
        ]:
            assert raw_http(fixture, host, "GET", "/", headers)[0] == 400
        assert raw_http(fixture, host, "GET", f"https://{host}/", [("Host", host)])[0] == 400
        assert raw_http(fixture, host, "CONNECT", f"{host}:443", [("Host", host)])[0] == 400
        assert https(fixture, host, headers=[("x-oversized", "a" * (32 * 1024))])[0] == 431

        for hostname, alpn in [(EDGE, None), (host, "kiri-share/1"), (host, "h2"),
                               ("elsewhere.kumo.test", "http/1.1")]:
            try:
                with dial(fixture, hostname, alpn):
                    raise AssertionError("invalid SNI/ALPN route accepted")
            except (ssl.SSLError, ConnectionResetError):
                pass

        with dial(fixture, host, "http/1.1") as visitor:
            visitor.sendall(
                f"GET /first HTTP/1.1\r\nHost: {host}\r\n\r\n"
                f"GET /second HTTP/1.1\r\nHost: {host}\r\n\r\n".encode()
            )
            assert (opened := receive(publisher))[0] == 4
            stream = opened[1][:4]
            kind, data = receive(publisher)
            assert kind == 5 and data[:4] == stream and b"/first" in data and b"/second" not in data
            publisher.sendall(frame(8, stream))
            response = http.client.HTTPResponse(visitor)
            response.begin()
            assert response.status == 502
        report = json.loads(https(fixture, EDGE, "/v1/whoami", headers=auth)[2])
        assert report["usage"]["used"] == len(data) - 4

        with dial(fixture, host, "http/1.1") as visitor:
            visitor.sendall(f"GET / HTTP/1.1\r\nHost: {host}\r\n\r\n".encode())
            assert (opened := receive(publisher))[0] == 4
            stream = opened[1][:4]
            assert receive(publisher)[0] == 5
            # Granting more than the total outstanding bytes violates credit.
            publisher.sendall(frame(6, stream + struct.pack("<I", 256 * 1024)))
            response = http.client.HTTPResponse(visitor)
            response.begin()
            assert response.status == 502
        eventually(lambda: https(fixture, host)[0] == 404)
    messages = [json.loads(line)["fields"] for line in fixture.logs.splitlines()]
    refused = next(fields for fields in messages if fields["message"] == "requests refused")
    assert refused["counts"] == "tls=4 login=2", refused
    assert any(fields.get("error") == "invalid publisher frame" for fields in messages)
    print("Defensive loopback checks: Host, framing, ALPN, usage, Reset, invalid credit, and route cleanup passed")


@contextmanager
def publish(fixture, name="demo"):
    with dial(fixture) as publisher:
        publisher.settimeout(15)
        publisher.sendall(hello(fixture.token, name=name))
        kind, welcome = receive(publisher)
        assert kind == 2, kind
        size = struct.unpack_from("<I", welcome)[0]
        yield publisher, urlsplit(welcome[4:4 + size].decode()).hostname


def request_stream(fixture, publisher, host):
    """Send one visitor request and return its socket and stream ID."""
    visitor = dial(fixture, host, "http/1.1")
    visitor.sendall(f"GET / HTTP/1.1\r\nHost: {host}\r\n\r\n".encode())
    while (message := receive(publisher))[0] != 4:
        pass
    assert receive(publisher)[0] == 5
    return visitor, message[1][:4]


def active_streams(fixture):
    auth = [("Authorization", f"Bearer {fixture.token}")]
    metrics = https(fixture, EDGE, "/metrics", headers=auth)[2].decode()
    return int(metrics.split("\nkumo_active_streams ")[1].split()[0])


def reclaim(fixture):
    with fixture.server():
        with publish(fixture) as (_, host):
            label = host.split(".")[0]
        eventually(lambda: https(fixture, host)[0] == 404)
        with publish(fixture, label) as (holder, again):
            assert again == host
            # A holder that answers the probe keeps its name.
            with dial(fixture) as rival:
                rival.settimeout(15)
                rival.sendall(hello(fixture.token, name=label))
                kind, nonce = receive(holder)
                assert kind == 9
                holder.sendall(frame(10, nonce))
                kind, welcome = receive(rival)
                assert kind == 2 and host.encode() not in welcome and b"https://demo-" in welcome
            # A holder that stays silent loses it, and its exit leaves the new route alone.
            with publish(fixture, label) as (successor, taken):
                assert taken == host
                try:
                    while True:
                        receive(holder)
                except (EOFError, OSError):
                    pass
                time.sleep(0.2)
                with ThreadPoolExecutor(1) as pool:
                    pending = pool.submit(https, fixture, host)
                    assert receive(successor)[0] == 4
                    stream = receive(successor)[1][:4]
                    successor.sendall(frame(5, stream + b"HTTP/1.1 204 No Content\r\n\r\n") + frame(7, stream))
                    assert pending.result(timeout=5)[0] == 204
        with publish(fixture, "demo-abcdefghijkl") as (_, forged):
            assert not forged.startswith("demo-abcdefghijkl."), "label was not issued by Kumo"
    print("Simulated publisher: issued names reclaimed, live names protected, stale sessions replaced")


def users(fixture):
    """A username sent with the token appears in the share label."""
    with fixture.server():
        for user in ("", "a.b"):
            with dial(fixture) as tls:
                tls.sendall(hello(f"{user}:{fixture.token}"))
                kind, reason = receive(tls)
                assert kind == 3 and b"KUMO_USER" in reason
        with dial(fixture) as tls:
            tls.sendall(hello("ada:" + "0" * 64))
            assert receive(tls) == (3, b"authentication failed")

        for user, status in [("Ada", 200), ("", 401)]:
            bearer = ("Authorization", f"Bearer {user}:{fixture.token}")
            assert https(fixture, EDGE, "/v1/whoami", headers=[bearer])[0] == status
    print("Loopback usernames: refusals and account status passed")


def stock_users(fixture, kiri):
    with socket.socket() as slot:
        slot.bind(("127.0.0.1", 0))
        listen = f"127.0.0.1:{slot.getsockname()[1]}"
    with local_http("ada") as port, fixture.server(KUMO_LISTEN=listen) as first:
        env = kiri_environment(fixture, "Ada")
        result = subprocess.check_output([kiri, "share", "status", "--json"], env=env, timeout=8)
        assert json.loads(result)["login"] == "ada"
        flags = ("--name", "demo", "--no-reserve")
        with share_process(fixture, kiri, port, *flags, user="Ada") as publisher:
            host = urlsplit(next_url(publisher)).hostname
            assert host.startswith("demo-ada-") and host.count(".") == DOMAIN.count(".") + 1, host
            status, _, body = https(fixture, host)
            assert (status, body) == (200, f"ada / {host}".encode())
            first.terminate()
            assert first.wait(timeout=8) == 0
            with fixture.server(KUMO_LISTEN=listen):
                assert urlsplit(next_url(publisher)).hostname == host
                assert https(fixture, host)[0] == 200
    print("Stock Kiri usernames: labelled URL served and kept after Kumo restarted")


def departures(fixture):
    head = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\ndata: one\n\n"
    with fixture.server(KUMO_MAX_STREAMS="1"), publish(fixture) as (publisher, host):
        for response in (b"", head):
            visitor, stream = request_stream(fixture, publisher, host)
            if response:
                publisher.sendall(frame(5, stream + response))
                assert visitor.recv(4096)
            visitor.close()
            eventually(lambda: active_streams(fixture) == 0, seconds=3)
    print("Simulated publisher: silent requests and event streams release their slot when the visitor leaves")


def truncation(fixture):
    head = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\npartial"
    with fixture.server():
        for ending in ("reset", "disconnect"):
            with publish(fixture) as (publisher, host):
                visitor, stream = request_stream(fixture, publisher, host)
                with visitor:
                    publisher.sendall(frame(5, stream + head))
                    response = http.client.HTTPResponse(visitor)
                    response.begin()
                    assert response.read(7) == b"partial"
                    if ending == "reset":
                        publisher.sendall(frame(8, stream))
                    else:
                        publisher.close()
                    try:
                        response.read()
                    except (http.client.IncompleteRead, OSError):
                        continue
                    raise AssertionError(f"{ending} looked like a complete response")
    print("Simulated publisher: interrupted responses without a length fail instead of ending cleanly")


def fairness(fixture):
    with fixture.server(KUMO_MAX_STREAMS="4", KUMO_MAX_STREAMS_PER_SHARE="2"), ExitStack() as cleanup:
        busy, busy_host = cleanup.enter_context(publish(fixture))
        quiet, quiet_host = cleanup.enter_context(publish(fixture))
        for _ in range(2):
            cleanup.push(request_stream(fixture, busy, busy_host)[0])
        assert https(fixture, busy_host)[0] == 503
        cleanup.push(request_stream(fixture, quiet, quiet_host)[0])
        assert active_streams(fixture) == 3

    def refused(connect):
        try:
            connect().close()
        except OSError:
            return True
        return False

    # Four connections per address. Authenticated publishers give theirs back.
    with fixture.server(KUMO_MAX_CONNECTIONS="32"), ExitStack() as cleanup:
        for _ in range(6):
            cleanup.enter_context(publish(fixture))
        idle = [cleanup.enter_context(socket.create_connection(("127.0.0.1", fixture.port), timeout=5))
                for _ in range(4)]
        eventually(lambda: refused(lambda: dial(fixture)))
        idle[0].close()
        eventually(lambda: not refused(lambda: dial(fixture)))

    # Visitors may hold six of eight connections, leaving two for publishers.
    with fixture.server(KUMO_MAX_CONNECTIONS="8", KUMO_MAX_CONNECTIONS_PER_IP="8"), ExitStack() as cleanup:
        for _ in range(6):
            visitor = cleanup.enter_context(dial(fixture, EDGE, "http/1.1"))
            visitor.sendall(b"GET /")
        time.sleep(0.2)
        with dial(fixture, EDGE, "http/1.1") as extra:
            try:
                assert not extra.recv(1), "HTTP connection used the publisher reserve"
            except ConnectionResetError:
                pass
        cleanup.enter_context(publish(fixture))
    print("Loopback fairness: per-share streams, per-address connections, and the publisher reserve passed")


def certificate_reload(fixture):
    def served():
        with dial(fixture, EDGE, "http/1.1") as tls:
            return tls.getpeercert(binary_form=True)

    chain = fixture.root / "server.pem"
    original = chain.read_bytes()
    with fixture.server() as server, publish(fixture) as (publisher, host):
        before = served()
        chain.write_text("invalid")
        server.send_signal(signal.SIGHUP)
        time.sleep(0.3)
        assert served() == before, "unusable certificate replaced a working one"
        chain.write_bytes(original)
        openssl(
            "x509", "-req", "-days", "1", "-in", fixture.root / "server.csr",
            "-CA", fixture.root / "ca.pem", "-CAkey", fixture.root / "ca.key", "-CAcreateserial",
            "-extfile", fixture.root / "san.ext", "-out", chain,
        )
        server.send_signal(signal.SIGHUP)
        eventually(lambda: served() != before)
        request_stream(fixture, publisher, host)[0].close()
    print("Loopback certificate reload: SIGHUP served the new certificate and kept shares online")


BROWSER = [("Accept", "text/html,application/xhtml+xml"), ("Sec-Fetch-Mode", "navigate")]


def submit(fixture, host, form, path="/", headers=(), **fields):
    """Submit one of Kumo's forms and return the status, headers and Cookie value."""
    body = urlencode({"next": path, **fields}).encode()
    status, fields, _ = https(fixture, host, f"/.kumo/{form}", method="POST", body=body, headers=[
        ("Content-Type", "application/x-www-form-urlencoded"),
        ("Content-Length", str(len(body))), *headers,
    ])
    return status, fields, (fields["Set-Cookie"] or "").split(";")[0]


def visitor_pages(fixture):
    """Exercise the pages against a publisher that answers like `kiri share --auth`."""
    challenge = 'Basic realm="Kiri Share", charset="UTF-8"'
    denied = (f"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: {challenge}\r\n"
              "Content-Type: text/plain; charset=utf-8\r\nContent-Length: 13\r\n"
              "Connection: close\r\n\r\nUnauthorized\n").encode()
    granted = b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\ninside"

    with fixture.server(RUST_LOG="trace"), publish(fixture) as (publisher, host), ThreadPoolExecutor(1) as pool:
        def visit(headers=(), accepts=b"Basic " + base64.b64encode(b":mist"), response=None, path="/"):
            pending = pool.submit(https, fixture, host, path, headers=headers)
            while (message := receive(publisher))[0] != 4:
                pass
            stream, head = message[1][:4], b""
            while b"\r\n\r\n" not in head:
                kind, payload = receive(publisher)
                assert kind == 5 and payload[:4] == stream
                head += payload[4:]
            allowed = b"authorization: " + accepts + b"\r\n" in head
            reply = response or (granted if allowed else denied)
            publisher.sendall(frame(5, stream + reply) + frame(7, stream))
            return *pending.result(timeout=5), head

        def unlock(passcode, path="/", headers=(), name=""):
            return submit(fixture, host, "unlock", path, headers, passcode=passcode, name=name)

        # Kumo asks Kiri with its own request, so the visitor's never leaves early.
        # The form carries no challenge that would open a prompt.
        status, headers, body, head = visit(BROWSER, path="/app?a='&b=1")
        assert head.startswith(b"HEAD / HTTP/1.1\r\n") and b"/app" not in head
        assert b"locked with a passcode" in body and b"didn't match" not in body
        assert status == 401 and headers["WWW-Authenticate"] is None
        assert headers["Content-Type"].startswith("text/html") and headers["Cache-Control"] == "no-store"
        assert b'value="/app?a=&#39;&amp;b=1"' in body and host.encode() in body and b"{{" not in body
        # Other clients keep the challenge, except scripts running in a page.
        for headers in ([], [("Accept", "*/*")]):
            status, fields, body, _ = visit(headers)
            assert (status, fields["WWW-Authenticate"], body) == (401, challenge, b"Unauthorized\n")
        status, fields, body, _ = visit([("Accept", "text/html"), ("Sec-Fetch-Mode", "cors")])
        assert (status, fields["WWW-Authenticate"], body) == (401, None, b"Unauthorized\n")
        # An application's own Basic challenge is left alone.
        own = b'HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm="app"\r\nContent-Length: 0\r\n\r\n'
        skip = [*BROWSER, ("kumo-skip-warning", "1")]
        assert visit(skip, response=own)[1]["WWW-Authenticate"] == 'Basic realm="app"'

        # A share without a passcode opens on the notice, once.
        status, headers, body, head = visit(BROWSER, response=granted, path="/app")
        assert (status, headers["WWW-Authenticate"]) == (200, None) and b"/app" not in head
        assert b"about to visit a site" in body and b'value="/app"' in body and b"Report abuse" not in body
        status, headers, seen = submit(fixture, host, "continue", "/app")
        assert (status, headers["Location"]) == (303, "/app") and "HttpOnly" in headers["Set-Cookie"]
        for extra in ([("Cookie", seen)], [("kumo-skip-warning", "1")]):
            status, _, body, head = visit([*BROWSER, *extra], response=granted, path="/app")
            assert (status, body) == (200, b"inside") and head.startswith(b"GET /app ")
            assert b"kumo" not in head.lower().replace(host.encode(), b"")
        assert submit(fixture, host, "continue", headers=[("Sec-Fetch-Site", "cross-site")])[0] == 403
        # Requests that are not a page being opened never see it.
        assert visit([("Accept", "*/*")], response=granted)[2] == b"inside"

        status, fields, cookie = unlock("mist", "/app?q=1")
        assert (status, fields["Location"]) == (303, "/app?q=1")
        assert "mist" not in cookie and base64.b64encode(b":mist").decode() not in cookie
        for attribute in ("Path=/", "Secure", "HttpOnly", "SameSite=Lax"):
            assert attribute in fields["Set-Cookie"]
        # Kiri gets the password. The application's cookies pass without Kumo's.
        status, _, body, head = visit([*BROWSER, ("Cookie", f"a=1; {cookie}; b=2")])
        assert (status, body) == (200, b"inside")
        assert b"cookie: a=1; b=2\r\n" in head and b"kumo" not in head.lower().replace(host.encode(), b"")

        # Kiri rejects a wrong password, which returns the page and clears the cookie.
        wrong = unlock("fog")[2]
        status, headers, body, _ = visit([*BROWSER, ("Cookie", wrong)])
        assert status == 401 and b"didn't match" in body and "Max-Age=0" in headers["Set-Cookie"]
        # A name can go in its own field or be pasted with the passcode.
        accepts = b"Basic " + base64.b64encode(b"reader:mist")
        for cookie in (unlock("mist", name="reader")[2], unlock("reader:mist")[2]):
            assert visit([*BROWSER, ("Cookie", cookie)], accepts)[0] == 200
        # A refused name comes back filled in.
        wrong = unlock("fog", name="<reader>")[2]
        assert b'value="&lt;reader&gt;"' in visit([*BROWSER, ("Cookie", wrong)])[2]

        # Kumo answers these itself, so nothing reaches the publisher.
        for path in ("//evil.test/", "https://evil.test/", "/\\evil.test", "/\t/evil.test"):
            assert unlock("mist", path)[1]["Location"] == "/"
        assert unlock("mist", headers=[("Sec-Fetch-Site", "cross-site")])[0] == 403
        for passcode in ("", "p" * 1025, "p" * 20000):
            status, _, cookie = unlock(passcode)
            assert (status, cookie) == (401, "")
        assert submit(fixture, host, "continue", "p" * 20000)[::2] == (400, "")
        for form in ("unlock", "continue"):
            status, headers, _ = https(fixture, host, f"/.kumo/{form}")
            assert (status, headers["Location"]) == (303, "/")
        for font in ("inter", "jetbrains-mono"):
            status, headers, body = https(fixture, host, f"/.kumo/{font}.woff2")
            assert (status, headers["Content-Type"], body[:4]) == (200, "font/woff2", b"wOF2")

        # A departed publisher leaves the offline page for browsers only.
        publisher.close()
        eventually(lambda: https(fixture, host)[0] == 404)
        status, headers, body = https(fixture, host, "/app", headers=BROWSER)
        assert (status, headers["Cache-Control"]) == (404, "no-store")
        assert b"This share is offline" in body and b'href="/app"' in body
        assert json.loads(https(fixture, host)[2]) == {"error": "share not found"}

    with fixture.server(KUMO_ABUSE_CONTACT="abuse@example.net"):
        body = https(fixture, f"gone.{DOMAIN}", headers=BROWSER)[2]
        assert b"This share is offline" in body
    print("Simulated publisher: notice, passcode form, unlock cookie, offline page, and safe redirects passed")


def stock_visitor_pages(fixture, kiri):
    app = CompatibilityApp
    with fixture.server(KUMO_ABUSE_CONTACT="abuse@example.net"), local_http("", app) as port:
        with share(fixture, kiri, port) as url:
            host = urlsplit(url).hostname
            status, _, body = https(fixture, host, "/fast", headers=BROWSER)
            assert status == 200 and b"Continue to site" in body
            assert f"mailto:abuse@example.net?subject=Abuse%20report%20for%20{host}".encode() in body
            seen = submit(fixture, host, "continue", "/fast")[2]
            assert https(fixture, host, "/fast", headers=[*BROWSER, ("Cookie", seen)])[2] == b"fast"
        for auth, fields in (
            ("loopback-pass", {"passcode": "loopback-pass"}),
            ("reader:loopback:pass", {"name": "reader", "passcode": "loopback:pass"}),
            ("reader:loopback:pass", {"passcode": "reader:loopback:pass"}),
        ):
            with share(fixture, kiri, port, "--auth", auth) as url:
                host = urlsplit(url).hostname
                hits = app.auth_hits
                status, headers, body = https(fixture, host, "/protected", headers=BROWSER)
                assert status == 401 and b"Open site" in body and headers["WWW-Authenticate"] is None
                wrong = submit(fixture, host, "unlock", "/protected", passcode="nope")[2]
                status, _, body = https(fixture, host, "/protected", headers=[*BROWSER, ("Cookie", wrong)])
                assert status == 401 and b"didn't match" in body
                assert app.auth_hits == hits, "a rejected visitor reached the application"
                status, headers, cookie = submit(fixture, host, "unlock", "/protected", **fields)
                assert (status, headers["Location"]) == (303, "/protected")
                opened = [("Cookie", cookie)]
                assert https(fixture, host, "/protected", headers=[*BROWSER, *opened])[2] == b"authorized"
                payload = b"sample"
                assert https(fixture, host, method="POST", body=payload, headers=[
                    ("Content-Length", str(len(payload))), *opened,
                ])[2] == f"POST {hashlib.sha256(payload).hexdigest()}".encode()
                websocket(fixture, host, opened)
        eventually(lambda: https(fixture, host, headers=BROWSER)[0] == 404)
        assert b"This share is offline" in https(fixture, host, headers=BROWSER)[2]
    print("Stock Kiri visitor pages: notice, passcode, name and passcode, WebSocket, and offline passed")


def deadlines(fixture):
    host = f"demo.{DOMAIN}"
    with (fixture.server(), dial(fixture) as publisher, dial(fixture, EDGE, "http/1.1") as partial,
          dial(fixture, host, "http/1.1") as form):
        with socket.create_connection(("127.0.0.1", fixture.port), timeout=5) as raw:
            partial.sendall(b"GET /healthz HTTP/1.1\r\n")
            form.sendall(f"POST /.kumo/continue HTTP/1.1\r\nHost: {host}\r\nContent-Length: 9\r\n\r\n".encode())
            for sock in (publisher, raw, partial, form):
                sock.settimeout(14)
            started = time.monotonic()
            for sock in (publisher, raw):
                try:
                    assert not sock.recv(1)
                except ConnectionResetError:
                    pass
            elapsed = time.monotonic() - started
            assert 8 < elapsed < 14, elapsed
            reply = http.client.HTTPResponse(partial)
            reply.begin()
            assert reply.status == 408
            reply = http.client.HTTPResponse(form)
            reply.begin()
            assert (reply.status, reply.getheader("Set-Cookie")) == (408, None)
    print("Loopback deadlines: TLS, publisher Hello, HTTP head, and notice form timeouts passed")


def rotation(fixture):
    previous = fixture.token
    with fixture.server(), dial(fixture) as publisher:
        publisher.sendall(hello(previous))
        assert receive(publisher)[0] == 2
    fixture.token = secrets.token_hex(32)
    fixture.token_file.write_text(fixture.token + "\n")
    with fixture.server():
        assert https(fixture, EDGE, "/v1/whoami", headers=[("Authorization", f"Bearer {previous}")])[0] == 401
        with dial(fixture) as publisher:
            publisher.sendall(hello(previous))
            assert receive(publisher)[0] == 3
        assert https(fixture, EDGE, "/v1/whoami", headers=[("Authorization", f"Bearer {fixture.token}")])[0] == 200
    print("Loopback token rotation: old credentials rejected after restart")



def stock_reconnect(fixture, kiri):
    with socket.socket() as slot:
        slot.bind(("127.0.0.1", 0))
        listen = f"127.0.0.1:{slot.getsockname()[1]}"
    with local_http("reconnected") as port, fixture.server(KUMO_LISTEN=listen) as first:
        with share_process(fixture, kiri, port) as publisher:
            previous = urlsplit(next_url(publisher)).hostname
            assert https(fixture, previous)[0] == 200
            first.terminate()
            assert first.wait(timeout=8) == 0
            with fixture.server(KUMO_LISTEN=listen):
                current = urlsplit(next_url(publisher)).hostname
                assert current == previous
                assert https(fixture, current)[0] == 200
    print("Stock Kiri recovery: publisher kept its URL after Kumo restarted")



def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=Path("target/release/kumo"))
    parser.add_argument("--kiri", type=Path, help="also test the stock Kiri executable")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="kumo-loopback-") as temp:
        fixture = Fixture(Path(temp), args.binary.resolve())
        foundation(fixture)
        connect_script(fixture)
        protocol(fixture)
        half_close(fixture)
        security(fixture)
        reclaim(fixture)
        users(fixture)
        departures(fixture)
        truncation(fixture)
        fairness(fixture)
        certificate_reload(fixture)
        visitor_pages(fixture)
        deadlines(fixture)
        rotation(fixture)
        if args.kiri:
            stock_handshake(fixture, args.kiri.resolve())
            stock_connect(fixture, args.kiri.resolve())
            stock_http(fixture, args.kiri.resolve())
            stock_concurrency(fixture, args.kiri.resolve())
            stock_reliability(fixture, args.kiri.resolve())
            stock_visitor_pages(fixture, args.kiri.resolve())
            stock_reconnect(fixture, args.kiri.resolve())
            stock_users(fixture, args.kiri.resolve())


if __name__ == "__main__":
    main()
