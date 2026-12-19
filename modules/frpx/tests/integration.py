#!/usr/bin/env python3
"""Exercise the FrpX Nginx bridge using local processes and a local HTTP server."""

import argparse
import base64
import http.client
import http.server
import json
import os
from pathlib import Path
import secrets
import signal
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
import time

ROUTES = ("registered.test", "static.test", "*.wild.test", "*.deep.wild.test",
          "abc.test", "abc.test.example", "abc.tests")


class Backend(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        payload = json.dumps({
            "path": self.path,
            "host": self.headers.get("Host"),
            "ip": self.headers.get("X-Forwarded-For"),
            "scheme": self.headers.get("X-Forwarded-Proto"),
            "real_ip": self.headers.get("X-Real-IP"),
        }).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *_):
        pass


def free_port(used):
    while True:
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        if port not in used:
            used.add(port)
            return port


def wait_for(label, condition, timeout=30):
    end = time.monotonic() + timeout
    last = None
    while time.monotonic() < end:
        try:
            result = condition()
            if result:
                return result
        except (OSError, http.client.HTTPException) as exc:
            last = exc
        time.sleep(.1)
    raise AssertionError(f"timed out waiting for {label}: {last}")


class Processes:
    def __init__(self, root):
        self.root = root
        self.running = {}
        self.serial = 0

    def start(self, name, command):
        assert name not in self.running
        self.serial += 1
        env = {k: v for k, v in os.environ.items()
               if k.lower() not in ("http_proxy", "https_proxy", "all_proxy")}
        with (self.root / f"{name}-{self.serial}.log").open("xb") as log:
            self.running[name] = subprocess.Popen(
                command, cwd=self.root, stdin=subprocess.DEVNULL, env=env,
                stdout=log, stderr=subprocess.STDOUT,
            )

    def stop(self, name, crash=False):
        proc = self.running.pop(name)
        if proc.poll() is None:
            proc.kill() if crash else proc.terminate()
            try:
                proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)

    def alive(self):
        for name, proc in self.running.items():
            assert proc.poll() is None, f"{name} exited with {proc.returncode}; logs in {self.root}"
        return True

    def close(self):
        for name in list(self.running)[::-1]:
            self.stop(name)


class Scenario:
    def __init__(self, args, root, backend_port, used, name):
        self.args = args
        self.root = root / name
        self.root.mkdir()
        (self.root / "logs").mkdir()
        if name == "nginx-first":
            component = "b" * (80 - len(os.fsencode(self.root)) - 1)
            assert component
            self.bridge = self.root / component
            assert len(os.fsencode(self.bridge)) == 80
        else:
            self.bridge = self.root / "bridge"
        self.bridge.mkdir()
        for name in ("http.sock", "watch.sock"):
            assert len(os.fsencode(self.bridge / name)) < 108
        self.workers = 2 if self.root.name == "nginx-first" else 1
        self.processes = Processes(self.root)
        self.control = free_port(used)
        self.admin = free_port(used)
        self.http = free_port(used)
        self.https = free_port(used)
        self.backend = backend_port
        self.server_config = self.root / "frps.toml"
        self.client_config = self.root / "frpc.toml"
        self.nginx_config = self.root / "nginx.conf"
        self.cert = self.root / "cert.pem"
        self.key = self.root / "key.pem"
        self.token = secrets.token_urlsafe(32)
        subprocess.run([
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1,DNS:localhost",
            "-keyout", str(self.key), "-out", str(self.cert),
        ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.tls = ssl.create_default_context(cafile=str(self.cert))
        self.server_config.write_text(
            f'bindAddr = "127.0.0.1"\nbindPort = {self.control}\n'
            f'nginxBridge = {json.dumps(str(self.bridge))}\n'
            f'[auth]\nmethod = "token"\ntoken = {json.dumps(self.token)}\n'
        )
        self.client_settings(True)
        templates = Path(__file__).resolve().parents[1]
        (self.root / "http.conf").write_text(
            (templates / "http.conf").read_text().replace("/run/frpx", str(self.bridge))
        )
        (self.root / "location.conf").write_text((templates / "location.conf").read_text())
        user = "user root;\n" if os.geteuid() == 0 else ""
        self.nginx_config.write_text(
            f'load_module {args.module};\n{user}daemon off;\nworker_processes {self.workers};\n'
            f'pid {self.root}/nginx.pid;\nerror_log {self.root}/nginx-error.log notice;\n'
            'events { worker_connections 128; }\n'
            f'http {{ access_log off; include {self.root}/http.conf;\n'
            f'  server {{ listen 127.0.0.1:{self.http}; server_name _; '
            f'include {self.root}/location.conf; }}\n'
            f'  server {{ listen 127.0.0.1:{self.https} ssl; server_name _; '
            f'ssl_certificate {self.cert}; ssl_certificate_key {self.key}; '
            f'include {self.root}/location.conf; }}\n'
            f'  server {{ listen 127.0.0.1:{self.http}; server_name static.test; '
            'location / { return 200 "static-response"; } }\n'
            f'  server {{ listen 127.0.0.1:{self.https} ssl; server_name static.test; '
            f'ssl_certificate {self.cert}; ssl_certificate_key {self.key}; '
            'location / { return 200 "static-response"; } }\n}\n'
        )

    def client_settings(self, registered, domains=ROUTES):
        config = (
            f'serverAddr = "127.0.0.1"\nserverPort = {self.control}\nloginFailExit = false\n'
            f'[auth]\nmethod = "token"\ntoken = {json.dumps(self.token)}\n'
            f'[webServer]\naddr = "127.0.0.1"\nport = {self.admin}\n'
            f'user = "test"\npassword = {json.dumps(self.token)}\n'
        )
        if registered:
            config += (
                f'[[proxies]]\nname = "site"\ntype = "http"\n'
                f'localIP = "127.0.0.1"\nlocalPort = {self.backend}\n'
                f'customDomains = {json.dumps(domains)}\n'
            )
        self.client_config.write_text(config)

    def nginx_command(self):
        return [str(self.args.nginx), "-p", str(self.root) + "/", "-c", str(self.nginx_config)]

    def start_nginx(self):
        subprocess.run(self.nginx_command() + ["-t"], check=True, stdout=subprocess.DEVNULL)
        self.processes.start("nginx", self.nginx_command())
        wait_for("Nginx startup", lambda: self.request("unknown.test")[0] == 404)

    def reload_nginx(self):
        log = self.root / "nginx-error.log"
        before = log.read_text().count("start worker process ")
        subprocess.run(self.nginx_command() + ["-s", "reload"], check=True)
        wait_for("new Nginx workers", lambda: log.read_text().count("start worker process ") >= before + self.workers)
        self.expect_site()

    def quit_nginx(self):
        subprocess.run(self.nginx_command() + ["-s", "quit"], check=True)
        proc = self.processes.running["nginx"]
        assert proc.wait(timeout=15) == 0
        del self.processes.running["nginx"]
        log = (self.root / "nginx-error.log").read_text()
        assert "[alert]" not in log, f"Nginx alert in {self.root}/nginx-error.log"

    def start_server(self):
        self.processes.start("frps", [str(self.args.frps), "-c", str(self.server_config)])
        wait_for("FrpX socket", lambda: self.processes.alive() and (self.bridge / "http.sock").exists()
                 and (self.bridge / "watch.sock").exists() and (self.bridge / "routes").exists())

    def start_client(self):
        self.processes.start("frpc", [str(self.args.frpc), "-c", str(self.client_config)])

    def request(self, host, tls=False):
        cls = http.client.HTTPSConnection if tls else http.client.HTTPConnection
        kwargs = {"context": self.tls} if tls else {}
        conn = cls("127.0.0.1", self.https if tls else self.http, timeout=2, **kwargs)
        try:
            conn.request("GET", "/example?x=1", headers={"Host": host})
            response = conn.getresponse()
            return response.status, response.read()
        finally:
            conn.close()

    def expect_site(self, tls=False, timeout=30, host="registered.test"):
        def ready():
            self.processes.alive()
            status, body = self.request(host, tls)
            if status != 200:
                return False
            data = json.loads(body)
            assert data == {
                "path": "/example?x=1", "host": host.lower(),
                "ip": "127.0.0.1", "scheme": "https" if tls else "http",
                "real_ip": "127.0.0.1",
            }, data
            return True
        wait_for(f"{host} over {'HTTPS' if tls else 'HTTP'}", ready, timeout)

    def expect_absent(self, host="registered.test", timeout=20):
        def absent():
            self.processes.alive()
            return self.request(host)[0] == 404
        wait_for(f"404 for {host}", absent, timeout)

    def reload_client(self, registered, domains=ROUTES):
        self.client_settings(registered, domains)
        subprocess.run([str(self.args.frpc), "reload", "-c", str(self.client_config)],
                       check=True, stdout=subprocess.DEVNULL)

    def client_registered(self):
        conn = http.client.HTTPConnection("127.0.0.1", self.admin, timeout=2)
        try:
            credentials = base64.b64encode(f"test:{self.token}".encode()).decode()
            conn.request("GET", "/api/status?format=nfrp", headers={"Authorization": "Basic " + credentials})
            response = conn.getresponse()
            assert response.status == 200, response.status
            proxies = json.loads(response.read())["data"]["proxies"]
            return any(p["name"] == "site" and p["registered"] for p in proxies)
        finally:
            conn.close()

    def check_registration_response(self):
        wait_for("client registration acknowledgement", self.client_registered)
        status, body = self.request("registered.test")
        assert status == 200 and json.loads(body)["host"] == "registered.test", (status, body)

    def index_header(self):
        try:
            with (self.bridge / "routes").open("rb") as f:
                magic, seq, count, heartbeat = struct.unpack("=IIII", f.read(16))
                if magic != 0x46525031 or seq & 1:
                    return None
                return seq, count, heartbeat
        except (FileNotFoundError, struct.error):
            return None

    def published(self, domains=ROUTES):
        try:
            with (self.bridge / "routes").open("rb") as f:
                magic, seq, count, heartbeat = struct.unpack("=IIII", f.read(16))
                if magic != 0x46525031 or seq & 1 or count != len(domains) or time.time() - heartbeat >= 5:
                    return False
                names = {f.read(256).split(b"\0", 1)[0].decode("ascii") for _ in range(count)}
                f.seek(4)
                final_seq, = struct.unpack("=I", f.read(4))
            return final_seq == seq and names == set(domains)
        except (FileNotFoundError, struct.error):
            return False

    def unix_connections(self):
        # Restrict observations to connected Unix sockets owned by the test server.
        pid = self.processes.running["frps"].pid
        owned = set()
        for fd in Path(f"/proc/{pid}/fd").iterdir():
            try:
                target = os.readlink(fd)
            except FileNotFoundError:
                continue
            if target.startswith("socket:["):
                owned.add(target[8:-1])
        found = set()
        for line in Path("/proc/net/unix").read_text().splitlines()[1:]:
            fields = line.split(maxsplit=7)
            if len(fields) == 8 and fields[5] == "03" and fields[6] in owned:
                if fields[7].startswith(str(self.bridge) + "/"):
                    found.add(fields[6])
        return found

    def check_reuse(self):
        # One Nginx worker makes upstream keepalive reuse deterministic.
        assert self.workers == 1
        watch = wait_for("watch connection", self.unix_connections)
        self.expect_site()
        upstream = self.unix_connections() - watch
        assert len(upstream) == 1, (watch, self.unix_connections())
        for host, tls in (("registered.test", True), ("a.b.wild.test", False),
                          ("a.b.deep.wild.test", True), ("registered.test", False)):
            self.expect_site(tls=tls, host=host)
            assert upstream <= self.unix_connections(), (upstream, self.unix_connections())

    def check_heartbeat(self):
        proc = self.processes.running["frps"]
        proc.send_signal(signal.SIGSTOP)
        try:
            wait_for("stopped frps", lambda: "\nState:\tT" in Path(f"/proc/{proc.pid}/status").read_text())
            header = self.index_header()
            assert header is not None
            heartbeat = header[2]
            wait_for("heartbeat expiry", lambda: int(time.time()) - heartbeat > 5, timeout=10)
            self.expect_absent(timeout=4)
            assert self.index_header()[2] == heartbeat
            assert self.request("static.test") == (200, b"static-response")
        finally:
            proc.send_signal(signal.SIGCONT)
        self.expect_site(timeout=15)

    def run(self, nginx_first):
        try:
            if nginx_first:
                self.start_nginx()
                self.expect_absent()
            self.start_server()
            self.start_client()
            if nginx_first:
                self.check_registration_response()
            wait_for("route publication", lambda: self.processes.alive() and self.published())
            if not nginx_first:
                self.start_nginx()
                self.check_reuse()
            self.expect_site()
            self.expect_site(tls=True)
            for host in ("one.wild.test", "a.b.wild.test", "a.b.deep.wild.test", "ONE.WILD.TEST",
                         "ABC.TEST", "abc.test.example", "abc.tests"):
                self.expect_site(host=host)
                self.expect_site(tls=True, host=host)
            for host in ("unknown.test", "wild.test", "a.wild.test.evil", "abc.tes", "abc.testx"):
                self.expect_absent(host)
            for tls in (False, True):
                assert self.request("static.test", tls) == (200, b"static-response")
            if nginx_first:
                for domains in (("abc.test", "abc.tests"), ("*",)):
                    self.reload_client(False)
                    wait_for("client unregistration", lambda: not self.client_registered())
                    self.reload_client(True, domains)
                    wait_for("domain update", lambda: self.published(domains))
                    self.expect_site(host="abc.test")
                    if "*" in domains:
                        self.expect_site(tls=True, host="other.test")
                        assert self.request("static.test") == (200, b"static-response")
                    else:
                        self.expect_absent("abc.testx")
                        self.expect_absent("a.wild.test")
                self.reload_client(False)
                wait_for("client unregistration", lambda: not self.client_registered())
                self.expect_absent()
                self.reload_client(True)
                self.check_registration_response()
                self.expect_site()
                routes = self.bridge / "routes"
                old_inode = routes.stat().st_ino
                self.processes.stop("frpc")
                self.processes.stop("frps", crash=True)
                for _ in range(6):
                    self.expect_absent(timeout=4)
                self.start_server()
                assert routes.stat().st_ino == old_inode
                self.start_client()
                self.check_registration_response()
                client = self.processes.running["frpc"]
                client.send_signal(signal.SIGSTOP)
                try:
                    self.processes.stop("frps", crash=True)
                    self.expect_absent(timeout=4)
                    routes = self.bridge / "routes"
                    old = self.bridge / "routes.old"
                    assert routes.is_file() and not old.exists()
                    old_inode = routes.stat().st_ino
                    routes.rename(old)
                    assert old.stat().st_ino == old_inode and not routes.exists()
                    self.start_server()
                    assert routes.stat().st_ino != old_inode
                    wait_for("empty routes after restart", lambda: (self.index_header() or (0, -1, 0))[1] == 0)
                    self.expect_absent()
                    self.expect_absent("a.b.wild.test")
                finally:
                    client.send_signal(signal.SIGCONT)
                self.expect_site(timeout=40)
                self.expect_site(tls=True)
                self.check_heartbeat()
                self.reload_nginx()
                self.quit_nginx()
                self.start_nginx()
                self.expect_site()
                self.expect_site(tls=True)
            self.quit_nginx()
        finally:
            self.processes.close()


def main():
    os.nice(19)
    parser = argparse.ArgumentParser()
    for name in ("nginx", "module", "frps", "frpc"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    for name in ("nginx", "module", "frps", "frpc"):
        path = getattr(args, name).resolve(strict=True)
        setattr(args, name, path)
    root = Path(tempfile.mkdtemp(prefix="frpx-integration-"))
    print(f"Test files and logs: {root}", flush=True)
    used = set()
    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Backend) as backend:
        used.add(backend.server_port)
        thread = threading.Thread(target=backend.serve_forever, daemon=True)
        thread.start()
        try:
            for nginx_first in (True, False):
                name = "nginx-first" if nginx_first else "frps-first"
                Scenario(args, root, backend.server_port, used, name).run(nginx_first)
                print(f"PASS {name}", flush=True)
        finally:
            backend.shutdown()
            thread.join()
    print("PASS registration, reconnect, restart, HTTP and TLS", flush=True)


if __name__ == "__main__":
    main()
