"""Check shared HoneyPot metrics with real Nginx workers."""

import concurrent.futures
import http.client
import os
from pathlib import Path
import re
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time


os.nice(19)
if len(sys.argv) != 2:
    raise SystemExit("usage: python3 modules/honeypot/tests/metrics.py NGINX_SOURCE_DIRECTORY")

obj = Path(sys.argv[1]).resolve() / "objs"
nginx, module, ctl = (obj / name for name in (
    "nginx", "ngx_http_honeypot_module.so", "honeypotctl"
))
for artifact in (nginx, module, ctl):
    if not artifact.is_file():
        raise SystemExit(f"missing build artifact: {artifact}")

root = Path(tempfile.mkdtemp(prefix="hp-metrics-"))
if os.getuid() == 0:
    import pwd
    nobody = pwd.getpwnam("nobody").pw_uid
    os.chown(root, nobody, -1)
os.environ.update(HP_TABLE=str(root / "table"), HP_DB=str(root / "db"), HP_CAP="256")
subprocess.run([ctl, "init"], check=True)
if os.getuid() == 0:
    os.chown(root / "table", nobody, -1)
(root / "logs").mkdir()
with socket.socket() as sock:
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]

servers = ""
for name, level, extra in (
    ("strong", "strong", "honeypot_direct /direct-rule;"),
    ("extreme", "extreme", ""),
    ("strict", "strict", ""),
    ("standard", "standard", ""),
    ("robots", "strong", "honeypot_robots bait;"),
    ("observe", "observe", ""),
):
    reuse = " reuseport" if name == "strong" else ""
    servers += f"""
    server {{
      listen 127.0.0.1:{port}{reuse};
      server_name {name};
      honeypot {level};
      honeypot_proxy on;
      honeypot_trusted_proxy 127.0.0.1/32;
      honeypot_client_ip $http_x_test_ip;
      {extra}
      location = /ok {{ return 200 "ok"; }}
      location / {{ return 404; }}
    }}
    """
with socket.socket() as sock:
    sock.bind(("127.0.0.1", 0))
    protocol_port = sock.getsockname()[1]
servers += f"""
server {{
  listen 127.0.0.1:{protocol_port} reuseport;
  server_name protocol;
  honeypot strong;
  location / {{ return 200 "ok"; }}
}}
"""


def config(with_metrics):
    metrics = f"honeypot_metrics {root / 'metrics'};" if with_metrics else ""
    return f"""
load_module {module};
worker_processes 4;
daemon off;
pid {root / 'nginx.pid'};
error_log {root / 'error.log'} notice;
events {{ worker_connections 256; }}
http {{
  access_log off;
  honeypot_table {root / 'table'};
  {metrics}
  add_header X-Worker $pid always;
  {servers}
}}
"""


def request(host, path, address):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        conn.request("GET", path, headers={"Host": host, "X-Test-IP": address,
                                          "Connection": "close"})
        res = conn.getresponse()
        return res.status, dict((k.lower(), v) for k, v in res.getheaders()), res.read()
    finally:
        conn.close()


def start(conf):
    path = root / conf
    proc = subprocess.Popen([nginx, "-p", str(root), "-c", str(path)],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(250):
        if proc.poll() is not None:
            raise RuntimeError(f"nginx exited {proc.returncode}: {(root / 'error.log').read_text()}")
        try:
            if request("strong", "/ok", "192.0.2.250")[0] == 200:
                return proc
        except (ConnectionRefusedError, ConnectionResetError):
            pass
        time.sleep(0.02)
    proc.terminate()
    proc.wait(timeout=5)
    raise RuntimeError("nginx startup timed out")


def stop(proc):
    if proc.poll() is None:
        proc.send_signal(signal.SIGQUIT)
    proc.wait(timeout=5)


ROWS, COLS = 2016, 10
SIZE = ROWS * COLS * 8
expected = [0] * COLS


def counts():
    raw = (root / "metrics").read_bytes()
    assert len(raw) == SIZE, len(raw)
    cells = struct.unpack(f"={ROWS * COLS}Q", raw)
    totals = [0] * COLS
    for i, cell in enumerate(cells):
        if not cell:
            continue
        epoch, value = cell >> 32, cell & 0xffffffff
        assert epoch % ROWS == i // COLS, (i, epoch)
        assert 0 <= int(time.time()) // 300 - epoch <= 1, epoch
        assert value > 0, (i, cell)
        totals[i % COLS] += value
    return totals


def check_counts():
    for _ in range(50):
        actual = counts()
        if actual == expected:
            return
        time.sleep(0.02)
    raise AssertionError((actual, expected))


def event(host, path, address, status, column):
    actual, headers, body = request(host, path, address)
    assert actual == status, (host, path, actual, body[:100])
    if status == 403:
        assert "no-store" in headers.get("cache-control", ""), headers
        assert "content-encoding" not in headers, headers
    expected[column] += 1
    check_counts()


(root / "nginx.conf").write_text(config(True))
(root / "no-metrics.conf").write_text(config(False))
assert not (root / "metrics").exists()
subprocess.run([nginx, "-p", str(root), "-c", str(root / "nginx.conf"), "-t"],
               check=True, stdout=subprocess.DEVNULL)
assert not (root / "metrics").exists()
proc = start("nginx.conf")
try:
    check_counts()
    for host in ("strong", "extreme", "strict", "standard", "robots", "observe"):
        assert request(host, "/ok", "192.0.2.249")[0] == 200
        assert request(host, "/ordinary-missing", "192.0.2.249")[0] == 404
    check_counts()

    # Each rule uses a separate address so later requests can test repeats.
    event("strong", "/direct-rule", "192.0.2.1", 403, 0)
    event("extreme", "/example.php", "192.0.2.2", 403, 1)
    event("strong", "/.env.local", "192.0.2.3", 403, 2)
    event("strict", "/actuator/env", "192.0.2.4", 403, 3)
    event("standard", "/ordinary?a=think&b=invokefunction&c=call_user_func",
          "192.0.2.5", 403, 4)
    status, _, body = request("standard", "/.env", "192.0.2.6")
    assert status == 200, (status, body)
    match = re.search(rb"APP_STATUS_PATH=(/[0-9a-f]{32})", body)
    assert match, body
    check_counts()
    event("standard", match.group(1).decode(), "192.0.2.6", 403, 5)
    event("robots", "/.git", "192.0.2.7", 403, 6)

    # A malformed request line exercises the protocol counter.
    with socket.create_connection(("127.0.0.1", protocol_port), timeout=5,
                                  source_address=("127.0.0.3", 0)) as sock:
        sock.sendall(b"GE(T / HTTP/1.1\r\nHost: protocol\r\nConnection: close\r\n\r\n")
        response = b""
        while True:
            part = sock.recv(8192)
            if not part:
                break
            response += part
    assert response.startswith(b"HTTP/1.1 400"), response[:100]
    expected[7] += 1
    check_counts()

    event("strong", "/ok", "192.0.2.1", 403, 8)
    event("strong", "/direct-rule", "192.0.2.1", 403, 8)
    event("observe", "/.env.local", "192.0.2.80", 404, 9)
    event("observe", "/.env.local", "192.0.2.80", 404, 9)
    assert request("observe", "/ok", "192.0.2.80")[0] == 200
    check_counts()

    def observed_request(_):
        status, headers, _body = request("observe", "/.env.local", "192.0.2.81")
        assert status == 404, status
        return headers["x-worker"]

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        workers = set(pool.map(observed_request, range(64)))
    assert len(workers) >= 2, workers
    expected[9] += 64
    check_counts()
finally:
    stop(proc)

saved = counts()
assert saved == expected
proc = start("nginx.conf")
try:
    check_counts()
    event("strong", "/ok", "192.0.2.1", 403, 8)
finally:
    stop(proc)

# Omitting the optional directive leaves the previous file untouched.
saved = (root / "metrics").read_bytes()
proc = start("no-metrics.conf")
try:
    assert request("observe", "/.env.local", "192.0.2.90")[0] == 404
finally:
    stop(proc)
assert (root / "metrics").read_bytes() == saved
print(f"PASS HoneyPot metrics, {len(workers)} workers, restart and optional configuration: {root}")
