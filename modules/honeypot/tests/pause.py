import http.client
import os
import signal
import socket
import struct
import subprocess as sp
import sys
import tempfile
import time
from pathlib import Path


os.nice(19)
if len(sys.argv) != 2:
    raise SystemExit("usage: python3 modules/honeypot/tests/pause.py NGINX_SOURCE_DIRECTORY")

obj = Path(sys.argv[1]).resolve() / "objs"
nginx, module, ctl = (obj / name for name in (
    "nginx", "ngx_http_honeypot_module.so", "honeypotctl"
))
for artifact in (nginx, module, ctl):
    if not artifact.is_file():
        raise SystemExit(f"missing build artifact: {artifact}")

root = Path(tempfile.mkdtemp(prefix="hp-pause-"))
if os.getuid() == 0:
    import pwd
    nobody = pwd.getpwnam("nobody").pw_uid
    os.chown(root, nobody, -1)
else:
    nobody = None

env = dict(os.environ, HP_TABLE=str(root / "table"), HP_DB=str(root / "db"), HP_CAP="256")
sp.run([ctl, "init"], env=env, check=True)
if nobody is not None:
    os.chown(root / "table", nobody, -1)
(root / "logs").mkdir()
(root / "index.html").write_text("ordinary response\n")
pause = root / "pause"
pause.write_bytes(struct.pack("=I", 0))


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


proxy_port = free_port()
direct_port = free_port()
while direct_port == proxy_port:
    direct_port = free_port()


def write_config(path, pause_path):
    path.write_text(f"""
load_module {module};
worker_processes 1;
daemon off;
error_log {root}/error.log notice;
events {{}}
http {{
    access_log off;
    root {root};
    honeypot_table {root}/table;
    honeypot_pause_file {pause_path};
    server {{
        listen 127.0.0.1:{proxy_port};
        server_name proxy;
        honeypot strict;
        honeypot_robots both;
        honeypot_proxy on;
        honeypot_trusted_proxy 127.0.0.1/32;
        honeypot_client_ip $http_x_test_ip;
    }}
    server {{
        listen 127.0.0.1:{direct_port} default_server;
        server_name direct;
        honeypot strict;
    }}
    server {{
        listen 127.0.0.1:{direct_port};
        server_name encoding;
        honeypot strict;
        honeypot_require_encoding gzip_or_zstd_or_br;
    }}
}}
""")


def set_pause(until):
    with pause.open("r+b", buffering=0) as f:
        assert os.pwrite(f.fileno(), struct.pack("=I", until), 0) == 4


def request(port, host, path="/index.html", address=None, encoding=None):
    headers = {"Host": host}
    if address:
        headers["X-Test-IP"] = address
    if encoding:
        headers["Accept-Encoding"] = encoding
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=4)
    try:
        conn.request("GET", path, headers=headers)
        response = conn.getresponse()
        return response.status, response.read()
    finally:
        conn.close()


def proxy(path, address):
    return request(proxy_port, "proxy", path, address)


def control(command, address):
    return sp.check_output([ctl, command, address], env=env, text=True).strip()


def check(address, flags):
    actual = control("check", address)
    assert actual == str(flags), (address, actual, flags)


def malformed_request():
    with socket.create_connection(("127.0.0.1", direct_port), timeout=4) as sock:
        sock.sendall(b"B(AD / HTTP/1.1\r\nHost: direct\r\n\r\n")
        assert b"400" in sock.recv(512)


def start(config):
    proc = sp.Popen([nginx, "-p", str(root), "-c", str(config)],
                    stdout=sp.DEVNULL, stderr=sp.PIPE, text=True)
    try:
        for _ in range(200):
            if proc.poll() is not None:
                raise RuntimeError(("nginx exited", proc.returncode, proc.stderr.read()))
            try:
                if proxy("/index.html", "192.0.2.250")[0] == 200:
                    return proc
            except ConnectionRefusedError:
                pass
            time.sleep(.02)
        raise RuntimeError("nginx startup timed out")
    except BaseException:
        stop(proc)
        raise


def stop(proc):
    if proc.poll() is None:
        proc.send_signal(signal.SIGQUIT)
    proc.communicate(timeout=5)


config = root / "nginx.conf"
write_config(config, pause)
proc = start(config)
try:
    assert proxy("/index.html", "192.0.2.10")[0] == 200
    assert proxy("/.env", "192.0.2.10")[0] == 403
    check("192.0.2.10", 1)
    assert control("ban", "192.0.2.11") == ""
    check("192.0.2.11", 2)
    control("allow", "192.0.2.12")
    check("192.0.2.12", 4)
    assert proxy("/index.html", "192.0.2.10")[0] == 403
    assert proxy("/index.html", "192.0.2.11")[0] == 403
    malformed_request()
    check("127.0.0.1", 17)

    set_pause(int(time.time()) + 300)
    assert proxy("/index.html", "192.0.2.10")[0] == 200
    assert proxy("/index.html", "192.0.2.11")[0] == 200
    assert proxy("/.env", "192.0.2.13")[0] == 404
    check("192.0.2.13", 0)
    check("192.0.2.10", 1)
    check("192.0.2.11", 2)
    status, body = proxy("/robots.txt", "192.0.2.10")
    assert status == 200 and b"Disallow:" in body, (status, body)
    assert request(direct_port, "encoding")[0] == 406
    assert request(direct_port, "encoding", encoding="gzip")[0] == 200
    assert request(direct_port, "direct")[0] == 200
    control("unban", "127.0.0.1")
    malformed_request()
    check("127.0.0.1", 0)
    assert request(direct_port, "direct")[0] == 200

    set_pause(int(time.time()) - 1)
    assert proxy("/index.html", "192.0.2.10")[0] == 403
    assert proxy("/index.html", "192.0.2.11")[0] == 403
    assert proxy("/.env", "192.0.2.14")[0] == 403
    check("192.0.2.14", 1)
    malformed_request()
    check("127.0.0.1", 17)
    control("unban", "127.0.0.1")

    set_pause(int(time.time()) + 300)
    assert proxy("/index.html", "192.0.2.10")[0] == 200
    set_pause(0)
    assert proxy("/index.html", "192.0.2.10")[0] == 403
    assert proxy("/.env", "192.0.2.15")[0] == 403
    check("192.0.2.15", 1)
    malformed_request()
    check("127.0.0.1", 17)
finally:
    stop(proc)

invalid = root / "invalid-pause"
invalid.write_bytes(b"invalid")
for index, path in enumerate((root / "missing-pause", invalid)):
    config = root / f"nginx-invalid-{index}.conf"
    write_config(config, path)
    proc = start(config)
    try:
        assert proxy("/index.html", "192.0.2.10")[0] == 403
        address = f"192.0.2.{20 + index}"
        assert proxy("/.env", address)[0] == 403
        check(address, 1)
    finally:
        stop(proc)

print(f"PASS HoneyPot pause, expiry, reset, protocol, robots, encoding and fail-closed files, {root}")
