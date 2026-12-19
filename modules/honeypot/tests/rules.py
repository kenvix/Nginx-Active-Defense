import http.client
import os
import signal
import socket
import subprocess as sp
import sys
import tempfile
import time
from pathlib import Path


os.nice(19)
if len(sys.argv) != 2:
    raise SystemExit("usage: python3 modules/honeypot/tests/rules.py NGINX_SOURCE_DIRECTORY")

obj = Path(sys.argv[1]).resolve() / "objs"
nginx, module, ctl = (obj / name for name in (
    "nginx", "ngx_http_honeypot_module.so", "honeypotctl"
))
for artifact in (nginx, module, ctl):
    if not artifact.is_file():
        raise SystemExit(f"missing build artifact: {artifact}")

root = Path(tempfile.mkdtemp(prefix="hp-rules-"))
if os.getuid() == 0:
    import pwd
    nobody = pwd.getpwnam("nobody").pw_uid
    os.chown(root, nobody, -1)
os.environ.update(HP_TABLE=str(root / "table"), HP_DB=str(root / "db"), HP_CAP="256")
sp.run([ctl, "init"], check=True)
if os.getuid() == 0:
    os.chown(root / "table", nobody, -1)
(root / "logs").mkdir()
(root / "index.html").write_text("normal page\n")
with socket.socket() as sock:
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]

servers = ""
for host, level in (("strong", "strong"), ("strict", "strict"),
                    ("observe", "observe"), ("late", "strict")):
    proxy = "honeypot_proxy on; honeypot_client_ip $http_x_test_ip;"
    if host == "late":
        proxy = ("set $proxy_mode 1; set $visitor $http_x_test_ip; "
                 "honeypot_proxy $proxy_mode; honeypot_client_ip $visitor; "
                 "honeypot_after_rewrite on;")
    servers += f"""
    server {{
      listen 127.0.0.1:{port};
      server_name {host};
      honeypot {level};
      honeypot_trusted_proxy 127.0.0.1/32;
      {proxy}
    }}
    """
(root / "nginx.conf").write_text(f"""
load_module {module};
worker_processes 1;
daemon off;
error_log {root}/error.log notice;
events {{}}
http {{
  access_log off;
  honeypot_table {root}/table;
  root {root};
  {servers}
}}
""")


def request(host, path, address):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=4)
    try:
        conn.request("GET", path, headers={"Host": host, "X-Test-IP": address})
        response = conn.getresponse()
        return response.status, dict((k.lower(), v) for k, v in response.getheaders()), response.read()
    finally:
        conn.close()


def check(address, expected):
    actual = int(sp.check_output([ctl, "check", address], text=True).strip())
    assert actual == expected, (address, actual, expected)


sensitive = (
    "/.env", "/.env.local", "/.env.production", "/.git/config", "/.git/HEAD",
    "/.svn/entries", "/.aws/credentials", "/dump.sql", "/backup.zip",
    "/wp-config.php.bak", "/.docker/config.json", "/.idea/workspace.xml",
)
extra = (
    "/wp-login.php", "/xmlrpc.php", "/phpmyadmin/", "/phpinfo.php", "/actuator/env",
    "/server-status", "/adminer.php", "/debug/pprof/", "/web.config", "/manager/html",
    "/jenkins/", "/swagger-ui/",
)
address_number = 0


def exercise(host, path, expected_status, expected_flag):
    global address_number
    address_number += 1
    address = f"192.0.2.{address_number}"
    status, headers, body = request(host, path, address)
    assert status == expected_status, (host, path, status, headers, body[:100])
    if status == 403:
        assert "no-store" in headers.get("cache-control", ""), headers
    check(address, expected_flag)
    return address


proc = sp.Popen([nginx, "-p", str(root), "-c", "nginx.conf"],
                stdout=sp.DEVNULL, stderr=sp.DEVNULL)
try:
    for _ in range(200):
        try:
            if request("strong", "/index.html", "192.0.2.250")[0] == 200:
                break
        except ConnectionRefusedError:
            pass
        if proc.poll() is not None:
            raise RuntimeError(f"nginx exited {proc.returncode}")
        time.sleep(0.02)
    else:
        raise RuntimeError("nginx startup timed out")

    for host in ("strong", "strict", "observe", "late"):
        exercise(host, "/index.html?normal=1", 200, 0)
        exercise(host, "/missing", 404, 0)
    for host in ("strong", "strict", "late"):
        for path in sensitive:
            address = exercise(host, path, 403, 1)
            assert request(host, "/index.html", address)[0] == 403, (host, path)
    for host in ("strict", "late"):
        for path in extra:
            exercise(host, path, 403, 1)
    for path in extra:
        exercise("strong", path, 404, 0)
    for path in sensitive + extra:
        exercise("observe", path, 404, 0)
    log = (root / "error.log").read_text()
    assert "honeypot level=1 rule=3" in log and "honeypot level=1 rule=4" in log, log
finally:
    if proc.poll() is None:
        proc.send_signal(signal.SIGQUIT)
    proc.wait(timeout=5)

print("PASS HoneyPot strong, strict, observe, and after-rewrite rules for sensitive, extra, and normal URIs")
