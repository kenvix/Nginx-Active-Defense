import http.client
import os
import signal
import subprocess as sp
import sys
import tempfile
import time
import socket
from pathlib import Path


os.nice(19)
if len(sys.argv) != 2:
    raise SystemExit("usage: python3 modules/honeypot/tests/robots.py NGINX_SOURCE_DIRECTORY")

nginx_source = Path(sys.argv[1]).resolve()
obj = nginx_source / "objs"
nginx = obj / "nginx"
module = obj / "ngx_http_honeypot_module.so"
ctl = obj / "honeypotctl"
for artifact in (nginx, module, ctl):
    if not artifact.is_file():
        raise SystemExit(f"missing build artifact: {artifact}")

root = Path(tempfile.mkdtemp(prefix="hp-robots-"))
if os.getuid() == 0:
    import pwd

    nobody = pwd.getpwnam("nobody").pw_uid
    os.chown(root, nobody, -1)

os.environ.update(HP_TABLE=str(root / "table"), HP_DB=str(root / "db"), HP_CAP="32")
sp.run([ctl, "init"], check=True)
if os.getuid() == 0:
    os.chown(root / "table", nobody, -1)

base_path = root / "base-robots.txt"
base_text = "User-agent: ArchiveBot\nAllow: /public/"
base_path.write_text(base_text)
(root / "robots.txt").write_text("disk robots\n")
(root / "index.html").write_text("normal page\n")
(root / "logs").mkdir()

with socket.socket() as sock:
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]

robots_paths = [
    "/.git",
    "/.htaccess",
    "/phpinfo.php",
    "/php.ini",
    "/wp-config.php.bak",
    "/.svn/entries",
    "/.hg/requires",
    "/.env.local",
    "/.env.production",
    "/.aws/credentials",
    "/.docker/config.json",
    "/.idea/workspace.xml",
    "/backup.sql",
    "/dump.sql",
    "/backup.zip",
    "/config.php.bak",
    "/.htpasswd",
    "/docker-compose.yml",
]
robots_rules = "".join(f"Disallow: {path}\n" for path in robots_paths)
group = "User-agent: *\n"
proxy_config = """
    honeypot_trusted_proxy 127.0.0.1/32;
    honeypot_proxy on;
    honeypot_client_ip $http_x_test_ip;
"""
config = f"""
load_module {module};
worker_processes 1;
daemon off;
error_log stderr crit;

events {{}}
http {{
    access_log off;
    honeypot_table {root / 'table'};
    root {root};
    honeypot standard;
    honeypot_robots bait;
    honeypot_robots_source {base_path};

    server {{
        listen 127.0.0.1:{port};
        server_name inherited;
        {proxy_config}
    }}
    server {{
        listen 127.0.0.1:{port};
        server_name no-source;
        honeypot_robots_source off;
        {proxy_config}
    }}
    server {{
        listen 127.0.0.1:{port};
        server_name off;
        honeypot standard;
        honeypot_robots off;
        {proxy_config}
    }}
    server {{
        listen 127.0.0.1:{port};
        server_name disallow;
        honeypot standard;
        honeypot_robots disallow;
        {proxy_config}
    }}
    server {{
        listen 127.0.0.1:{port};
        server_name both;
        honeypot standard;
        honeypot_robots both;
        {proxy_config}
    }}
    server {{
        listen 127.0.0.1:{port};
        server_name excluded;
        honeypot standard;
        honeypot_robots both;
        honeypot_exclude /.htaccess;
        {proxy_config}
    }}
    server {{
        listen 127.0.0.1:{port};
        server_name observe;
        honeypot observe;
        {proxy_config}
    }}
}}
"""
(root / "nginx.conf").write_text(config)


def request(host, path, ip, method="GET"):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=4)
    try:
        conn.request(method, path, headers={"Host": host, "X-Test-IP": ip})
        response = conn.getresponse()
        headers = {key.lower(): value for key, value in response.getheaders()}
        return response.status, headers, response.read()
    finally:
        conn.close()


def check_ip(ip, expected):
    actual = sp.check_output([ctl, "check", ip], text=True).strip()
    assert actual == expected, (ip, actual, expected)


def wait_for_response(host, path, ip, expected_status, expected_body=None):
    for _ in range(100):
        try:
            result = request(host, path, ip)
            if result[0] == expected_status and (expected_body is None or result[2] == expected_body):
                return result
        except ConnectionRefusedError:
            pass
        time.sleep(0.02)
    raise AssertionError((host, path, expected_status, expected_body))


proc = sp.Popen([nginx, "-p", str(root), "-c", "nginx.conf"],
                stdout=sp.DEVNULL, stderr=sp.DEVNULL)
try:
    initial_bait = base_text + "\n\n" + group + robots_rules
    wait_for_response("inherited", "/robots.txt", "192.0.2.1", 200, initial_bait.encode())
    status, headers, body = request("inherited", "/robots.txt?source=base", "192.0.2.2")
    assert (status, body) == (200, initial_bait.encode()), (status, body)
    status, headers, body = request("inherited", "/robots.txt?head=1", "192.0.2.3", "HEAD")
    assert status == 200 and body == b"", (status, body)
    assert int(headers["content-length"]) == len(initial_bait.encode()), headers
    status, _, body = request("no-source", "/robots.txt", "192.0.2.30")
    assert (status, body) == (200, (group + robots_rules).encode()), (status, body)
    assert base_text.encode() not in body
    check_ip("192.0.2.1", "0")
    check_ip("192.0.2.2", "0")
    check_ip("192.0.2.3", "0")
    check_ip("192.0.2.30", "0")

    status, _, body = request("inherited", "/index.html?normal=1", "192.0.2.4")
    assert (status, body) == (200, b"normal page\n"), (status, body)
    status, _, body = request("inherited", "/index.html", "192.0.2.5", "HEAD")
    assert status == 200 and body == b"", (status, body)
    assert request("inherited", "/not-found", "192.0.2.6")[0] == 404
    gitea_paths = (
        "/owner/repo.git/info/refs?service=git-upload-pack",
        "/owner/repo.git/git-receive-pack",
        "/owner/repo/src/branch/main/index.php",
        "/owner/repo/src/branch/main/.git/config",
    )
    for index, path in enumerate(gitea_paths, start=26):
        address = f"192.0.2.{index}"
        assert request("inherited", path, address)[0] == 404, path
        check_ip(address, "0")

    status, _, body = request("off", "/robots.txt", "192.0.2.7")
    assert (status, body) == (200, b"disk robots\n"), (status, body)
    assert request("off", "/.git", "192.0.2.8")[0] == 404
    check_ip("192.0.2.8", "0")

    disallow = (group + "Disallow: /\n").encode()
    status, _, body = request("disallow", "/robots.txt", "192.0.2.9")
    assert (status, body) == (200, disallow), (status, body)
    assert base_text.encode() not in body

    both = (group + "Disallow: /\n" + robots_rules).encode()
    status, _, body = request("both", "/robots.txt", "192.0.2.10")
    assert (status, body) == (200, both), (status, body)
    assert sum(line.startswith("Disallow: ") for line in body.decode().splitlines()) == 19
    assert b"Disallow: /info.php\n" not in body
    assert request("both", "/info.php", "192.0.2.11")[0] == 404
    check_ip("192.0.2.11", "0")
    for index, path in enumerate(("/.git", "/.git/", "/.git/config", "/.htaccess"), start=12):
        address = f"192.0.2.{index}"
        status, headers, _ = request("both", path, address)
        assert status == 403, (path, status, headers)
        assert "no-store" in headers.get("cache-control", "")
        check_ip(address, "1")

    status, headers, _ = request("both", "/phpinfo.php", "192.0.2.16")
    assert status == 403, (status, headers)
    check_ip("192.0.2.16", "1")
    status, headers, _ = request("both", "/backup.sql", "192.0.2.17")
    assert status == 403, (status, headers)
    check_ip("192.0.2.17", "1")
    assert request("both", "/.gitignore", "192.0.2.18")[0] == 404
    check_ip("192.0.2.18", "0")

    expected_excluded = (group + "Disallow: /\n" + "".join(
        f"Disallow: {path}\n" for path in robots_paths if path != "/.htaccess"
    )).encode()
    status, _, body = request("excluded", "/robots.txt", "192.0.2.19")
    assert (status, body) == (200, expected_excluded), (status, body)
    assert b"Disallow: /.htaccess\n" not in body
    assert request("excluded", "/.htaccess", "192.0.2.20")[0] == 404
    check_ip("192.0.2.20", "0")

    for index, path in enumerate(("/.git", "/.git/", "/.htaccess", "/backup.sql"), start=21):
        address = f"192.0.2.{index}"
        assert request("observe", path, address)[0] == 404, path
        check_ip(address, "0")

    updated_base = "User-agent: ArchiveBot\nAllow: /new-public/"
    base_path.write_text(updated_base)
    reload = sp.run([nginx, "-p", str(root), "-c", "nginx.conf", "-s", "reload"],
                    stdout=sp.PIPE, stderr=sp.PIPE, text=True)
    assert reload.returncode == 0, (reload.stdout, reload.stderr)
    updated_bait = updated_base + "\n\n" + group + robots_rules
    wait_for_response("inherited", "/robots.txt", "192.0.2.25", 200, updated_bait.encode())
finally:
    if proc.poll() is None:
        proc.send_signal(signal.SIGQUIT)
    proc.wait(timeout=5)


def invalid_source_test(name, source):
    invalid_config = root / name
    invalid_config.write_text(f"""
load_module {module};
worker_processes 1;
error_log stderr crit;
events {{}}
http {{
    honeypot_table {root / 'table'};
    server {{
        listen 127.0.0.1:{port};
        honeypot standard;
        honeypot_robots bait;
        honeypot_robots_source {source};
    }}
}}
""")
    result = sp.run([nginx, "-p", str(root), "-c", name, "-t"],
                    stdout=sp.PIPE, stderr=sp.PIPE, text=True)
    assert result.returncode != 0, (name, result.stdout, result.stderr)


invalid_source_test("invalid-relative.conf", "relative-robots.txt")
missing_source = root / "missing-robots.txt"
assert not missing_source.exists()
invalid_source_test("invalid-missing.conf", missing_source)
print("PASS robots.txt modes, inheritance, reload, detection, and invalid sources")
