import http.client
import os
import secrets
import signal
import subprocess as sp
import sys
import tempfile
import time
import socket
from pathlib import Path


os.nice(19)
if len(sys.argv) != 2:
    raise SystemExit(
        "usage: python3 modules/honeypot/tests/require_encoding.py NGINX_SOURCE_DIRECTORY"
    )

nginx_source = Path(sys.argv[1]).resolve()
obj = nginx_source / "objs"
nginx = obj / "nginx"
module = obj / "ngx_http_honeypot_module.so"
moenet_module = obj / "ngx_http_moenet_module.so"
ctl = obj / "honeypotctl"
for artifact in (nginx, module, moenet_module, ctl):
    if not artifact.is_file():
        raise SystemExit(f"missing build artifact: {artifact}")


def request(port, host, path="/ordinary", method="GET", headers=(), body=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=4)
    try:
        conn.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
        conn.putheader("Host", host)
        for name, value in headers:
            conn.putheader(name, value)
        if body is not None:
            conn.putheader("Content-Length", str(len(body)))
        if not any(name.lower() == "connection" for name, _ in headers):
            conn.putheader("Connection", "close")
        conn.endheaders(body)
        response = conn.getresponse()
        response_headers = {}
        for name, value in response.getheaders():
            response_headers.setdefault(name.lower(), []).append(value)
        return response.status, response_headers, response.read()
    finally:
        conn.close()


def keepalive_request(conn, host, headers=()):
    conn.putrequest("GET", "/ordinary", skip_host=True, skip_accept_encoding=True)
    conn.putheader("Host", host)
    for name, value in headers:
        conn.putheader(name, value)
    conn.endheaders()
    response = conn.getresponse()
    response_headers = {}
    for name, value in response.getheaders():
        response_headers.setdefault(name.lower(), []).append(value)
    return response.status, response_headers, response.read()


def proxy_protocol_request(port, host, source_ip, path="/ordinary", headers=()):
    lines = [
        f"PROXY TCP4 {source_ip} 127.0.0.1 54321 {port}\r\n",
        f"GET {path} HTTP/1.1\r\n",
        f"Host: {host}\r\n",
    ]
    lines.extend(f"{name}: {value}\r\n" for name, value in headers)
    lines.extend(("Connection: close\r\n", "\r\n"))
    with socket.create_connection(("127.0.0.1", port), timeout=4) as sock:
        sock.settimeout(4)
        sock.sendall("".join(lines).encode())
        response = http.client.HTTPResponse(sock)
        response.begin()
        response_headers = {}
        for name, value in response.getheaders():
            response_headers.setdefault(name.lower(), []).append(value)
        return response.status, response_headers, response.read()


def assert_406(result, method="GET"):
    status, headers, body = result
    assert status == 406, (status, headers, body)
    assert any("text/html" in value.lower() for value in headers.get("content-type", [])), headers
    vary = ",".join(headers.get("vary", []))
    assert any(value.strip().lower() == "accept-encoding" for value in vary.split(",")), headers
    assert any("no-store" in value.lower() for value in headers.get("cache-control", [])), headers
    if method == "HEAD":
        assert body == b"", body
    else:
        page = body.decode("utf-8")
        for text in ("406", "请更新浏览器", "Please update your browser", "Retry",
                     "Zstandard", "Brotli"):
            assert text in page, (text, page)


def assert_ordinary(result, method="GET"):
    status, headers, body = result
    assert status == 200, (status, headers, body)
    if method == "HEAD":
        assert body == b"", body
    else:
        assert body == b"ordinary response\n", body


def check_ip(ip, expected):
    actual = sp.check_output([ctl, "check", ip], text=True).strip()
    assert actual == expected, (ip, actual, expected)


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def start_nginx(root, port, host, headers=()):
    proc = sp.Popen(
        [nginx, "-p", str(root), "-c", "nginx.conf"],
        stdout=sp.DEVNULL,
        stderr=sp.PIPE,
        text=True,
    )
    try:
        for _ in range(100):
            if proc.poll() is not None:
                break
            try:
                if request(port, host, headers=headers)[0] == 200:
                    return proc
            except OSError:
                pass
            time.sleep(0.02)
        _, error = proc.communicate(timeout=5)
        raise RuntimeError(f"nginx startup failed: {error}")
    except BaseException:
        if proc.poll() is None:
            proc.send_signal(signal.SIGQUIT)
            proc.wait(timeout=5)
        raise


def stop_nginx(proc):
    if proc.poll() is None:
        proc.send_signal(signal.SIGQUIT)
    proc.communicate(timeout=5)


def server_block(port, name, directives="", proxy_protocol=False):
    listen = f"127.0.0.1:{port}"
    if proxy_protocol:
        listen += " proxy_protocol"
    return f"""
    server {{
        listen {listen};
        server_name {name};
        {directives}
        include {root / 'ordinary-location.conf'};
    }}
    """


root = Path(tempfile.mkdtemp(prefix="hp-require-encoding-"))
if os.getuid() == 0:
    import pwd

    nobody = pwd.getpwnam("nobody").pw_uid
    os.chown(root, nobody, -1)
os.environ.update(HP_TABLE=str(root / "table"), HP_DB=str(root / "db"), HP_CAP="32")
sp.run([ctl, "init"], check=True)
if os.getuid() == 0:
    os.chown(root / "table", nobody, -1)
(root / "logs").mkdir()
(root / "ordinary-location.conf").write_text(
    'location = /ordinary {\n'
    '    default_type text/plain;\n'
    '    return 200 "ordinary response\\n";\n'
    '}\n'
)

port = free_port()
proxy_protocol_port = free_port()
proxy_zero = """
        set_real_ip_from 127.0.0.1/32;
        real_ip_header X-Forwarded-For;
        honeypot_proxy 0;
"""
realip = """
        set_real_ip_from 127.0.0.1/32;
        real_ip_header X-Forwarded-For;
"""
untrusted_realip = """
        set_real_ip_from 127.0.0.2/32;
        real_ip_header X-Forwarded-For;
"""
proxy_protocol_realip = """
        set_real_ip_from 127.0.0.1/32;
        real_ip_header proxy_protocol;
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
    honeypot_require_encoding gzip_or_zstd_or_br;
    {server_block(port, 'inherited')}
    {server_block(port, 'restricted', 'honeypot_require_encoding zstd_or_br;')}
    {server_block(port, 'off', 'honeypot_require_encoding off;')}
    {server_block(port, 'proxy-one', 'honeypot_proxy 1;')}
    {server_block(port, 'trusted', 'honeypot_trusted_proxy 127.0.0.1/32;')}
    {server_block(port, 'realip', realip)}
    {server_block(port, 'realip-proxy-zero', proxy_zero)}
    {server_block(port, 'untrusted-realip', untrusted_realip)}
    {server_block(port, 'extreme', 'honeypot extreme;')}
    {server_block(proxy_protocol_port, 'proxy-protocol-direct', 'honeypot extreme;', True)}
    {server_block(proxy_protocol_port, 'proxy-protocol-realip', proxy_protocol_realip, True)}
    {server_block(proxy_protocol_port, 'proxy-protocol-trusted',
                  'honeypot_trusted_proxy 127.0.0.1/32;', True)}
}}
"""
(root / "nginx.conf").write_text(config)

proc = start_nginx(root, port, "inherited", [("Accept-Encoding", "gzip")])
try:
    for method in ("GET", "HEAD", "POST"):
        body = b"payload" if method == "POST" else None
        assert_406(request(port, "inherited", method=method, body=body), method)
        assert_ordinary(
            request(port, "inherited", method=method,
                    headers=[("Accept-Encoding", "br")], body=body),
            method,
        )

    for protocol in ("websocket", "h2c"):
        assert_ordinary(request(port, "inherited", headers=[
            ("Connection", "keep-alive, Upgrade"),
            ("Upgrade", protocol),
        ]))
    assert_406(request(port, "inherited", headers=[("Upgrade", "websocket")]))
    assert_406(request(port, "inherited", headers=[
        ("Connection", "keep-alive, Upgrade")
    ]))
    assert_406(request(port, "inherited", headers=[
        ("Connection", "notupgrade"),
        ("Upgrade", "websocket"),
    ]))
    assert_406(request(port, "inherited", headers=[
        ("Connection", "keep-alive, Upgrade"),
        ("Upgrade", ""),
    ]))

    for accept in (
        "application/json, text/event-stream",
        "Text/Event-Stream",
        "text/event-stream;q=0.5",
        "text/event-stream;charset=utf-8",
    ):
        assert_ordinary(request(port, "inherited", headers=[("Accept", accept)]))
    assert_ordinary(request(port, "inherited", headers=[
        ("Accept", "application/json"),
        ("Accept", "text/event-stream"),
    ]))
    for accept in (
        "text/event-stream;q=0",
        "*/*",
        "text/*",
        "text/event-streamx",
        'application/json; profile="text/event-stream"',
    ):
        assert_406(request(port, "inherited", headers=[("Accept", accept)]))

    assert_406(request(port, "inherited", headers=[("Accept-Encoding", "")]))
    assert_406(request(port, "inherited", headers=[("Accept-Encoding", "identity")]))
    assert_406(request(port, "inherited", headers=[
        ("Accept-Encoding", "gzip;q=0, zstd;q=0, br;q=0")
    ]))

    for value in (
        "gzip",
        "zstd;q=0.25",
        "br;q=0.001",
        "gzip;q=0, br",
        "*;q=1",
        "*;q=1, gzip;q=0",
    ):
        assert_ordinary(request(port, "inherited", headers=[("Accept-Encoding", value)]))
    assert_ordinary(request(port, "inherited", headers=[("aCcEpT-EnCoDiNg", "GzIp;q=0.5")]))
    assert_ordinary(request(port, "inherited", headers=[
        ("Accept-Encoding", "gzip;q=0"),
        ("Accept-Encoding", "br"),
    ]))
    assert_406(request(port, "inherited", headers=[
        ("Accept-Encoding", "*;q=1, gzip;q=0, zstd;q=0, br;q=0")
    ]))

    assert_406(request(port, "restricted", headers=[("Accept-Encoding", "gzip")]))
    for value in ("zstd", "br", "*;q=1", "*;q=1, gzip;q=0", "gzip;q=0, br"):
        assert_ordinary(request(port, "restricted", headers=[("Accept-Encoding", value)]))
    assert_406(request(port, "restricted", headers=[
        ("Accept-Encoding", "*;q=1, zstd;q=0, br;q=0")
    ]))

    for host in ("off", "proxy-one", "trusted", "realip", "realip-proxy-zero"):
        headers = [("Accept-Encoding", "identity")]
        if host in ("realip", "realip-proxy-zero"):
            headers.append(("X-Forwarded-For", "192.0.2.40"))
        assert_ordinary(request(port, host, headers=headers))

    assert_406(request(port, "untrusted-realip", headers=[
        ("Accept-Encoding", "identity"),
        ("X-Forwarded-For", "192.0.2.41"),
    ]))

    assert_406(request(port, "extreme", "/probe.php", headers=[]))
    check_ip("127.0.0.1", "0")

    assert_406(proxy_protocol_request(
        proxy_protocol_port, "proxy-protocol-direct", "192.0.2.50"
    ))
    check_ip("127.0.0.1", "0")
    check_ip("192.0.2.50", "0")
    assert_ordinary(proxy_protocol_request(
        proxy_protocol_port,
        "proxy-protocol-direct",
        "192.0.2.51",
        headers=[("Accept-Encoding", "gzip")],
    ))
    assert_ordinary(proxy_protocol_request(
        proxy_protocol_port, "proxy-protocol-realip", "192.0.2.52"
    ))
    assert_ordinary(proxy_protocol_request(
        proxy_protocol_port, "proxy-protocol-trusted", "192.0.2.53"
    ))
finally:
    stop_nginx(proc)

no_table_root = Path(tempfile.mkdtemp(prefix="hp-require-encoding-no-table-"))
if os.getuid() == 0:
    os.chown(no_table_root, nobody, -1)
(no_table_root / "logs").mkdir()
no_table_port = free_port()
missing_table = no_table_root / "missing-table"
assert not missing_table.exists()
(no_table_root / "ordinary-location.conf").write_text(
    'location = /ordinary {\n'
    '    default_type text/plain;\n'
    '    return 200 "ordinary response\\n";\n'
    '}\n'
)
no_table_config = f"""
load_module {module};
worker_processes 1;
daemon off;
error_log stderr crit;

events {{}}
http {{
    access_log off;
    honeypot_table {missing_table};
    {server_block(no_table_port, 'default-off')}
    {server_block(no_table_port, 'required-no-table',
                  'honeypot_require_encoding zstd_or_br;')}
}}
"""
(no_table_root / "nginx.conf").write_text(no_table_config)
no_table_proc = start_nginx(no_table_root, no_table_port, "default-off")
try:
    assert_ordinary(request(no_table_port, "default-off"))
    assert_406(request(no_table_port, "required-no-table",
                       headers=[("Accept-Encoding", "gzip")]))
    assert_ordinary(request(no_table_port, "required-no-table",
                            headers=[("Accept-Encoding", "br")]))
finally:
    stop_nginx(no_table_proc)

moenet_root = Path(tempfile.mkdtemp(prefix="hp-require-encoding-moenet-"))
if os.getuid() == 0:
    os.chown(moenet_root, nobody, -1)
os.environ.update(HP_TABLE=str(moenet_root / "table"),
                  HP_DB=str(moenet_root / "db"), HP_CAP="32")
sp.run([ctl, "init"], check=True)
if os.getuid() == 0:
    os.chown(moenet_root / "table", nobody, -1)
(moenet_root / "logs").mkdir()
moenet_port = free_port()
(moenet_root / "ordinary-location.conf").write_text(
    'location = /ordinary {\n'
    '    default_type text/plain;\n'
    '    return 200 "ordinary response\\n";\n'
    '}\n'
)
test_key = secrets.token_hex(32)
moenet_config = f"""
load_module {moenet_module};
load_module {module};
worker_processes 1;
daemon off;
error_log stderr crit;

events {{}}
http {{
    access_log off;
    moenet on;
    moenet_key "{test_key}";
    honeypot_table {moenet_root / 'table'};
    honeypot_require_encoding gzip_or_zstd_or_br;
    server {{
        listen 127.0.0.1:{moenet_port};
        server_name moenet-combined;
        honeypot extreme;
        include {moenet_root / 'ordinary-location.conf'};
    }}
}}
"""
(moenet_root / "nginx.conf").write_text(moenet_config)
moenet_proc = start_nginx(
    moenet_root, moenet_port, "moenet-combined", [("Accept-Encoding", "gzip")]
)
try:
    conn = http.client.HTTPConnection("127.0.0.1", moenet_port, timeout=4)
    try:
        assert_ordinary(keepalive_request(
            conn, "moenet-combined", [("MoeNet-Gateway-Token", test_key)]
        ))
        assert_406(keepalive_request(conn, "moenet-combined"))
        assert_ordinary(keepalive_request(
            conn,
            "moenet-combined",
            [
                ("MoeNet-Gateway-Token", test_key),
                ("MoeNet-Gateway-Real-Guest-IP", "192.0.2.60"),
            ],
        ))
        assert_406(keepalive_request(conn, "moenet-combined"))
    finally:
        conn.close()

    assert_406(request(moenet_port, "moenet-combined", headers=[
        ("MoeNet-Gateway-Real-Guest-IP", "192.0.2.61")
    ]))
    wrong_key = request(moenet_port, "moenet-combined", headers=[
        ("MoeNet-Gateway-Token", "invalid-test-key")
    ])
    assert wrong_key[0] == 403, (wrong_key[0], wrong_key[1], wrong_key[2])
    assert_406(request(moenet_port, "moenet-combined"))
    check_ip("127.0.0.1", "0")
finally:
    stop_nginx(moenet_proc)

print("PASS require_encoding negotiation, PROXY protocol, MoeNet authentication, "
      "proxy exemptions, and no-table handling")
