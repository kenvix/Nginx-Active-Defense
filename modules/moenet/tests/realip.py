import http.client
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time


os.nice(19)
if len(sys.argv) != 2:
    raise SystemExit("usage: python3 modules/moenet/tests/realip.py NGINX_SOURCE_DIRECTORY")

objs = Path(sys.argv[1]).resolve() / "objs"
nginx = objs / "nginx"
module = os.getenv("MOENET_SO", str(objs / "ngx_http_moenet_module.so"))
load = f'load_module "{module}";' if module else ""
if not nginx.is_file() or (module and not Path(module).is_file()):
    raise SystemExit("missing Nginx or MoeNet build artifact")


def free_ports(count):
    sockets = [socket.socket() for _ in range(count)]
    try:
        for sock in sockets:
            sock.bind(("127.0.0.1", 0))
        return [sock.getsockname()[1] for sock in sockets]
    finally:
        for sock in sockets:
            sock.close()


location = '''
    location = /redirect { rewrite ^ /inspect last; }
    location / {
        default_type text/plain;
        return 200 "$remote_addr|$realip_remote_addr|$moenet_authenticated|$moenet_via_gateway|$moenet_direct|$moenet_ip_source|$http_x_forwarded_for";
    }
'''


def start(port, proxy_port=None, real_ip=False, x_real_ip=False):
    root = Path(tempfile.mkdtemp(prefix="moenet-realip-"))
    (root / "logs").mkdir()
    settings = ""
    proxy_server = ""
    if real_ip:
        settings = '''
    moenet_real_ip on;
    moenet_reject_untrusted_xff on;
    moenet_trusted_proxy 127.0.0.2/32;
    moenet_trusted_proxy 192.0.2.0/24;
    moenet_trusted_proxy 2001:db8:1::/64;
    moenet_allow_xff_from 127.0.0.3/32;
'''
        if x_real_ip:
            settings += "    moenet_x_real_ip on;\n"
    if proxy_port is not None:
        proxy_server = f'''
    server {{
        listen 127.0.0.1:{proxy_port} proxy_protocol;
        {location}
    }}
'''
    (root / "nginx.conf").write_text(f'''
{load}
daemon off;
master_process off;
pid {root}/nginx.pid;
error_log {root}/logs/error.log error;
events {{ worker_connections 64; }}
http {{
    access_log off;
    moenet on;
    moenet_key test;
    {settings}
    server {{
        listen 127.0.0.1:{port};
        {location}
    }}
    {proxy_server}
}}
''')
    proc = subprocess.Popen([nginx, "-p", root, "-c", "nginx.conf"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    for _ in range(100):
        if proc.poll() is not None:
            _, error = proc.communicate()
            raise RuntimeError(f"Nginx startup failed: {error!r}; logs: {root / 'logs/error.log'}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return proc
        except OSError:
            time.sleep(0.03)
    proc.terminate()
    proc.wait(timeout=5)
    raise RuntimeError(f"Nginx startup timed out: {root}")


def stop(proc):
    if proc.poll() is None:
        proc.terminate()
    proc.communicate(timeout=5)


def connect(port, peer, proxy=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5,
                                      source_address=(peer, 0))
    if proxy:
        family, source = proxy
        destination = "127.0.0.1" if family == "TCP4" else "::1"
        conn.connect()
        conn.sock.sendall(
            f"PROXY {family} {source} {destination} 12345 {port}\r\n".encode()
        )
    return conn


def request(conn, headers=(), path="/inspect"):
    conn.putrequest("GET", path, skip_host=True, skip_accept_encoding=True)
    conn.putheader("Host", "realip.test")
    for name, value in headers:
        conn.putheader(name, value)
    conn.endheaders()
    response = conn.getresponse()
    return response.status, response.read().decode("utf-8", errors="replace")


def single(port, peer, headers=(), proxy=None, path="/inspect"):
    conn = connect(port, peer, proxy)
    try:
        return request(conn, headers, path)
    finally:
        conn.close()


def state(result, remote, peer, auth, gateway, direct, source, xff=None):
    status, body = result
    assert status == 200, result
    fields = body.split("|", 6)
    expected = [remote, peer, str(auth), str(gateway), str(direct), source]
    assert len(fields) == 7 and fields[:6] == expected, (expected, result)
    if xff is not None:
        assert fields[6] == xff, (xff, result)


def status(result, expected):
    assert result[0] == expected, (expected, result)


port, proxy_port, default_port, xoff_port = free_ports(4)
strict = start(port, proxy_port, real_ip=True, x_real_ip=True)
try:
    trusted = "127.0.0.2"
    allowed = "127.0.0.3"
    direct = "127.0.0.4"
    key = [("MoeNet-Gateway-Token", "test")]
    guest = [("MoeNet-Gateway-Real-Guest-IP", "2001:db8:abcd::42")]
    xff = [("X-Forwarded-For", "203.0.113.7")]

    state(single(port, direct), direct, direct, 0, 0, 1, "direct")
    state(single(port, trusted, [("X-Forwarded-For", "198.51.100.7, 192.0.2.9")]),
          "198.51.100.7", trusted, 0, 1, 0, "xff")
    state(single(port, trusted, [("X-Forwarded-For", "2001:db8:abcd::7, 2001:db8:1::9")]),
          "2001:db8:abcd::7", trusted, 0, 1, 0, "xff")
    state(single(port, trusted, [("X-Forwarded-For", "198.51.100.8"),
                                  ("X-Forwarded-For", "192.0.2.10")]),
          "198.51.100.8", trusted, 0, 1, 0, "xff")
    status(single(port, trusted, [("X-Forwarded-For", "not-an-address")]), 400)
    status(single(port, direct, xff), 428)
    state(single(port, allowed, xff), allowed, allowed, 0, 0, 1, "direct", "203.0.113.7")
    state(single(port, trusted, [("X-Real-IP", "203.0.113.9")]),
          "203.0.113.9", trusted, 0, 1, 0, "x_real_ip")
    state(single(port, trusted, [("X-Real-IP", "2001:db8:abcd::9")], path="/redirect"),
          "2001:db8:abcd::9", trusted, 0, 1, 0, "x_real_ip")
    state(single(port, trusted, xff + [("X-Real-IP", "bad")]),
          "203.0.113.7", trusted, 0, 1, 0, "xff")
    status(single(port, trusted, [("X-Real-IP", "203.0.113.9"),
                                 ("X-Real-IP", "203.0.113.10")]), 400)
    status(single(port, trusted, [("X-Real-IP", "not-an-address")]), 400)
    status(single(port, trusted, [("X-Real-IP", "")]), 400)
    status(single(port, direct, [("X-Real-IP", "203.0.113.9")]), 428)
    state(single(port, direct, key + xff), direct, direct, 1, 1, 0, "direct")
    state(single(port, direct, key + [("X-Real-IP", "203.0.113.9")]),
          direct, direct, 1, 1, 0, "direct")
    state(single(port, direct, key + xff, path="/redirect"),
          direct, direct, 1, 1, 0, "direct")
    state(single(port, direct, key, path="/redirect"),
          direct, direct, 1, 1, 0, "direct")
    state(single(port, direct, path="/redirect"), direct, direct, 0, 0, 1, "direct")
    state(single(port, trusted, xff, path="/redirect"),
          "203.0.113.7", trusted, 0, 1, 0, "xff")
    state(single(port, direct, key + guest, path="/redirect"),
          "2001:db8:abcd::42", direct, 1, 1, 0, "moenet")
    status(single(port, direct, [("MoeNet-Gateway-Token", "wrong")]), 403)
    status(single(port, trusted, [("MoeNet-Gateway-Token", "wrong")] + xff), 403)
    status(single(port, direct, key + [("MoeNet-Gateway-Real-Guest-IP", "bad")]), 400)

    proxy4 = ("TCP4", "198.51.100.81")
    proxy6 = ("TCP6", "2001:db8:abcd::81")
    state(single(proxy_port, trusted, xff, proxy4), "198.51.100.81", trusted,
          0, 1, 0, "proxy_protocol")
    state(single(proxy_port, trusted, xff, proxy6), "2001:db8:abcd::81", trusted,
          0, 1, 0, "proxy_protocol")
    status(single(proxy_port, direct, proxy=proxy4), 403)
    state(single(proxy_port, direct, key + xff, proxy4), "198.51.100.81", direct,
          1, 1, 0, "proxy_protocol")
    state(single(proxy_port, direct, key + guest + xff, proxy4),
          "2001:db8:abcd::42", direct, 1, 1, 0, "moenet")
    status(single(proxy_port, trusted, [("MoeNet-Gateway-Token", "wrong")], proxy4), 403)
    status(single(proxy_port, direct, [("MoeNet-Gateway-Token", "wrong")] + guest, proxy4), 403)

    conn = connect(port, direct)
    try:
        state(request(conn, key + guest, "/redirect"), "2001:db8:abcd::42", direct,
              1, 1, 0, "moenet")
        peer_socket = conn.sock
        state(request(conn), direct, direct, 0, 0, 1, "direct")
        assert conn.sock is peer_socket
        state(request(conn, key + xff), direct, direct, 1, 1, 0, "direct")
        assert conn.sock is peer_socket
        state(request(conn), direct, direct, 0, 0, 1, "direct")
        assert conn.sock is peer_socket
        status(request(conn, xff), 428)
    finally:
        conn.close()
finally:
    stop(strict)

default = start(default_port)
try:
    state(single(default_port, "127.0.0.4", xff), "127.0.0.4", "127.0.0.4",
          0, 0, 1, "direct")
    state(single(default_port, "127.0.0.4", key + guest), "2001:db8:abcd::42",
          "127.0.0.4", 1, 1, 0, "moenet")
finally:
    stop(default)

xoff = start(xoff_port, real_ip=True)
try:
    state(single(xoff_port, "127.0.0.2", [("X-Real-IP", "203.0.113.9")]),
          "127.0.0.2", "127.0.0.2", 0, 0, 1, "direct")
    state(single(xoff_port, "127.0.0.4", [("X-Real-IP", "203.0.113.9")]),
          "127.0.0.4", "127.0.0.4", 0, 0, 1, "direct")
finally:
    stop(xoff)

off_port = free_ports(1)[0]
off_root = Path(tempfile.mkdtemp(prefix="moenet-off-"))
(off_root / "logs").mkdir()
(off_root / "nginx.conf").write_text(f'''
{load}
daemon off;
master_process off;
error_log stderr error;
events {{}}
http {{
    moenet off;
    server {{
        listen 127.0.0.1:{off_port};
        location = /inspect {{
            return 200 "$moenet_ip_source|$moenet_authenticated|$moenet_via_gateway|$moenet_direct";
        }}
        location = /silent {{ return 200 "off"; }}
    }}
    server {{
        listen 127.0.0.1:{off_port};
        server_name default-off.test;
        location / {{ return 200 "default off"; }}
    }}
}}
''')
off_proc = subprocess.Popen([nginx, "-p", off_root, "-c", "nginx.conf"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
try:
    for _ in range(100):
        try:
            result = single(off_port, "127.0.0.4")
            break
        except ConnectionRefusedError:
            if off_proc.poll() is not None:
                raise RuntimeError(off_proc.communicate())
            time.sleep(0.03)
    else:
        raise RuntimeError("MoeNet off startup timed out")
    assert result == (200, "direct|0|0|1"), result
    assert single(off_port, "127.0.0.4", path="/silent") == (200, "off")
    conn = connect(off_port, "127.0.0.4")
    try:
        conn.putrequest("GET", "/", skip_host=True)
        conn.putheader("Host", "default-off.test")
        conn.endheaders()
        response = conn.getresponse()
        assert (response.status, response.read()) == (200, b"default off")
    finally:
        conn.close()
finally:
    stop(off_proc)

(off_root / "default.conf").write_text(f'''
{load}
daemon off;
master_process off;
error_log stderr error;
events {{}}
http {{
    server {{ listen 127.0.0.1:{off_port}; location / {{ return 200 "default off"; }} }}
}}
''')
default_proc = subprocess.Popen([nginx, "-p", off_root, "-c", "default.conf"],
                                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
try:
    for _ in range(100):
        try:
            result = single(off_port, "127.0.0.4")
            break
        except ConnectionRefusedError:
            if default_proc.poll() is not None:
                raise RuntimeError(default_proc.communicate())
            time.sleep(0.03)
    else:
        raise RuntimeError("MoeNet default startup timed out")
    assert result == (200, "default off"), result
finally:
    stop(default_proc)

for http_setting, server_setting, location_setting in (
    ("set_real_ip_from 127.0.0.1;", "", ""),
    ("", "set_real_ip_from 127.0.0.1;", ""),
    ("", "", "set_real_ip_from 127.0.0.1;"),
):
    root = Path(tempfile.mkdtemp(prefix="moenet-realip-conflict-"))
    (root / "logs").mkdir()
    (root / "nginx.conf").write_text(f'''
{load}
pid {root}/nginx.pid;
error_log stderr error;
events {{}}
http {{
    moenet on;
    moenet_key test;
    moenet_real_ip on;
    {http_setting}
    server {{
        listen 127.0.0.1:{port};
        {server_setting}
        location / {{ {location_setting} return 200; }}
    }}
}}
''')
    result = subprocess.run([nginx, "-p", root, "-c", "nginx.conf", "-t"],
                            capture_output=True, text=True)
    assert result.returncode != 0 and "moenet_real_ip cannot be combined with set_real_ip_from" in result.stderr, result

print("MoeNet real IP integration tests passed")
