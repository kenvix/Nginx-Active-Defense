import http.client
import http.server
import os
import re
import signal
import socket
import subprocess as sp
import sys
import tempfile
import threading
import time
from pathlib import Path


os.nice(19)
if len(sys.argv) != 2:
    raise SystemExit("usage: python3 modules/honeypot/tests/error_pages.py NGINX_SOURCE_DIRECTORY")

obj = Path(sys.argv[1]).resolve() / "objs"
nginx = obj / "nginx"
module = obj / "ngx_http_honeypot_module.so"
for artifact in (nginx, module):
    if not artifact.is_file():
        raise SystemExit(f"missing build artifact: {artifact}")
version_output = sp.run([nginx, "-v"], capture_output=True, text=True, check=True).stderr
version_match = re.search(r"nginx/(\d+)\.(\d+)\.(\d+)", version_output)
assert version_match, version_output
nginx_version = tuple(map(int, version_match.groups()))

root = Path(tempfile.mkdtemp(prefix="hp-error-pages-"))
if os.getuid() == 0:
    import pwd
    os.chown(root, pwd.getpwnam("nobody").pw_uid, -1)
(root / "logs").mkdir()
(root / "files").mkdir()
(root / "files" / "existing.txt").write_text("existing file\n", encoding="utf-8")
(root / "custom.html").write_text("<html>custom 404 page</html>\n", encoding="utf-8")
(root / "final.html").write_text("<html>recursive error page</html>\n", encoding="utf-8")

codes = (*range(400, 417), 421, 429, *range(500, 506), 507)
chrome = (
    ("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
                   "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"),
    ("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"),
    ("Sec-Fetch-Dest", "document"),
    ("Sec-Fetch-Mode", "navigate"),
    ("Sec-Fetch-Site", "none"),
    ("Sec-Fetch-User", "?1"),
)


class Upstream(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    responses = {
        "/upstream/html": (404, "text/html; charset=utf-8", b"<html>upstream HTML</html>\n"),
        "/upstream/json": (503, "application/json", b'{"error":"upstream JSON"}\n'),
    }

    def respond(self, head=False):
        status, content_type, body = self.responses[self.path]
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Upstream", "preserved")
        self.send_header("Cache-Control", "private, max-age=30")
        if status == 503:
            self.send_header("Retry-After", "60")
        self.end_headers()
        if not head:
            self.wfile.write(body)

    def do_GET(self):
        self.respond()

    def do_HEAD(self):
        self.respond(head=True)

    def log_message(self, *args):
        pass


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def exchange(conn, host, path, method="GET", headers=()):
    conn.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
    conn.putheader("Host", host)
    for name, value in headers:
        conn.putheader(name, value)
    conn.endheaders()
    response = conn.getresponse()
    fields = {}
    for name, value in response.getheaders():
        fields.setdefault(name.lower(), []).append(value)
    return response.status, fields, response.read()


def request(port, host, path, method="GET", headers=()):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        try:
            return exchange(conn, host, path, method, headers)
        except (OSError, http.client.HTTPException) as exc:
            raise AssertionError((host, path, method, repr(exc))) from exc
    finally:
        conn.close()


def probe(port, host, path, method="GET"):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        try:
            return exchange(conn, host, path, method)
        except http.client.RemoteDisconnected:
            return None
    finally:
        conn.close()


def header(fields, name):
    return ", ".join(fields.get(name.lower(), []))


def page(result, status, head=False):
    actual, fields, body = result
    assert actual == status, (status, actual, fields, body[:200])
    assert "text/html" in header(fields, "content-type").lower(), (status, fields, body[:200])
    assert header(fields, "content-length").isdigit(), fields
    if head:
        assert body == b"", body
        return int(header(fields, "content-length"))
    assert int(header(fields, "content-length")) == len(body), fields
    text = body.decode("utf-8")
    assert f"HTTP {status}" in text, text
    assert 'lang="en"' in text, text
    assert re.search(r"[\u4e00-\u9fff]", text), text
    assert re.search(r"prefers-color-scheme\s*:\s*dark", text, re.I), text
    if status == 404:
        assert "页面未找到" in text, text
    return len(body)


def empty_error(result, status):
    actual, fields, body = result
    assert actual == status and body == b"", (status, actual, fields, body[:200])
    assert header(fields, "content-length") == "0", fields
    return fields


def start(config, port):
    conf = root / "nginx.conf"
    conf.write_text(config, encoding="utf-8")
    proc = sp.Popen([nginx, "-p", str(root), "-c", str(conf)],
                    stdout=sp.DEVNULL, stderr=sp.PIPE, text=True)
    for _ in range(200):
        if proc.poll() is not None:
            raise RuntimeError(f"nginx failed: {proc.communicate()[1]}")
        try:
            if request(port, "default", "/ok")[0] == 200:
                return proc
        except AssertionError as exc:
            if not isinstance(exc.__cause__, OSError):
                raise
        time.sleep(0.02)
    proc.terminate()
    proc.wait(timeout=5)
    raise RuntimeError("nginx startup timed out")


def stop(proc):
    if proc.poll() is None:
        proc.send_signal(signal.SIGQUIT)
    _, error = proc.communicate(timeout=5)
    assert "exited on signal" not in error, error


def server(port, name, locations, settings=""):
    return f"""
    server {{
      listen 127.0.0.1:{port};
      server_name {name};
      {settings}
      {locations}
    }}
    """


def config(servers, settings=""):
    return f"""
load_module {module};
worker_processes 1;
daemon off;
error_log stderr error;
events {{}}
http {{
  access_log off;
  root {root};
  default_type text/plain;
  honeypot_table {root}/absent-table;
  {settings}
  {servers}
}}
"""


with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Upstream) as upstream:
    thread = threading.Thread(target=upstream.serve_forever, daemon=True)
    thread.start()
    port = free_port()
    status_locations = "\n".join(
        f"location = /status/{code} {{ return {code}; }}" for code in codes
    )
    native_port = free_port()
    native_config = f"""
    worker_processes 1;
    daemon off;
    error_log stderr error;
    events {{}}
    http {{
      access_log off;
      server {{
        listen 127.0.0.1:{native_port};
        location = /ok {{ return 200 "normal response\\n"; }}
        {status_locations}
      }}
    }}
    """
    native_proc = start(native_config, native_port)
    try:
        native = {code: probe(native_port, "default", f"/status/{code}") for code in codes}
        closed = [code for code, result in native.items() if result is None]
        empty = [code for code, result in native.items() if result is not None and not result[2]]
        print(f"Nginx {'.'.join(map(str, nginx_version))} native closed={closed}, empty={empty}")
    finally:
        stop(native_proc)
    locations = f"""
      location = /ok {{ return 200 "normal response\\n"; }}
      {status_locations}
      location = /auth {{ add_header WWW-Authenticate 'Basic realm="test"' always; return 401; }}
      location = /method {{ add_header Allow 'GET, HEAD' always; return 405; }}
      location = /retry {{ add_header Retry-After 120 always; return 429; }}
      location = /range {{ add_header Content-Range 'bytes */1234' always; return 416; }}
      location = /headers {{ add_header X-Request-ID test-id always;
        add_header Vary Accept-Encoding always; return 503; }}
      location = /return-text {{ return 404 "custom text response\\n"; }}
      location = /return-html {{ default_type text/html; return 503 '<html>custom return HTML</html>'; }}
      location = /redirect301 {{ return 301 /target; }}
      location = /redirect302 {{ return 302 /target; }}
      location = /redirect307 {{ return 307 /target; }}
      location = /redirect308 {{ return 308 /target; }}
      location = /not-modified {{ return 304; }}
      location = /teapot {{ return 418; }}
      location /files/ {{ try_files $uri =404; }}
      location /upstream/ {{ proxy_intercept_errors off; proxy_pass http://127.0.0.1:{upstream.server_port}; }}
      location = /custom.html {{ internal; }}
      location = /final.html {{ internal; }}
      location = /stage {{ internal; return 503; }}
    """
    servers = "".join((
        server(port, "default", locations),
        server(port, "enabled", locations, "honeypot_error_pages on; honeypot strong;"),
        server(port, "disabled", locations, "honeypot_error_pages off;"),
        server(port, "encoding-off", locations,
               "honeypot_error_pages off; honeypot_require_encoding gzip_or_zstd_or_br;"),
        server(port, "custom", locations, "error_page 404 /custom.html;"),
        server(port, "custom-off", locations,
               "honeypot_error_pages off; error_page 404 /custom.html;"),
        server(port, "recursive", locations,
               "recursive_error_pages on; error_page 404 = /stage; error_page 503 /final.html;"),
        server(port, "recursive-off", locations,
               "honeypot_error_pages off; recursive_error_pages on; "
               "error_page 404 = /stage; error_page 503 /final.html;"),
    ))
    proc = start(config(servers), port)
    try:
        for code in codes:
            result = probe(port, "default", f"/status/{code}")
            head = probe(port, "default", f"/status/{code}", "HEAD")
            if code in closed:
                assert result is None and head is None, (code, result, head)
                continue
            if code in empty:
                empty_error(result, code)
                empty_error(head, code)
                continue
            length = page(result, code)
            assert page(head, code, True) == length
        page(request(port, "enabled", "/status/404"), 404)
        page(request(port, "default", "/status/404", headers=chrome), 404)
        for code in codes:
            result = probe(port, "disabled", f"/status/{code}")
            head = probe(port, "disabled", f"/status/{code}", "HEAD")
            if code in closed:
                assert result is None and head is None, (code, result, head)
            else:
                empty_error(result, code)
                empty_error(head, code)

        for path, code, name, value in (
            ("/auth", 401, "www-authenticate", 'Basic realm="test"'),
            ("/method", 405, "allow", "GET, HEAD"),
            ("/retry", 429, "retry-after", "120"),
            ("/range", 416, "content-range", "bytes */1234"),
        ):
            fields = empty_error(request(port, "disabled", path), code)
            assert value in header(fields, name), fields

        for method in ("GET", "HEAD"):
            fields = empty_error(request(port, "encoding-off", "/files/existing.txt", method), 406)
            assert "accept-encoding" in header(fields, "vary").lower(), fields
            assert "no-store" in header(fields, "cache-control").lower(), fields
        status, fields, body = request(port, "encoding-off", "/files/existing.txt",
                                       headers=(("Accept-Encoding", "gzip"),))
        assert (status, body) == (200, b"existing file\n"), (status, fields, body)

        for path, code, name, value in (
            ("/auth", 401, "www-authenticate", 'Basic realm="test"'),
            ("/method", 405, "allow", "GET, HEAD"),
            ("/retry", 429, "retry-after", "120"),
            ("/range", 416, "content-range", "bytes */1234"),
            ("/headers", 503, "x-request-id", "test-id"),
        ):
            result = request(port, "default", path)
            page(result, code)
            assert value in header(result[1], name), result[1]
        assert "Accept-Encoding" in header(request(port, "default", "/headers")[1], "vary")

        for host, path, code, expected in (
            ("custom", "/status/404", 404, b"<html>custom 404 page</html>\n"),
            ("custom-off", "/status/404", 404, b"<html>custom 404 page</html>\n"),
            ("recursive", "/status/404", 503, b"<html>recursive error page</html>\n"),
            ("recursive-off", "/status/404", 503, b"<html>recursive error page</html>\n"),
            ("default", "/return-text", 404, b"custom text response\n"),
            ("disabled", "/return-text", 404, b"custom text response\n"),
            ("default", "/return-html", 503, b"<html>custom return HTML</html>"),
            ("disabled", "/return-html", 503, b"<html>custom return HTML</html>"),
            ("default", "/ok", 200, b"normal response\n"),
            ("default", "/files/existing.txt", 200, b"existing file\n"),
        ):
            actual, fields, body = request(port, host, path)
            assert (actual, body) == (code, expected), (host, path, actual, fields, body)
        page(request(port, "default", "/files/missing.txt"), 404)

        for code in (301, 302, 307, 308):
            status, fields, body = request(port, "default", f"/redirect{code}")
            assert status == code and header(fields, "location").endswith("/target"), (status, fields, body)
            assert b"lang=\"en\"" not in body, body
        assert request(port, "default", "/not-modified")[::2] == (304, b"")
        assert request(port, "default", "/teapot")[::2] == (418, b"")

        for path, (code, content_type, body) in Upstream.responses.items():
            for host in ("default", "disabled"):
                status, fields, actual = request(port, host, path)
                assert (status, actual) == (code, body), (path, status, fields, actual)
                assert content_type in header(fields, "content-type"), fields
                assert header(fields, "x-upstream") == "preserved", fields
                assert header(fields, "cache-control") == "private, max-age=30", fields
                if code == 503:
                    assert header(fields, "retry-after") == "60", fields
                status, fields, actual = request(port, host, path, "HEAD")
                assert status == code and actual == b"" and int(header(fields, "content-length")) == len(body)

        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            page(exchange(conn, "default", "/status/404", headers=chrome), 404)
            peer = conn.sock
            assert peer is not None
            assert exchange(conn, "default", "/ok")[::2] == (200, b"normal response\n")
            assert conn.sock is peer
            page(exchange(conn, "default", "/status/403", "HEAD"), 403, True)
            assert conn.sock is peer
            page(exchange(conn, "default", "/status/404"), 404)
            assert conn.sock is peer
        finally:
            conn.close()
    finally:
        stop(proc)

    second_port = free_port()
    second_servers = "".join((
        server(second_port, "default", locations),
        server(second_port, "enabled", locations, "honeypot_error_pages on;"),
        server(second_port, "disabled", locations, "honeypot_error_pages off;"),
    ))
    proc = start(config(second_servers, "honeypot_error_pages off;"), second_port)
    try:
        for host in ("default", "disabled"):
            empty_error(request(second_port, host, "/status/404"), 404)
        page(request(second_port, "enabled", "/status/404"), 404)
    finally:
        stop(proc)

    off_port = free_port()
    off_servers = "".join((
        server(off_port, "default", locations),
        server(off_port, "disabled", locations, "honeypot_error_pages off;"),
        server(off_port, "encoding-off", locations, "honeypot_require_encoding gzip_or_zstd_or_br;"),
    ))
    proc = start(config(off_servers, "honeypot_error_pages off;"), off_port)
    try:
        for host in ("default", "disabled"):
            empty_error(request(off_port, host, "/status/404"), 404)
            assert request(off_port, host, "/return-text")[::2] == (404, b"custom text response\n")
        fields = empty_error(request(off_port, "encoding-off", "/files/existing.txt"), 406)
        assert "accept-encoding" in header(fields, "vary").lower(), fields
        assert "no-store" in header(fields, "cache-control").lower(), fields
    finally:
        stop(proc)
        upstream.shutdown()

print("PASS bilingual error pages, configuration, headers, browser and keepalive, "
      "custom responses, upstreams, redirects, and try_files")
