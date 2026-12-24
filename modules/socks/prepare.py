"""Build the upstream translation unit from this exact Nginx source tree."""

from pathlib import Path
import sys


def adapt(source):
    def replace_once(old, new):
        nonlocal source
        if source.count(old) != 1:
            raise SystemExit(f"Unsupported Nginx upstream source near {old!r}")
        source = source.replace(old, new)

    # The upstream module owns this request context. It must remain unused
    # by the original code, including when a dynamic module is reloaded.
    if "module_ctx(r, ngx_http_upstream_module)" in source:
        raise SystemExit("The upstream module already uses its request context")
    replace_once("#include <ngx_http.h>", """#include <ngx_http.h>
#include <transport.h>

#define ngx_http_transport(r) \\
    ((ngx_http_upstream_transport_t *) ngx_http_get_module_ctx(r, ngx_http_upstream_module))

void
ngx_http_upstream_attach_transport(ngx_http_request_t *r,
    ngx_http_upstream_transport_t *transport)
{
    ngx_http_set_ctx(r, transport, ngx_http_upstream_module);
}""")

    replace_once("""    if (u->resolved == NULL) {

        uscf = u->conf->upstream;

    } else {""", """    uscf = u->conf->upstream;

    if (ngx_http_transport(r)) {
        ngx_int_t  status;

        status = ngx_http_transport(r)->route(r, u, &uscf);
        if (status != NGX_OK) {
            ngx_http_upstream_finalize_request(r, u, status);
            return;
        }
    }

    if (u->resolved != NULL) {""")

    replace_once("    rc = ngx_event_connect_peer(&u->peer);", """    rc = ngx_http_transport(r) ? ngx_http_transport(r)->connect(r, u)
                               : ngx_event_connect_peer(&u->peer);""")

    # A retry can use NGX_PEER_NEXT on 403/404. Never save the tunnel
    # in a keepalive pool keyed by just the SOCKS server.
    free = "        u->peer.free(&u->peer, u->peer.data, state);"
    replace_once(free, """        if (ngx_http_transport(r)) {
            u->keepalive = 0;
        }

""" + free)

    # Both immediate and asynchronous connects rejoin the native TLS/HTTP
    # path. The client never calls private Nginx functions from its DSO.
    anchor = """    if (rc == NGX_AGAIN) {
        ngx_add_timer(c->write, u->conf->connect_timeout);
        return;
    }

#if (NGX_HTTP_SSL)

    if (u->ssl && c->ssl == NULL) {"""
    replace_once(anchor, """    if (ngx_http_transport(r)) {
        ngx_http_transport(r)->start(r, u, rc);
        return;
    }

    if (rc == NGX_AGAIN) {
        ngx_add_timer(c->write, u->conf->connect_timeout);
        return;
    }

    ngx_http_upstream_resume_transport(r, u, NGX_OK);
}


void
ngx_http_upstream_resume_transport(ngx_http_request_t *r,
    ngx_http_upstream_t *u, ngx_int_t rc)
{
#if (NGX_HTTP_SSL)
    ngx_connection_t  *c = u->peer.connection;
#endif

    if (rc == NGX_ERROR || rc == NGX_ETIMEDOUT) {
        ngx_http_upstream_next(r, u, rc == NGX_ERROR
                                     ? NGX_HTTP_UPSTREAM_FT_ERROR
                                     : NGX_HTTP_UPSTREAM_FT_TIMEOUT);
        return;
    }

    if (rc != NGX_OK) {
        ngx_http_upstream_finalize_request(r, u, rc);
        return;
    }

    u->write_event_handler = ngx_http_upstream_send_request_handler;
    u->read_event_handler = ngx_http_upstream_process_header;

#if (NGX_HTTP_SSL)

    if (u->ssl && c->ssl == NULL) {""")

    header = "        rc = u->process_header(r);"
    start = source.index("\nngx_http_upstream_process_header(")
    end = source.index("\n}\n", start)
    start = source.index("u->buffer.last += n;", start, end)
    if source.count(header, start, end) != 1:
        raise SystemExit("Unsupported upstream header processing")
    pos = source.index(header, start) + len(header)
    source = source[:pos] + """
#if (NGX_LINUX)
        if (ngx_http_transport(r)) {
            ngx_http_transport(r)->header(r, u, rc);
        }
#endif""" + source[pos:]
    store = """    if (u->peer.connection) {

        if (u->store) {"""
    replace_once(store, """    if (u->peer.connection) {
#if (NGX_LINUX)
        if (ngx_http_transport(r)) {
            ngx_http_transport(r)->body(r, u);
        }
#endif

        if (u->store) {""")
    return source


if __name__ == "__main__":
    upstream = Path("src/http/ngx_http_upstream.c")
    output = Path(sys.argv[1]) / "ngx_http_upstream_transport.c"
    generated = adapt(upstream.read_text(encoding="utf-8"))
    with output.open("w", encoding="utf-8", newline="\n") as stream:
        stream.write(generated)
