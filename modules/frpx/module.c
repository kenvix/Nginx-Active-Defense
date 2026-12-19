#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <fcntl.h>
#include <unistd.h>

#define FX_SIZE (16 + 65536 * 256)
#define FX_MAGIC 0x46525031u

typedef struct {
    ngx_str_t path;
    uint32_t *map;
    time_t checked;
    dev_t dev;
    ino_t ino;
    ngx_connection_t *watch;
    time_t attempted;
    uint32_t attempted_seq;
} fx_conf;

static ngx_int_t fx_vars(ngx_conf_t *cf);
static void *fx_create(ngx_conf_t *cf);
static ngx_command_t fx_commands[] = {
    { ngx_string("frpx_routes"), NGX_HTTP_MAIN_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_str_slot, NGX_HTTP_MAIN_CONF_OFFSET, offsetof(fx_conf, path), NULL },
    ngx_null_command
};
static ngx_http_module_t fx_ctx = {
    fx_vars, NULL, fx_create, NULL, NULL, NULL, NULL, NULL
};
ngx_module_t ngx_http_frpx_module = {
    NGX_MODULE_V1, &fx_ctx, fx_commands, NGX_HTTP_MODULE,
    NULL, NULL, NULL, NULL, NULL, NULL, NULL, NGX_MODULE_V1_PADDING
};

static void fx_close(void *data) {
    fx_conf *c = data;
    if (c->watch) {
        ngx_close_connection(c->watch);
        c->watch = NULL;
    }
    c->attempted = 0;
    if (c->map) {
        munmap(c->map, FX_SIZE);
        c->map = NULL;
    }
}

static void fx_disconnect(ngx_event_t *ev) {
    ngx_connection_t *conn = ev->data;
    fx_conf *c = conn->data;
    c->watch = NULL;
    c->attempted = 0;
    c->checked = 0;
    ngx_close_connection(conn);
}

/* One idle control connection per worker. EOF invalidates the route cache. */
static int fx_online(fx_conf *c, time_t now, uint32_t seq) {
    struct sockaddr_un addr;
    size_t len = c->path.len;
    ngx_connection_t *conn;
    ngx_socket_t fd;
    if (c->watch) return 1;
    if ((c->attempted == now && c->attempted_seq == seq) ||
        ngx_exiting || ngx_quit || ngx_terminate) return 0;
    c->attempted = now;
    c->attempted_seq = seq;
    while (len && c->path.data[len - 1] != '/') len--;
    if (!len || len + sizeof("watch.sock") > sizeof(addr.sun_path)) return 0;
    ngx_memzero(&addr, sizeof(addr));
    addr.sun_family = AF_UNIX;
    ngx_memcpy(addr.sun_path, c->path.data, len);
    ngx_memcpy(addr.sun_path + len, "watch.sock", sizeof("watch.sock"));
    fd = ngx_socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd == (ngx_socket_t) -1) return 0;
    if (fcntl(fd, F_SETFD, FD_CLOEXEC) == -1 || ngx_nonblocking(fd) == -1 ||
        connect(fd, (struct sockaddr *) &addr, sizeof(addr)) == -1) {
        ngx_close_socket(fd);
        return 0;
    }
    conn = ngx_get_connection(fd, ngx_cycle->log);
    if (!conn) {
        ngx_close_socket(fd);
        return 0;
    }
    conn->data = c;
    conn->type = SOCK_STREAM;
    conn->idle = 1;
    conn->read->log = conn->write->log = ngx_cycle->log;
    conn->read->handler = conn->write->handler = fx_disconnect;
    if (ngx_handle_read_event(conn->read, 0) != NGX_OK) {
        ngx_close_connection(conn);
        return 0;
    }
    c->watch = conn;
    return 1;
}

static void *fx_create(ngx_conf_t *cf) {
    fx_conf *c = ngx_pcalloc(cf->pool, sizeof(*c));
    ngx_pool_cleanup_t *cl = ngx_pool_cleanup_add(cf->pool, 0);
    if (!cl || !c) return NULL;
    cl->data = c;
    cl->handler = fx_close;
    return c;
}

/* Only cache successful lookups while the control connection is live. */
static void fx_refresh(fx_conf *c, time_t now) {
    struct stat st;
    int fd;
    void *p;
    if (c->watch && c->map && c->checked == now) return;
    c->checked = now;
    if (lstat((const char *) c->path.data, &st) != 0 ||
        !S_ISREG(st.st_mode) || st.st_size != FX_SIZE) {
        fx_close(c);
        return;
    }
    if (c->map && st.st_dev == c->dev && st.st_ino == c->ino) return;
    fd = open((const char *) c->path.data, O_RDONLY|O_NONBLOCK|O_NOFOLLOW);
    if (fd < 0 || fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_size != FX_SIZE) {
        if (fd >= 0) close(fd);
        fx_close(c);
        return;
    }
    if (!c->map || st.st_dev != c->dev || st.st_ino != c->ino) {
        fx_close(c);
        p = mmap(NULL, FX_SIZE, PROT_READ, MAP_SHARED, fd, 0);
        if (p != MAP_FAILED) {
            c->map = p;
            c->dev = st.st_dev;
            c->ino = st.st_ino;
        }
    }
    close(fd);
}

static uint32_t fx_load(uint32_t *p) {
    return __atomic_load_n(p, __ATOMIC_SEQ_CST);
}

static int fx_find(uint32_t *map, uint32_t count, u_char *name, size_t len) {
    uint32_t lo = 0, hi = count;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2;
        uint32_t *row = map + 4 + mid * 64;
        size_t i;
        int diff = 0;
        for (i = 0; i <= len; i += 4) {
            uint32_t word = fx_load(row + i / 4);
            size_t n = ngx_min(4, len - i);
            diff = ngx_memcmp(name + i, &word, n);
            if (!diff && n < 4 && ((u_char *) &word)[n]) diff = -1;
            if (diff) break;
        }
        if (!diff) return 1;
        if (diff < 0) hi = mid;
        else lo = mid + 1;
    }
    return 0;
}

static int fx_match(fx_conf *c, ngx_str_t host) {
    u_char name[256], *dot, *end;
    uint32_t *map, seq, count, first;
    int match;
    time_t now = ngx_time();
    if (!c->path.len || !host.len || host.len > 253) return 0;
    fx_refresh(c, now);
    map = c->map;
    if (!map || fx_load(map) != FX_MAGIC) return 0;
    seq = fx_load(map + 1);
    if (!fx_online(c, now, seq)) return 0;
    {
        int64_t age = (int64_t) now - fx_load(map + 3);
        if (age > 5 || age < -1) return 0;
    }
    count = fx_load(map + 2);
    /* During publication the authoritative frps router handles the request. */
    if ((seq & 1) || count == 65537) return 1;
    if (!count || count > 65536) return seq != fx_load(map + 1);
    /* Nginx already normalized headers_in.server in ngx_http_validate_host. */
    if (fx_find(map, count, host.data, host.len)) return 1;
    first = fx_load(map + 4);
    if (((u_char *) &first)[0] > '*') return seq != fx_load(map + 1);
    if (((u_char *) &first)[0] == '*' && !((u_char *) &first)[1]) return 1;
    ngx_memcpy(name, host.data, host.len);
    end = name + host.len;
    match = 0;
    dot = name;
    while (!match && (dot = ngx_strlchr(dot, end, '.')) != NULL) {
        if (!ngx_strlchr(dot + 1, end, '.')) break;
        if (dot > name) {
            dot[-1] = '*';
            match = fx_find(map, count, dot - 1, end - dot + 1);
        }
        dot++;
    }
    if (!match && ((u_char *) &first)[0] < '*')
        match = fx_find(map, count, (u_char *) "*", 1);
    return match || seq != fx_load(map + 1);
}

static ngx_int_t fx_get(ngx_http_request_t *r, ngx_http_variable_value_t *v,
                        uintptr_t data) {
    fx_conf *c = ngx_http_get_module_main_conf(r, ngx_http_frpx_module);
    *v = fx_match(c, r->headers_in.server) ? ngx_http_variable_true_value
                                          : ngx_http_variable_null_value;
    if (!v->len) {
        v->len = 1;
        v->data = (u_char *) "0";
    }
    return NGX_OK;
}

static ngx_int_t fx_vars(ngx_conf_t *cf) {
    ngx_str_t name = ngx_string("frpx_registered");
    ngx_http_variable_t *v = ngx_http_add_variable(cf, &name, 0);
    if (!v) return NGX_ERROR;
    v->get_handler = fx_get;
    return NGX_OK;
}
