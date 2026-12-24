/*
 * Copyright (C) Danila Poyarkov
 */


#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>

#include "transport.h"


#define NGX_HTTP_SOCKS_VERSION                0x05
#define NGX_HTTP_SOCKS_RESERVED               0x00
#define NGX_HTTP_SOCKS_AUTH_NO_AUTHENTICATION 0x00
#define NGX_HTTP_SOCKS_AUTH_USERNAME_PASSWORD 0x02
#define NGX_HTTP_SOCKS_AUTH_SUBNEG_VERSION    0x01
#define NGX_HTTP_SOCKS_CMD_CONNECT            0x01
#define NGX_HTTP_SOCKS_ADDR_IPv4              0x01
#define NGX_HTTP_SOCKS_ADDR_IPv6              0x04
#define NGX_HTTP_SOCKS_ADDR_DOMAIN_NAME       0x03

#define NGX_HTTP_SOCKS_MAX_RESPONSE_LEN (7 + 255)
#define NGX_HTTP_SOCKS_IDLE_RESERVE 32
#define NGX_HTTP_SOCKS_IDLE_CEILING 512


typedef struct {
    ngx_str_t host;
    ngx_str_t port;
} ngx_http_socks_vars_t;


typedef struct {
    ngx_http_handler_pt handler;
    ngx_http_upstream_srv_conf_t *upstream;
    ngx_str_t greeting;
    ngx_str_t auth;
    ngx_str_t connect;
    ngx_queue_t cache;
    ngx_uint_t idle;
    ngx_uint_t reserved;
    ngx_uint_t max_idle;
#if (NGX_LINUX)
    size_t read_lowat;
#endif
    ngx_http_socks_vars_t vars;
    ngx_str_t username;
    ngx_str_t password;
    ngx_array_t *proxy_lengths;
    ngx_array_t *proxy_values;
} ngx_http_socks_loc_conf_t;


typedef struct {
    ngx_queue_t queue;
    ngx_http_socks_loc_conf_t *conf;
    ngx_connection_t *connection;
    ngx_sockaddr_t sockaddr;
    socklen_t socklen;
    ngx_str_t connect;
    unsigned reserved:1;
} ngx_http_socks_tunnel_t;


typedef struct {
    ngx_http_upstream_resolved_t *resolved;
    ngx_str_t destination;
    void (*finalize)(ngx_http_request_t *r, ngx_int_t rc);
    ngx_http_socks_loc_conf_t *conf;
    ngx_http_socks_tunnel_t *tunnel;
    ngx_http_socks_vars_t vars;
    ngx_str_t connect;
    ngx_uint_t reuse;
#if (NGX_LINUX)
    unsigned lowat_active:1;
    unsigned lowat_disabled:1;
#endif

    enum {
        socks_auth = 0,
        socks_auth_response,
        socks_userpass,
        socks_userpass_response,
        socks_connect,
        socks_connect_response,
        socks_done
    } state;

    size_t offset;
    size_t response_len;
    u_char *buf;
} ngx_http_socks_ctx_t;


static ngx_int_t
ngx_http_socks_eval(ngx_http_request_t *r, ngx_http_socks_ctx_t *ctx,
                    ngx_http_socks_loc_conf_t *slcf);
static char *
ngx_http_socks_pass(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);
static void
ngx_http_socks_upstream_handler(ngx_http_request_t *r, ngx_http_upstream_t *u);
static ngx_int_t
ngx_http_socks_build_connect(ngx_pool_t *pool, ngx_str_t host, in_port_t port,
                             ngx_str_t *frame);
static void ngx_http_socks_finalize_request(ngx_http_request_t *r, ngx_int_t rc);

static ngx_int_t
ngx_http_socks_host_variable(ngx_http_request_t *r,
                             ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t
ngx_http_socks_port_variable(ngx_http_request_t *r,
                             ngx_http_variable_value_t *v, uintptr_t data);

static ngx_int_t ngx_http_socks_add_variables(ngx_conf_t *cf);
static void *ngx_http_socks_create_loc_conf(ngx_conf_t *cf);
static char *
ngx_http_socks_merge_loc_conf(ngx_conf_t *cf, void *parent, void *child);

static void ngx_http_socks_set_vars(ngx_url_t *u, ngx_http_socks_vars_t *v);


static ngx_int_t ngx_http_socks_route(ngx_http_request_t *r,
    ngx_http_upstream_t *u, ngx_http_upstream_srv_conf_t **peer);
static ngx_int_t ngx_http_socks_connect_peer(ngx_http_request_t *r,
    ngx_http_upstream_t *u);
static void ngx_http_socks_start(ngx_http_request_t *r,
    ngx_http_upstream_t *u, ngx_int_t rc);
#if (NGX_LINUX)
static void ngx_http_socks_ack(ngx_http_request_t *r,
    ngx_http_upstream_t *u, ngx_int_t rc);
static void ngx_http_socks_update_lowat(ngx_http_request_t *r,
    ngx_http_upstream_t *u);
#endif


static ngx_http_upstream_transport_t ngx_http_socks_transport = {
    ngx_http_socks_route,
    ngx_http_socks_connect_peer,
    ngx_http_socks_start,
#if (NGX_LINUX)
    ngx_http_socks_ack,
    ngx_http_socks_update_lowat,
#endif
};


static ngx_command_t ngx_http_socks_commands[] = {

    {ngx_string("socks_pass"),
     NGX_HTTP_LOC_CONF | NGX_HTTP_LIF_CONF | NGX_HTTP_LMT_CONF | NGX_CONF_TAKE1,
     ngx_http_socks_pass, NGX_HTTP_LOC_CONF_OFFSET, 0, NULL},

    {ngx_string("socks_username"),
     NGX_HTTP_LOC_CONF | NGX_HTTP_LIF_CONF | NGX_HTTP_LMT_CONF | NGX_CONF_TAKE1,
     ngx_conf_set_str_slot, NGX_HTTP_LOC_CONF_OFFSET,
     offsetof(ngx_http_socks_loc_conf_t, username), NULL},

    {ngx_string("socks_password"),
     NGX_HTTP_LOC_CONF | NGX_HTTP_LIF_CONF | NGX_HTTP_LMT_CONF | NGX_CONF_TAKE1,
     ngx_conf_set_str_slot, NGX_HTTP_LOC_CONF_OFFSET,
     offsetof(ngx_http_socks_loc_conf_t, password), NULL},

    {ngx_string("socks_keepalive"),
     NGX_HTTP_LOC_CONF | NGX_CONF_TAKE1, ngx_conf_set_num_slot,
     NGX_HTTP_LOC_CONF_OFFSET, offsetof(ngx_http_socks_loc_conf_t, max_idle), NULL},

#if (NGX_LINUX)
    {ngx_string("socks_read_lowat"),
     NGX_HTTP_LOC_CONF | NGX_CONF_TAKE1, ngx_conf_set_size_slot,
     NGX_HTTP_LOC_CONF_OFFSET, offsetof(ngx_http_socks_loc_conf_t, read_lowat), NULL},
#endif

    ngx_null_command};


static ngx_http_variable_t ngx_http_socks_vars[] = {

    {ngx_string("socks_host"), NULL, ngx_http_socks_host_variable, 0,
     NGX_HTTP_VAR_CHANGEABLE | NGX_HTTP_VAR_NOCACHEABLE | NGX_HTTP_VAR_NOHASH,
     0},

    {ngx_string("socks_port"), NULL, ngx_http_socks_port_variable, 0,
     NGX_HTTP_VAR_CHANGEABLE | NGX_HTTP_VAR_NOCACHEABLE | NGX_HTTP_VAR_NOHASH,
     0},

    ngx_http_null_variable};


static char *ngx_http_socks_errors[] =
    {"unknown error",
     "general failure",
     "connection not allowed by ruleset",
     "network unreachable",
     "host unreachable",
     "connection refused by destination host",
     "TTL expired",
     "command not supported",
     "address type not supported"};


static ngx_http_module_t ngx_http_socks_module_ctx = {
    ngx_http_socks_add_variables, /* preconfiguration */
    NULL,                         /* postconfiguration */

    NULL, /* create main configuration */
    NULL, /* init main configuration */

    NULL, /* create server configuration */
    NULL, /* merge server configuration */

    ngx_http_socks_create_loc_conf, /* create location configuration */
    ngx_http_socks_merge_loc_conf   /* merge location configuration */
};


ngx_module_t ngx_http_socks_module =
    {NGX_MODULE_V1,
     &ngx_http_socks_module_ctx, /* module context */
     ngx_http_socks_commands,    /* module directives */
     NGX_HTTP_MODULE,            /* module type */
     NULL,                       /* init master */
     NULL,                       /* init module */
     NULL,                       /* init process */
     NULL,                       /* init thread */
     NULL,                       /* exit thread */
     NULL,                       /* exit process */
     NULL,                       /* exit master */
     NGX_MODULE_V1_PADDING};


static ngx_int_t
ngx_http_socks_handler(ngx_http_request_t *r)
{
    ngx_http_socks_ctx_t *ctx;
    ngx_http_socks_loc_conf_t *conf;

    conf = ngx_http_get_module_loc_conf(r, ngx_http_socks_module);
    ctx = ngx_pcalloc(r->pool, sizeof(*ctx));
    if (ctx == NULL) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    ctx->conf = conf;
    ctx->vars = conf->vars;
    if (conf->proxy_lengths && ngx_http_socks_eval(r, ctx, conf) != NGX_OK) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    ngx_http_set_ctx(r, ctx, ngx_http_socks_module);
    ngx_http_upstream_attach_transport(r, &ngx_http_socks_transport);
    return conf->handler(r);
}


static ngx_int_t
ngx_http_socks_route(ngx_http_request_t *r, ngx_http_upstream_t *u,
    ngx_http_upstream_srv_conf_t **peer)
{
    ngx_int_t rc;
    in_port_t port;
    ngx_http_socks_ctx_t *ctx = ngx_http_get_module_ctx(r, ngx_http_socks_module);
    ngx_http_socks_loc_conf_t *conf = ctx->conf;

    if (!((u->schema.len == 7
           && ngx_strncasecmp(u->schema.data, (u_char *) "http://", 7) == 0)
          || (u->schema.len == 8
              && ngx_strncasecmp(u->schema.data, (u_char *) "https://", 8) == 0)))
    {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      "socks_pass requires an HTTP or HTTPS proxy_pass");
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    /* Preserve the origin before Nginx resolves and balances the SOCKS peer. */
    if (u->resolved) {
        ctx->destination = u->resolved->host;
        port = u->resolved->port;
    } else if (*peer) {
        ctx->destination = (*peer)->host;
        port = (*peer)->port;
        if (port == 0) {
            port = (in_port_t) (u->ssl ? 443 : 80);
        }
        ctx->connect = conf->connect;
    } else {
        return NGX_HTTP_BAD_GATEWAY;
    }

    if (ctx->connect.len == 0) {
        rc = ngx_http_socks_build_connect(r->pool, ctx->destination, port,
                                          &ctx->connect);
        if (rc != NGX_OK) {
            return rc == NGX_DECLINED ? NGX_HTTP_BAD_GATEWAY
                                      : NGX_HTTP_INTERNAL_SERVER_ERROR;
        }
        if (u->resolved == NULL) {
            /* Only a literal proxy_pass has a location-wide CONNECT frame. */
            conf->connect = ctx->connect;
        }
    }

    ctx->reuse = conf->max_idle && !conf->proxy_lengths
                 && (!u->conf->local || !u->conf->local->value);
#if (NGX_HTTP_SSL)
    if (u->ssl && ((u->conf->ssl_name && u->conf->ssl_name->lengths)
                   || (u->conf->ssl_certificate && u->conf->ssl_certificate->lengths)
                   || (u->conf->ssl_certificate_key && u->conf->ssl_certificate_key->lengths)))
    {
        ctx->reuse = 0;
    }
#endif

    ctx->finalize = u->finalize_request;
    u->finalize_request = ngx_http_socks_finalize_request;
    u->resolved = ctx->resolved;
    *peer = conf->upstream;
    return NGX_OK;
}


static char *
ngx_http_socks_pass(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    u_short port;
    ngx_str_t *value, *url;
    ngx_url_t u;
    ngx_uint_t n;
    ngx_http_core_loc_conf_t *clcf;
    ngx_http_socks_loc_conf_t *slcf = conf;
    ngx_http_script_compile_t sc;

    clcf = ngx_http_conf_get_module_loc_conf(cf, ngx_http_core_module);
    if (clcf->handler == NULL) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "\"socks_pass\" must be preceded "
                           "by \"proxy_pass\" directive");
        return NGX_CONF_ERROR;
    }

    if (slcf->proxy_lengths || slcf->upstream) {
        return "is duplicate";
    }

    slcf->handler = clcf->handler;
    clcf->handler = ngx_http_socks_handler;

    value = cf->args->elts;

    url = &value[1];

    n = ngx_http_script_variables_count(url);

    if (n) {
        ngx_memzero(&sc, sizeof(ngx_http_script_compile_t));

        sc.cf = cf;
        sc.source = url;
        sc.lengths = &slcf->proxy_lengths;
        sc.values = &slcf->proxy_values;
        sc.variables = n;
        sc.complete_lengths = 1;
        sc.complete_values = 1;

        if (ngx_http_script_compile(&sc) != NGX_OK) {
            return NGX_CONF_ERROR;
        }

        return NGX_CONF_OK;
    }

    if (url->len > sizeof("socks5://") - 1 &&
        ngx_strncasecmp(url->data, (u_char *) "socks5://",
                        sizeof("socks5://") - 1) == 0) {
        port = 1080;
    }
    else {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0, "invalid URL prefix");
        return NGX_CONF_ERROR;
    }

    ngx_memzero(&u, sizeof(ngx_url_t));

    u.url.len = url->len - sizeof("socks5://") + 1;
    u.url.data = url->data + sizeof("socks5://") - 1;

    {
        u_char *at, *colon, *end;

        at = ngx_strlchr(u.url.data, u.url.data + u.url.len, '@');

        if (at) {
            colon = ngx_strlchr(u.url.data, at, ':');
            end = u.url.data + u.url.len;

            if (colon == NULL || colon == u.url.data || colon + 1 == at
                || slcf->username.data || slcf->password.data)
            {
                return "invalid or duplicate SOCKS credentials";
            }

            slcf->username.data = u.url.data;
            slcf->username.len = colon - u.url.data;
            slcf->password.data = colon + 1;
            slcf->password.len = at - colon - 1;
            u.url.len = end - at - 1;
            u.url.data = at + 1;
        }
    }

    u.default_port = port;
    u.uri_part = 0;
    u.no_resolve = 1;

    slcf->upstream = ngx_http_upstream_add(cf, &u, 0);
    if (slcf->upstream == NULL) {
        return NGX_CONF_ERROR;
    }

    ngx_http_socks_set_vars(&u, &slcf->vars);

    return NGX_CONF_OK;
}


static ngx_int_t
ngx_http_socks_eval(ngx_http_request_t *r, ngx_http_socks_ctx_t *ctx,
                    ngx_http_socks_loc_conf_t *slcf)
{
    u_short port;
    ngx_str_t proxy;
    ngx_url_t url;

    if (ngx_http_script_run(r, &proxy, slcf->proxy_lengths->elts, 0,
                            slcf->proxy_values->elts) == NULL) {
        return NGX_ERROR;
    }

    if (proxy.len > sizeof("socks5://") - 1 &&
        ngx_strncasecmp(proxy.data, (u_char *) "socks5://",
                        sizeof("socks5://") - 1) == 0) {
        port = 1080;
    }
    else {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      "invalid SOCKS URL prefix");
        return NGX_ERROR;
    }

    ngx_memzero(&url, sizeof(ngx_url_t));

    url.url.len = proxy.len - sizeof("socks5://") + 1;
    url.url.data = proxy.data + sizeof("socks5://") - 1;
    url.default_port = port;
    url.uri_part = 0;
    url.no_resolve = 1;

    if (ngx_parse_url(r->pool, &url) != NGX_OK) {
        if (url.err) {
            ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                          "%s in SOCKS server address", url.err);
        }

        return NGX_ERROR;
    }

    ngx_http_socks_set_vars(&url, &ctx->vars);

    ctx->resolved = ngx_pcalloc(r->pool, sizeof(ngx_http_upstream_resolved_t));
    if (ctx->resolved == NULL) {
        return NGX_ERROR;
    }

    if (url.addrs) {
        ctx->resolved->sockaddr = url.addrs[0].sockaddr;
        ctx->resolved->socklen = url.addrs[0].socklen;
        ctx->resolved->name = url.addrs[0].name;
        ctx->resolved->naddrs = 1;
    }

    ctx->resolved->host = url.host;
    ctx->resolved->port = (in_port_t) (url.no_port ? port : url.port);
    ctx->resolved->no_port = url.no_port;

    return NGX_OK;
}


static void
ngx_http_socks_close(ngx_connection_t *c)
{
#if (NGX_HTTP_SSL)
    if (c->ssl) {
        c->ssl->no_wait_shutdown = 1;
        c->ssl->no_send_shutdown = 1;
        if (ngx_ssl_shutdown(c) == NGX_AGAIN) {
            c->ssl->handler = ngx_http_socks_close;
            return;
        }
    }
#endif

    ngx_destroy_pool(c->pool);
    ngx_close_connection(c);
}


static void
ngx_http_socks_remove_idle(ngx_http_socks_tunnel_t *t)
{
    ngx_connection_t *c = t->connection;

    ngx_queue_remove(&t->queue);
    t->conf->idle--;
    t->conf->reserved -= t->reserved;
    ngx_reusable_connection(c, 0);
    if (c->read->timer_set) {
        ngx_del_timer(c->read);
    }
}


static void
ngx_http_socks_idle_read(ngx_event_t *ev)
{
    char byte;
    ngx_connection_t *c = ev->data;

    if (!c->close && !ev->timedout
        && recv(c->fd, &byte, 1, MSG_PEEK) == -1
        && ngx_socket_errno == NGX_EAGAIN)
    {
        ev->ready = 0;
        if (ngx_handle_read_event(ev, 0) == NGX_OK) {
            return;
        }
    }

    ngx_http_socks_remove_idle(c->data);
    ngx_http_socks_close(c);
}


static void
ngx_http_socks_idle_write(ngx_event_t *ev)
{
    /* Idle tunnels have no pending output. */
}


#if (NGX_LINUX)

static void
ngx_http_socks_ack(ngx_http_request_t *r, ngx_http_upstream_t *u, ngx_int_t rc)
{
#if defined TCP_QUICKACK
    ngx_connection_t *c = u->peer.connection;

    /* A small second segment can wait for a delayed ACK at the relay. */
    if (!c->read->ready && u->buffer.last < u->buffer.end
        && (rc == NGX_AGAIN
            || (rc == NGX_OK && !r->header_only
                && u->headers_in.content_length_n > u->buffer.last - u->buffer.pos)))
    {
        int quickack = 1;
        (void) setsockopt(c->fd, IPPROTO_TCP, TCP_QUICKACK,
                          &quickack, sizeof(quickack));
    }
#endif
}


static void
ngx_http_socks_update_lowat(ngx_http_request_t *r, ngx_http_upstream_t *u)
{
    int value;
    off_t remaining;
    ngx_http_socks_ctx_t *ctx = ngx_http_get_module_ctx(r, ngx_http_socks_module);

    if (ctx->lowat_disabled || ctx->conf->read_lowat <= 1 || u->ssl
        || u->headers_in.content_length_n < 1024 * 1024
        || u->headers_in.chunked || u->pipe->limit_rate) {
        return;
    }

    /* read_length includes preread bytes and the unfinished pipe buffer. */
    remaining = u->headers_in.content_length_n - u->pipe->read_length;
    value = (int) ctx->conf->read_lowat;
    if (remaining <= 2 * value) {
        ctx->lowat_disabled = 1;
        if (!ctx->lowat_active) {
            return;
        }
        value = 1;
    } else if (ctx->lowat_active) {
        return;
    }

    if (setsockopt(u->peer.connection->fd, SOL_SOCKET, SO_RCVLOWAT,
                   &value, sizeof(value)) == -1)
    {
        ngx_log_error(NGX_LOG_WARN, r->connection->log, ngx_socket_errno,
                      "setsockopt(SO_RCVLOWAT, %d) failed", value);
        ctx->lowat_disabled = 1;
        return;
    }

    ctx->lowat_active = (value > 1);
}

#endif


static void
ngx_http_socks_finalize_request(ngx_http_request_t *r, ngx_int_t rc)
{
    ngx_http_upstream_t *u = r->upstream;
    ngx_connection_t *c = u->peer.connection;
    ngx_http_socks_ctx_t *ctx = ngx_http_get_module_ctx(r, ngx_http_socks_module);
    ngx_http_socks_loc_conf_t *conf;
    ngx_http_socks_tunnel_t *t, *old;
    ngx_uint_t capacity;
    ngx_msec_t timeout = 60000;
    ngx_uint_t keepalive = u->keepalive;

    /* The generic peer cache only keys on the proxy address. */
    u->keepalive = 0;
    if (ctx == NULL) {
        return;
    }
    ctx->finalize(r, rc);
    if (rc != NGX_OK || !keepalive || !u->request_body_sent || u->upgrade
        || !ctx->reuse || ctx->state != socks_done
#if (NGX_LINUX)
        || ctx->lowat_active
#endif
        || c == NULL || !u->peer.sockaddr || c->close || c->error
        || c->read->eof || c->read->error || c->read->timedout
        || c->write->error || c->write->timedout
        || c->requests >= 1000 || ngx_current_msec - c->start_time >= 3600000
        || ngx_terminate || ngx_exiting)
    {
        return;
    }

    if (ngx_handle_read_event(c->read, 0) != NGX_OK) {
        return;
    }

    conf = ctx->conf;
    t = ctx->tunnel;
    if (t == NULL) {
        /* Static frames live in the configuration pool. Copy variable targets. */
        size_t extra = conf->connect.len ? 0 : ctx->connect.len;

        t = ngx_palloc(c->pool, sizeof(*t) + extra);
        if (t == NULL) {
            return;
        }
        t->conf = conf;
        t->connection = c;
        t->connect = ctx->connect;
        if (extra) {
            t->connect.data = (u_char *) (t + 1);
            ngx_memcpy(t->connect.data, ctx->connect.data, extra);
        }
        t->socklen = u->peer.socklen;
        ngx_memcpy(&t->sockaddr, u->peer.sockaddr, t->socklen);
    }

    capacity = conf->max_idle;
    if (capacity == NGX_CONF_UNSET_UINT) {
        /* Absorb bursts without holding peak capacity for a full minute. */
        capacity = ngx_min(ngx_cycle->connection_n / 8, NGX_HTTP_SOCKS_IDLE_CEILING);
        capacity = ngx_max(capacity, NGX_HTTP_SOCKS_IDLE_RESERVE);
    }

    if (conf->idle >= capacity) {
        old = ngx_queue_data(ngx_queue_last(&conf->cache),
                             ngx_http_socks_tunnel_t, queue);
        ngx_http_socks_remove_idle(old);
        ngx_http_socks_close(old->connection);
    }

    t->reserved = (conf->max_idle != NGX_CONF_UNSET_UINT
                   || conf->reserved < NGX_HTTP_SOCKS_IDLE_RESERVE);
    conf->reserved += t->reserved;
    if (!t->reserved) {
        timeout = 1000;
    }

    ngx_queue_insert_head(&conf->cache, &t->queue);
    conf->idle++;
    u->peer.connection = NULL;
    c->data = t;
    c->idle = 1;
    c->read->delayed = 0;
    c->read->handler = ngx_http_socks_idle_read;
    c->write->handler = ngx_http_socks_idle_write;
    c->log = c->pool->log = c->read->log = c->write->log = ngx_cycle->log;
    if (c->write->timer_set) {
        ngx_del_timer(c->write);
    }
    ngx_add_timer(c->read, timeout);
    ngx_reusable_connection(c, 1);

    if (c->read->ready) {
        ngx_http_socks_idle_read(c->read);
    }
}


static ngx_int_t
ngx_http_socks_connect_peer(ngx_http_request_t *r, ngx_http_upstream_t *u)
{
    ngx_http_socks_ctx_t *ctx = ngx_http_get_module_ctx(r, ngx_http_socks_module);
    ngx_int_t rc;
    ngx_queue_t *q, *cache;
    ngx_connection_t *c;
    ngx_http_socks_tunnel_t *t;
    ngx_peer_connection_t *pc = &u->peer;
    ngx_event_get_peer_pt get = pc->get;

    ctx->state = socks_auth;
    ctx->offset = 0;
    ctx->tunnel = NULL;
#if (NGX_LINUX)
    ctx->lowat_active = 0;
    ctx->lowat_disabled = 0;
#endif

    /* Select the proxy peer before looking for a matching tunnel. */
    rc = get(pc, pc->data);
    if (rc == NGX_DONE && pc->cached && pc->connection) {
        /* A generic upstream pool knows only the proxy address. */
        ngx_http_socks_close(pc->connection);
        pc->connection = NULL;
        pc->cached = 0;
    } else if (rc != NGX_OK) {
        return rc == NGX_DONE ? NGX_ERROR : rc;
    }

    cache = &ctx->conf->cache;
    if (ctx->reuse) {
        for (q = ngx_queue_head(cache); q != ngx_queue_sentinel(cache);
             q = ngx_queue_next(q))
        {
            t = ngx_queue_data(q, ngx_http_socks_tunnel_t, queue);
            c = t->connection;
            if (t->socklen != pc->socklen
                || ngx_memcmp(&t->sockaddr, pc->sockaddr, pc->socklen)
                || (t->connect.data != ctx->connect.data
                    && (t->connect.len != ctx->connect.len
                        || ngx_memcmp(t->connect.data, ctx->connect.data,
                                      ctx->connect.len))))
            {
                continue;
            }
#if (NGX_HTTP_SSL)
            if ((c->ssl != NULL) != u->ssl) {
                continue;
            }
#endif
            ngx_http_socks_remove_idle(t);
            c->idle = 0;
            c->sent = 0;
            ctx->tunnel = t;
            pc->connection = c;
            pc->cached = 1;
            return NGX_DONE;
        }
    }

    /* The balancer has already selected and accounted for this peer. */
    pc->get = ngx_event_get_peer;
    rc = ngx_event_connect_peer(pc);
    pc->get = get;
    return rc;
}


#if (NGX_HTTP_SSL)

/* A peer can serve many origins. Its TLS session cache is not origin keyed. */
static ngx_int_t
ngx_http_socks_set_session(ngx_peer_connection_t *pc, void *data)
{
    return NGX_OK;
}


static void
ngx_http_socks_save_session(ngx_peer_connection_t *pc, void *data)
{
}

#endif


static void
ngx_http_socks_start(ngx_http_request_t *r, ngx_http_upstream_t *u, ngx_int_t rc)
{
    ngx_http_socks_ctx_t *ctx = ngx_http_get_module_ctx(r, ngx_http_socks_module);
    ngx_connection_t *c = u->peer.connection;

#if (NGX_HTTP_SSL)
    if (u->ssl) {
        u->ssl_name = ctx->destination;
        u->peer.set_session = ngx_http_socks_set_session;
        u->peer.save_session = ngx_http_socks_save_session;
    }
#endif

    if (ctx->tunnel) {
        ctx->state = socks_done;
        ngx_http_upstream_resume_transport(r, u, NGX_OK);
        return;
    }

    if (ctx->buf == NULL) {
        ctx->buf = ngx_pnalloc(r->pool, NGX_HTTP_SOCKS_MAX_RESPONSE_LEN);
        if (ctx->buf == NULL) {
            ngx_http_upstream_resume_transport(r, u, NGX_HTTP_INTERNAL_SERVER_ERROR);
            return;
        }
    }

    r->connection->log->action = "negotiating SOCKS5 tunnel";
    u->read_event_handler = ngx_http_socks_upstream_handler;
    u->write_event_handler = ngx_http_socks_upstream_handler;
    ngx_add_timer(c->write, u->conf->connect_timeout);
    if (rc != NGX_AGAIN) {
        ngx_http_socks_upstream_handler(r, u);
    }
}


static ngx_int_t
ngx_http_socks_build_connect(ngx_pool_t *pool, ngx_str_t host, in_port_t port,
                             ngx_str_t *frame)
{
    in_addr_t inaddr;
    u_char *p, *addr, type;
    size_t len;
#if (NGX_HAVE_INET6)
    u_char addr6[16];
#endif

    if (host.len == 0 || host.len > 255 || port == 0) {
        return NGX_DECLINED;
    }

    inaddr = ngx_inet_addr(host.data, host.len);
    if (inaddr != INADDR_NONE) {
        type = NGX_HTTP_SOCKS_ADDR_IPv4;
        addr = (u_char *) &inaddr;
        len = 4;
#if (NGX_HAVE_INET6)
    } else if (host.len > 2 && host.data[0] == '[' && host.data[host.len - 1] == ']'
               && ngx_inet6_addr(host.data + 1, host.len - 2, addr6) == NGX_OK)
    {
        type = NGX_HTTP_SOCKS_ADDR_IPv6;
        addr = addr6;
        len = 16;
#endif
    } else {
        type = NGX_HTTP_SOCKS_ADDR_DOMAIN_NAME;
        addr = host.data;
        len = host.len;
    }

    frame->len = 6 + len + (type == NGX_HTTP_SOCKS_ADDR_DOMAIN_NAME);
    p = frame->data ? frame->data : ngx_pnalloc(pool, frame->len);
    if (p == NULL) {
        return NGX_ERROR;
    }

    frame->data = p;
    *p++ = NGX_HTTP_SOCKS_VERSION;
    *p++ = NGX_HTTP_SOCKS_CMD_CONNECT;
    *p++ = NGX_HTTP_SOCKS_RESERVED;
    *p++ = type;
    if (type == NGX_HTTP_SOCKS_ADDR_DOMAIN_NAME) {
        *p++ = (u_char) len;
    }
    p = ngx_cpymem(p, addr, len);
    *p++ = (u_char) (port >> 8);
    *p = (u_char) port;
    return NGX_OK;
}



static ngx_int_t
ngx_http_socks_reply(ngx_http_socks_ctx_t *ctx, ngx_log_t *log)
{
    u_char *reply = ctx->buf;
    ngx_uint_t code;

    switch (ctx->state) {
    case socks_auth_response:
        if (reply[0] != NGX_HTTP_SOCKS_VERSION
            || reply[1] != ctx->conf->greeting.data[2])
        {
            ngx_log_error(NGX_LOG_ERR, log, 0,
                          "SOCKS authentication method rejected: %d", reply[1]);
            return NGX_ERROR;
        }
        ctx->state = ctx->conf->auth.len ? socks_userpass : socks_connect;
        return NGX_OK;

    case socks_userpass_response:
        if (reply[0] != NGX_HTTP_SOCKS_AUTH_SUBNEG_VERSION || reply[1]) {
            ngx_log_error(NGX_LOG_ERR, log, 0, "SOCKS authentication failed");
            return NGX_ERROR;
        }
        ctx->state = socks_connect;
        return NGX_OK;

    case socks_connect_response:
        if (ctx->response_len > 5) {
            ctx->state = socks_done;
            return NGX_OK;
        }
        if (reply[0] != NGX_HTTP_SOCKS_VERSION || reply[2] != 0) {
            break;
        }
        if (reply[1]) {
            code = reply[1];
            if (code >= sizeof(ngx_http_socks_errors) / sizeof(char *)) {
                code = 0;
            }
            ngx_log_error(NGX_LOG_ERR, log, 0,
                          "SOCKS CONNECT failed: %s", ngx_http_socks_errors[code]);
            return NGX_ERROR;
        }

        /* Read exactly BND.ADDR and BND.PORT, leaving tunneled data intact. */
        switch (reply[3]) {
        case NGX_HTTP_SOCKS_ADDR_IPv4:
            ctx->response_len = 10;
            return NGX_AGAIN;
        case NGX_HTTP_SOCKS_ADDR_IPv6:
            ctx->response_len = 22;
            return NGX_AGAIN;
        case NGX_HTTP_SOCKS_ADDR_DOMAIN_NAME:
            if (reply[4]) {
                ctx->response_len = 7 + reply[4];
                return NGX_AGAIN;
            }
        }
        break;

    default:
        break;
    }

    ngx_log_error(NGX_LOG_ERR, log, 0, "invalid SOCKS handshake response");
    return NGX_ERROR;
}


static void
ngx_http_socks_upstream_handler(ngx_http_request_t *r, ngx_http_upstream_t *u)
{
    ssize_t n;
    ngx_int_t rc;
    ngx_str_t *out;
    ngx_connection_t *c = u->peer.connection;
    ngx_http_socks_ctx_t *ctx = ngx_http_get_module_ctx(r, ngx_http_socks_module);

    if (c->write->timedout || c->read->timedout) {
        ngx_http_upstream_resume_transport(r, u, NGX_ETIMEDOUT);
        return;
    }

    for (;;) {
        switch (ctx->state) {
        case socks_auth:
            out = &ctx->conf->greeting;
            break;
        case socks_userpass:
            out = &ctx->conf->auth;
            break;
        case socks_connect:
            out = &ctx->connect;
            break;
        default:
            out = NULL;
        }

        if (out) {
            n = c->send(c, out->data + ctx->offset, out->len - ctx->offset);
            if (n == NGX_AGAIN) {
                if (ngx_handle_write_event(c->write, 0) != NGX_OK) {
                    goto failed;
                }
                return;
            }
            if (n <= 0) {
                goto failed;
            }
            ctx->offset += n;
            if (ctx->offset < out->len) {
                continue;
            }

            if ((ngx_event_flags & NGX_USE_LEVEL_EVENT)
                && ngx_handle_write_event(c->write, 0) != NGX_OK)
            {
                goto failed;
            }
            ctx->offset = 0;
            ctx->response_len = (ctx->state == socks_connect) ? 5 : 2;
            ctx->state++;
        }

        n = c->read->ready
            ? c->recv(c, ctx->buf + ctx->offset, ctx->response_len - ctx->offset)
            : NGX_AGAIN;
        if (n == NGX_AGAIN) {
            if (ngx_handle_read_event(c->read, 0) != NGX_OK) {
                goto failed;
            }
            return;
        }
        if (n <= 0) {
            goto failed;
        }
        ctx->offset += n;
        if (ctx->offset != ctx->response_len) {
            continue;
        }

        rc = ngx_http_socks_reply(ctx, c->log);
        if (rc == NGX_AGAIN) {
            continue;
        }
        if (rc == NGX_ERROR) {
            ngx_http_upstream_resume_transport(r, u, NGX_HTTP_BAD_GATEWAY);
            return;
        }
        if (ctx->state == socks_done) {
            if (c->write->timer_set) {
                ngx_del_timer(c->write);
            }
            ngx_http_upstream_resume_transport(r, u, NGX_OK);
            return;
        }
        ctx->offset = 0;
    }

failed:
    ngx_http_upstream_resume_transport(r, u, NGX_ERROR);
}


static ngx_int_t
ngx_http_socks_add_variables(ngx_conf_t *cf)
{
    ngx_http_variable_t *var, *v;

    for (v = ngx_http_socks_vars; v->name.len; v++) {
        var = ngx_http_add_variable(cf, &v->name, v->flags);
        if (var == NULL) {
            return NGX_ERROR;
        }

        var->get_handler = v->get_handler;
        var->data = v->data;
    }

    return NGX_OK;
}


static ngx_int_t
ngx_http_socks_host_variable(ngx_http_request_t *r,
                             ngx_http_variable_value_t *v, uintptr_t data)
{
    ngx_http_socks_ctx_t *ctx;

    ctx = ngx_http_get_module_ctx(r, ngx_http_socks_module);

    if (ctx == NULL) {
        v->not_found = 1;
        return NGX_OK;
    }

    v->len = ctx->vars.host.len;
    v->valid = 1;
    v->no_cacheable = 0;
    v->not_found = 0;
    v->data = ctx->vars.host.data;

    return NGX_OK;
}


static ngx_int_t
ngx_http_socks_port_variable(ngx_http_request_t *r,
                             ngx_http_variable_value_t *v, uintptr_t data)
{
    ngx_http_socks_ctx_t *ctx;

    ctx = ngx_http_get_module_ctx(r, ngx_http_socks_module);

    if (ctx == NULL) {
        v->not_found = 1;
        return NGX_OK;
    }

    v->len = ctx->vars.port.len;
    v->valid = 1;
    v->no_cacheable = 0;
    v->not_found = 0;
    v->data = ctx->vars.port.data;

    return NGX_OK;
}


static void *
ngx_http_socks_create_loc_conf(ngx_conf_t *cf)
{
    ngx_http_socks_loc_conf_t *conf;

    conf = ngx_pcalloc(cf->pool, sizeof(ngx_http_socks_loc_conf_t));
    if (conf == NULL) {
        return NULL;
    }

    conf->max_idle = NGX_CONF_UNSET_UINT;
#if (NGX_LINUX)
    conf->read_lowat = NGX_CONF_UNSET_SIZE;
#endif
    ngx_queue_init(&conf->cache);
    return conf;
}

static char *
ngx_http_socks_merge_loc_conf(ngx_conf_t *cf, void *parent, void *child)
{
    ngx_http_socks_loc_conf_t *prev = parent;
    ngx_http_socks_loc_conf_t *conf = child;
    u_char *p;
    static u_char plain[] = { NGX_HTTP_SOCKS_VERSION, 1,
                              NGX_HTTP_SOCKS_AUTH_NO_AUTHENTICATION };
    static u_char auth[] = { NGX_HTTP_SOCKS_VERSION, 1,
                             NGX_HTTP_SOCKS_AUTH_USERNAME_PASSWORD };

    if (conf->proxy_lengths == NULL && conf->upstream == NULL) {
        conf->handler = prev->handler;
        conf->upstream = prev->upstream;
        conf->vars = prev->vars;
        conf->proxy_lengths = prev->proxy_lengths;
        conf->proxy_values = prev->proxy_values;
    }

    ngx_conf_merge_str_value(conf->username, prev->username, "");
    ngx_conf_merge_str_value(conf->password, prev->password, "");
    if (conf->max_idle == NGX_CONF_UNSET_UINT) {
        conf->max_idle = prev->max_idle;
    }

#if (NGX_LINUX)
    ngx_conf_merge_size_value(conf->read_lowat, prev->read_lowat, 0);
    if (conf->read_lowat > 65536) {
        return "socks_read_lowat must not exceed 64k";
    }
#endif

    if (conf->upstream == NULL && conf->proxy_lengths == NULL) {
        return NGX_CONF_OK;
    }

    conf->connect.data = ngx_pnalloc(cf->pool, NGX_HTTP_SOCKS_MAX_RESPONSE_LEN);
    if (conf->connect.data == NULL) {
        return NGX_CONF_ERROR;
    }

    if ((conf->username.len == 0) != (conf->password.len == 0)) {
        return "SOCKS username and password must be configured together";
    }

    if (conf->username.len > 255 || conf->password.len > 255) {
        return "SOCKS username and password must each fit in 255 bytes";
    }

    if (conf->username.len == 0) {
        conf->greeting.data = plain;
        conf->greeting.len = sizeof(plain);
        return NGX_CONF_OK;
    }

    conf->greeting.data = auth;
    conf->greeting.len = sizeof(auth);
    conf->auth.len = 3 + conf->username.len + conf->password.len;
    p = ngx_pnalloc(cf->pool, conf->auth.len);
    if (p == NULL) {
        return NGX_CONF_ERROR;
    }
    conf->auth.data = p;
    *p++ = NGX_HTTP_SOCKS_AUTH_SUBNEG_VERSION;
    *p++ = (u_char) conf->username.len;
    p = ngx_cpymem(p, conf->username.data, conf->username.len);
    *p++ = (u_char) conf->password.len;
    ngx_memcpy(p, conf->password.data, conf->password.len);

    return NGX_CONF_OK;
}


static void
ngx_http_socks_set_vars(ngx_url_t *u, ngx_http_socks_vars_t *v)
{
    if (u->family != AF_UNIX) {
        if (u->no_port || u->port == u->default_port) {
            v->host = u->host;
            ngx_str_set(&v->port, "1080");
        }
        else {
            v->host.len = u->host.len + 1 + u->port_text.len;
            v->host.data = u->host.data;
            v->port = u->port_text;
        }
    }
    else {
        ngx_str_set(&v->host, "localhost");
        ngx_str_null(&v->port);
    }
}
