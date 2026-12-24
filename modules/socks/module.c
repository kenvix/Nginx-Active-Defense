/*
 * Copyright (C) Danila Poyarkov
 */


#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-function"

#include "ngx_http_socks_proxy.h"
#include "ngx_http_socks_upstream.h"

#pragma GCC diagnostic pop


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


typedef struct {
    ngx_str_t host;
    ngx_str_t port;
} ngx_http_socks_vars_t;


typedef struct {
    ngx_http_upstream_srv_conf_t *upstream;
    ngx_str_t greeting;
    ngx_str_t auth;
    ngx_str_t connect;
    ngx_queue_t cache;
    ngx_uint_t idle;
    ngx_uint_t max_idle;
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
} ngx_http_socks_tunnel_t;


typedef struct {
    ngx_http_proxy_ctx_t proxy;
    ngx_http_socks_loc_conf_t *conf;
    ngx_http_socks_tunnel_t *tunnel;
    ngx_http_socks_vars_t vars;
    ngx_str_t connect;
    ngx_uint_t reuse;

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
    u_char buf[NGX_HTTP_SOCKS_MAX_RESPONSE_LEN];
} ngx_http_socks_ctx_t;


static ngx_int_t
ngx_http_socks_eval(ngx_http_request_t *r, ngx_http_socks_ctx_t *ctx,
                    ngx_http_socks_loc_conf_t *plcf);
static char *
ngx_http_socks_pass(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);
static void ngx_http_socks_upstream_init(ngx_http_request_t *r);
static void ngx_http_socks_upstream_init_request(ngx_http_request_t *r);
static void
ngx_http_socks_upstream_handler(ngx_http_request_t *r, ngx_http_upstream_t *u);
static ngx_int_t
ngx_http_socks_build_connect(ngx_pool_t *pool, ngx_http_proxy_vars_t *vars,
                             ngx_str_t *frame);
static void ngx_http_socks_finalize_request(ngx_http_request_t *r, ngx_int_t rc);
static void
ngx_http_socks_handshake_done(ngx_http_request_t *r, ngx_http_upstream_t *u);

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
    ngx_int_t rc;
    ngx_http_upstream_t *u;
    ngx_http_socks_ctx_t *sctx;
    ngx_http_proxy_ctx_t *pctx;
    ngx_http_proxy_loc_conf_t *plcf;
#if (NGX_HTTP_CACHE)
    ngx_http_proxy_main_conf_t *pmcf;
#endif
    ngx_http_socks_loc_conf_t *slcf;

    if (ngx_http_upstream_create(r) != NGX_OK) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    sctx = ngx_palloc(r->pool, sizeof(*sctx));
    if (sctx == NULL) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    ngx_memzero(sctx, offsetof(ngx_http_socks_ctx_t, buf));
    pctx = &sctx->proxy;

#if (nginx_version >= 1029004 && nginx_version < 1031004)
    /* The HTTP/1.x proxy uses this flag to populate $proxy_internal_host. */
    pctx->legacy = 1;
#endif

    ngx_http_set_ctx(r, pctx, ngx_http_proxy_module);

    plcf = ngx_http_get_module_loc_conf(r, ngx_http_proxy_module);

    u = r->upstream;

    if (plcf->proxy_lengths == NULL) {
        pctx->vars = plcf->vars;
        u->schema = plcf->vars.schema;
#if (NGX_HTTP_SSL)
        u->ssl = plcf->ssl;
#endif
    }
    else {
        if (ngx_http_socks_proxy_eval(r, pctx, plcf) != NGX_OK) {
            return NGX_HTTP_INTERNAL_SERVER_ERROR;
        }
    }

    ngx_http_set_ctx(r, sctx, ngx_http_socks_module);
    slcf = ngx_http_get_module_loc_conf(r, ngx_http_socks_module);
    sctx->conf = slcf;
    sctx->connect = slcf->connect;
    if (plcf->proxy_lengths) {
        rc = ngx_http_socks_build_connect(r->pool, &pctx->vars, &sctx->connect);
        if (rc != NGX_OK) {
            return (rc == NGX_DECLINED) ? NGX_HTTP_BAD_GATEWAY
                                       : NGX_HTTP_INTERNAL_SERVER_ERROR;
        }
    }

    if (slcf->proxy_lengths == NULL) {
        sctx->vars = slcf->vars;
    }
    else {
        if (ngx_http_socks_eval(r, sctx, slcf) != NGX_OK) {
            return NGX_HTTP_INTERNAL_SERVER_ERROR;
        }
    }

    u->output.tag = (ngx_buf_tag_t) &ngx_http_socks_module;

    u->conf = &plcf->upstream;
    sctx->reuse = slcf->max_idle && !slcf->proxy_lengths
                  && (!u->conf->local || !u->conf->local->value);
#if (NGX_HTTP_SSL)
    if (u->ssl && ((u->conf->ssl_name && u->conf->ssl_name->lengths)
                   || (u->conf->ssl_certificate && u->conf->ssl_certificate->lengths)
                   || (u->conf->ssl_certificate_key && u->conf->ssl_certificate_key->lengths)))
    {
        sctx->reuse = 0;
    }
#endif

#if (NGX_HTTP_CACHE)
    pmcf = ngx_http_get_module_main_conf(r, ngx_http_proxy_module);

    u->caches = &pmcf->caches;
    u->create_key = ngx_http_socks_proxy_create_key;
#endif

    u->create_request = ngx_http_proxy_create_request;
    u->reinit_request = ngx_http_proxy_reinit_request;
    u->process_header = ngx_http_proxy_process_status_line;
    u->abort_request = ngx_http_proxy_abort_request;
    u->finalize_request = ngx_http_socks_finalize_request;
    r->state = 0;

    if (plcf->redirects) {
        u->rewrite_redirect = ngx_http_socks_proxy_rewrite_redirect;
    }

    if (plcf->cookie_domains || plcf->cookie_paths || plcf->cookie_flags) {
        u->rewrite_cookie = ngx_http_socks_proxy_rewrite_cookie;
    }

    u->buffering = plcf->upstream.buffering;

    u->pipe = ngx_pcalloc(r->pool, sizeof(ngx_event_pipe_t));
    if (u->pipe == NULL) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    u->pipe->input_filter = ngx_http_proxy_copy_filter;
    u->pipe->input_ctx = r;

    u->input_filter_init = ngx_http_proxy_input_filter_init;
    u->input_filter = ngx_http_proxy_non_buffered_copy_filter;
    u->input_filter_ctx = r;

    u->accel = 1;

    if (!plcf->upstream.request_buffering && plcf->body_values == NULL &&
        plcf->upstream.pass_request_body &&
        (!r->headers_in.chunked || plcf->http_version == NGX_HTTP_VERSION_11)) {
        r->request_body_no_buffering = 1;
    }

    rc = ngx_http_read_client_request_body(r, ngx_http_socks_upstream_init);

    if (rc >= NGX_HTTP_SPECIAL_RESPONSE) {
        return rc;
    }

    return NGX_DONE;
}


static char *
ngx_http_socks_pass(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    u_short port;
    ngx_str_t *value, *url;
    ngx_url_t u;
    ngx_uint_t n;
    ngx_http_core_loc_conf_t *clcf;
    ngx_http_proxy_loc_conf_t *plcf;
    ngx_http_socks_loc_conf_t *slcf = conf;
    ngx_http_script_compile_t sc;

    plcf = ngx_http_conf_get_module_loc_conf(cf, ngx_http_proxy_module);

    if (plcf->upstream.upstream == NULL && plcf->proxy_lengths == NULL) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "\"socks_pass\" must be preceded "
                           "by \"proxy_pass\" directive");
        return NGX_CONF_ERROR;
    }

    if (slcf->proxy_lengths || slcf->upstream) {
        return "is duplicate";
    }

    clcf = ngx_http_conf_get_module_loc_conf(cf, ngx_http_core_module);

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

    if (ngx_strncasecmp(url->data, (u_char *) "socks5://",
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

            if (colon) {
                slcf->username.len = colon - u.url.data;
                slcf->username.data =
                    ngx_pstrdup(cf->pool,
                                &(ngx_str_t){slcf->username.len, u.url.data});

                slcf->password.len = at - colon - 1;
                slcf->password.data =
                    ngx_pstrdup(cf->pool,
                                &(ngx_str_t){slcf->password.len, colon + 1});
            }
            else {
                slcf->username.len = at - u.url.data;
                slcf->username.data =
                    ngx_pstrdup(cf->pool,
                                &(ngx_str_t){slcf->username.len, u.url.data});
            }

            u.url.len = end - at - 1;
            u.url.data = at + 1;
        }
    }

    u.default_port = port;
    u.uri_part = 1;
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
    ngx_http_upstream_t *u;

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
                      "invalid URL prefix in \"%V\"", &proxy);
        return NGX_ERROR;
    }

    u = r->upstream;

    ngx_memzero(&url, sizeof(ngx_url_t));

    url.url.len = proxy.len - sizeof("socks5://") + 1;
    url.url.data = proxy.data + sizeof("socks5://") - 1;
    url.default_port = port;
    url.uri_part = 1;
    url.no_resolve = 1;

    if (ngx_parse_url(r->pool, &url) != NGX_OK) {
        if (url.err) {
            ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                          "%s in upstream \"%V\"", url.err, &url.url);
        }

        return NGX_ERROR;
    }

    ngx_http_socks_set_vars(&url, &ctx->vars);

    u->resolved = ngx_pcalloc(r->pool, sizeof(ngx_http_upstream_resolved_t));
    if (u->resolved == NULL) {
        return NGX_ERROR;
    }

    if (url.addrs) {
        u->resolved->sockaddr = url.addrs[0].sockaddr;
        u->resolved->socklen = url.addrs[0].socklen;
        u->resolved->name = url.addrs[0].name;
        u->resolved->naddrs = 1;
    }

    u->resolved->host = url.host;
    u->resolved->port = (in_port_t) (url.no_port ? port : url.port);
    u->resolved->no_port = url.no_port;

    return NGX_OK;
}


static void
ngx_http_socks_upstream_init(ngx_http_request_t *r)
{
    ngx_connection_t *c;

    c = r->connection;

    ngx_log_debug1(NGX_LOG_DEBUG_HTTP, c->log, 0,
                   "http socks init upstream, client timer: %d",
                   c->read->timer_set);

#if (NGX_HTTP_V2)
    if (r->stream) {
        ngx_http_socks_upstream_init_request(r);
        return;
    }
#endif

#if (NGX_HTTP_V3)
    if (r->http_version == NGX_HTTP_VERSION_30) {
        ngx_http_socks_upstream_init_request(r);
        return;
    }
#endif

    if (c->read->timer_set) {
        ngx_del_timer(c->read);
    }

    if (ngx_event_flags & NGX_USE_CLEAR_EVENT) {
        if (!c->write->active) {
            if (ngx_add_event(c->write, NGX_WRITE_EVENT, NGX_CLEAR_EVENT) ==
                NGX_ERROR) {
                ngx_http_finalize_request(r, NGX_HTTP_INTERNAL_SERVER_ERROR);
                return;
            }
        }
    }

    ngx_http_socks_upstream_init_request(r);
}


static void
ngx_http_socks_upstream_init_request(ngx_http_request_t *r)
{
    ngx_str_t *host;
    ngx_uint_t i;
    ngx_resolver_ctx_t *ctx, temp;
    ngx_http_cleanup_t *cln;
    ngx_http_upstream_t *u;
    ngx_http_core_loc_conf_t *clcf;
    ngx_http_upstream_srv_conf_t *uscf, **uscfp;
    ngx_http_upstream_main_conf_t *umcf;

    if (r->aio) {
        return;
    }

    u = r->upstream;

#if (NGX_HTTP_CACHE)

    if (u->conf->cache) {
        ngx_int_t rc;

        rc = ngx_http_upstream_cache(r, u);

        if (rc == NGX_BUSY) {
            r->write_event_handler = ngx_http_socks_upstream_init_request;
            return;
        }

        r->write_event_handler = ngx_http_request_empty_handler;

        if (rc == NGX_ERROR) {
            ngx_http_finalize_request(r, NGX_HTTP_INTERNAL_SERVER_ERROR);
            return;
        }

        if (rc == NGX_OK) {
            rc = ngx_http_upstream_cache_send(r, u);

            if (rc == NGX_DONE) {
                return;
            }

            if (rc == NGX_HTTP_UPSTREAM_INVALID_HEADER) {
                rc = NGX_DECLINED;
                r->cached = 0;
                u->buffer.start = NULL;
                u->cache_status = NGX_HTTP_CACHE_MISS;
                u->request_sent = 1;
            }
        }

        if (rc != NGX_DECLINED) {
            ngx_http_finalize_request(r, rc);
            return;
        }
    }

#endif

    u->store = u->conf->store;

    if (!u->store && !r->post_action && !u->conf->ignore_client_abort) {
        r->read_event_handler = ngx_http_upstream_rd_check_broken_connection;
        r->write_event_handler = ngx_http_upstream_wr_check_broken_connection;
    }

    if (r->request_body) {
        u->request_bufs = r->request_body->bufs;
    }

    if (u->create_request(r) != NGX_OK) {
        ngx_http_finalize_request(r, NGX_HTTP_INTERNAL_SERVER_ERROR);
        return;
    }

    if (ngx_http_upstream_set_local(r, u, u->conf->local) != NGX_OK) {
        ngx_http_finalize_request(r, NGX_HTTP_INTERNAL_SERVER_ERROR);
        return;
    }

    if (u->conf->socket_keepalive) {
        u->peer.so_keepalive = 1;
    }

    clcf = ngx_http_get_module_loc_conf(r, ngx_http_core_module);

    u->output.alignment = clcf->directio_alignment;
    u->output.pool = r->pool;
    u->output.bufs.num = 1;
    u->output.bufs.size = clcf->client_body_buffer_size;

    if (u->output.output_filter == NULL) {
        u->output.output_filter = ngx_chain_writer;
        u->output.filter_ctx = &u->writer;
    }

    u->writer.pool = r->pool;

    if (r->upstream_states == NULL) {
        r->upstream_states =
            ngx_array_create(r->pool, 1, sizeof(ngx_http_upstream_state_t));
        if (r->upstream_states == NULL) {
            ngx_http_finalize_request(r, NGX_HTTP_INTERNAL_SERVER_ERROR);
            return;
        }
    }
    else {
        u->state = ngx_array_push(r->upstream_states);
        if (u->state == NULL) {
            ngx_http_upstream_finalize_request(r, u,
                                               NGX_HTTP_INTERNAL_SERVER_ERROR);
            return;
        }

        ngx_memzero(u->state, sizeof(ngx_http_upstream_state_t));
    }

    cln = ngx_http_cleanup_add(r, 0);
    if (cln == NULL) {
        ngx_http_finalize_request(r, NGX_HTTP_INTERNAL_SERVER_ERROR);
        return;
    }

    cln->handler = ngx_http_upstream_cleanup;
    cln->data = r;
    u->cleanup = &cln->handler;

    if (u->resolved == NULL) {
        ngx_http_socks_ctx_t *sctx;

        sctx = ngx_http_get_module_ctx(r, ngx_http_socks_module);
        uscf = sctx->conf->upstream;
    }
    else {
#if (NGX_HTTP_SSL)
        u->ssl_name = u->resolved->host;
#endif

        host = &u->resolved->host;

        umcf = ngx_http_get_module_main_conf(r, ngx_http_upstream_module);

        uscfp = umcf->upstreams.elts;

        for (i = 0; i < umcf->upstreams.nelts; i++) {
            uscf = uscfp[i];

            if (uscf->host.len == host->len &&
                ((uscf->port == 0 && u->resolved->no_port) ||
                 uscf->port == u->resolved->port) &&
                ngx_strncasecmp(uscf->host.data, host->data, host->len) == 0) {
                goto found;
            }
        }

        if (u->resolved->sockaddr) {
            if (u->resolved->port == 0 &&
                u->resolved->sockaddr->sa_family != AF_UNIX) {
                ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                              "no port in upstream \"%V\"", host);
                ngx_http_upstream_finalize_request(
                    r, u, NGX_HTTP_INTERNAL_SERVER_ERROR);
                return;
            }

            if (ngx_http_upstream_create_round_robin_peer(r, u->resolved) !=
                NGX_OK) {
                ngx_http_upstream_finalize_request(
                    r, u, NGX_HTTP_INTERNAL_SERVER_ERROR);
                return;
            }

            ngx_http_socks_upstream_connect(r, u);

            return;
        }

        if (u->resolved->port == 0) {
            ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                          "no port in upstream \"%V\"", host);
            ngx_http_upstream_finalize_request(r, u,
                                               NGX_HTTP_INTERNAL_SERVER_ERROR);
            return;
        }

        temp.name = *host;

        ctx = ngx_resolve_start(clcf->resolver, &temp);
        if (ctx == NULL) {
            ngx_http_upstream_finalize_request(r, u,
                                               NGX_HTTP_INTERNAL_SERVER_ERROR);
            return;
        }

        if (ctx == NGX_NO_RESOLVER) {
            ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                          "no resolver defined to resolve %V", host);

            ngx_http_upstream_finalize_request(r, u, NGX_HTTP_BAD_GATEWAY);
            return;
        }

        ctx->name = *host;
        ctx->handler = ngx_http_upstream_resolve_handler;
        ctx->data = r;
        ctx->timeout = clcf->resolver_timeout;

        u->resolved->ctx = ctx;

        if (ngx_resolve_name(ctx) != NGX_OK) {
            u->resolved->ctx = NULL;
            ngx_http_upstream_finalize_request(r, u,
                                               NGX_HTTP_INTERNAL_SERVER_ERROR);
            return;
        }

        return;
    }

found:

    if (uscf == NULL) {
        ngx_log_error(NGX_LOG_ALERT, r->connection->log, 0,
                      "no upstream configuration");
        ngx_http_upstream_finalize_request(r, u,
                                           NGX_HTTP_INTERNAL_SERVER_ERROR);
        return;
    }

    u->upstream = uscf;

#if (NGX_HTTP_SSL)
    u->ssl_name = uscf->host;
#endif

    if (uscf->peer.init(r, uscf) != NGX_OK) {
        ngx_http_upstream_finalize_request(r, u,
                                           NGX_HTTP_INTERNAL_SERVER_ERROR);
        return;
    }

    u->peer.start_time = ngx_current_msec;

    if (u->conf->next_upstream_tries &&
        u->peer.tries > u->conf->next_upstream_tries) {
        u->peer.tries = u->conf->next_upstream_tries;
    }

    ngx_http_socks_upstream_connect(r, u);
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


static void
ngx_http_socks_finalize_request(ngx_http_request_t *r, ngx_int_t rc)
{
    ngx_http_upstream_t *u = r->upstream;
    ngx_connection_t *c = u->peer.connection;
    ngx_http_socks_ctx_t *ctx = ngx_http_get_module_ctx(r, ngx_http_socks_module);
    ngx_http_socks_loc_conf_t *conf;
    ngx_http_socks_tunnel_t *t, *old;

    if (rc != NGX_OK || !u->keepalive || !u->request_body_sent || u->upgrade
        || ctx == NULL || !ctx->reuse || ctx->state != socks_done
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
        /* The destination must outlive the request, including variable URLs. */
        t = ngx_palloc(c->pool, sizeof(*t) + ctx->connect.len);
        if (t == NULL) {
            return;
        }
        t->conf = conf;
        t->connection = c;
        t->connect.len = ctx->connect.len;
        t->connect.data = (u_char *) (t + 1);
        ngx_memcpy(t->connect.data, ctx->connect.data, ctx->connect.len);
        t->socklen = u->peer.socklen;
        ngx_memcpy(&t->sockaddr, u->peer.sockaddr, t->socklen);
    }

    if (conf->idle == conf->max_idle) {
        old = ngx_queue_data(ngx_queue_last(&conf->cache),
                             ngx_http_socks_tunnel_t, queue);
        ngx_http_socks_remove_idle(old);
        ngx_http_socks_close(old->connection);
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
    ngx_add_timer(c->read, 60000);
    ngx_reusable_connection(c, 1);

    if (c->read->ready) {
        ngx_http_socks_idle_read(c->read);
    }
}


static ngx_int_t
ngx_http_socks_connect_peer(ngx_http_socks_ctx_t *ctx, ngx_http_upstream_t *u)
{
    ngx_int_t rc;
    ngx_queue_t *q, *cache;
    ngx_connection_t *c;
    ngx_http_socks_tunnel_t *t;
    ngx_peer_connection_t *pc = &u->peer;
    ngx_event_get_peer_pt get = pc->get;

    /* Select the proxy peer before looking for a matching tunnel. */
    rc = get(pc, pc->data);
    if (rc == NGX_DONE && pc->cached && pc->connection) {
        /* A generic upstream pool knows only the proxy address. */
        ngx_http_socks_close(pc->connection);
        pc->connection = NULL;
        pc->cached = 0;
    } else if (rc != NGX_OK) {
        return rc;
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
                || t->connect.len != ctx->connect.len
                || ngx_memcmp(t->connect.data, ctx->connect.data, ctx->connect.len))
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


static void
ngx_http_socks_upstream_connect(ngx_http_request_t *r, ngx_http_upstream_t *u)
{
    ngx_int_t rc;
    ngx_connection_t *c;
    ngx_http_core_loc_conf_t *clcf;
    ngx_http_socks_ctx_t *ctx;

    ctx = ngx_http_get_module_ctx(r, ngx_http_socks_module);
    ctx->state = socks_auth;
    ctx->offset = 0;
    ctx->tunnel = NULL;

    r->connection->log->action = "connecting to upstream";

    if (u->state && u->state->response_time == (ngx_msec_t) -1) {
        u->state->response_time = ngx_current_msec - u->start_time;
    }

    u->state = ngx_array_push(r->upstream_states);
    if (u->state == NULL) {
        ngx_http_upstream_finalize_request(r, u,
                                           NGX_HTTP_INTERNAL_SERVER_ERROR);
        return;
    }

    ngx_memzero(u->state, sizeof(ngx_http_upstream_state_t));

    u->start_time = ngx_current_msec;

    u->state->response_time = (ngx_msec_t) -1;
    u->state->connect_time = (ngx_msec_t) -1;
    u->state->header_time = (ngx_msec_t) -1;

    rc = ngx_http_socks_connect_peer(ctx, u);

    ngx_log_debug1(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                   "http socks upstream connect: %i", rc);

    if (rc == NGX_ERROR) {
        ngx_http_upstream_finalize_request(r, u,
                                           NGX_HTTP_INTERNAL_SERVER_ERROR);
        return;
    }

    u->state->peer = u->peer.name;

    if (rc == NGX_BUSY) {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0, "no live upstreams");
        ngx_http_upstream_next(r, u, NGX_HTTP_UPSTREAM_FT_NOLIVE);
        return;
    }

    if (rc == NGX_DECLINED) {
        ngx_http_upstream_next(r, u, NGX_HTTP_UPSTREAM_FT_ERROR);
        return;
    }

    c = u->peer.connection;

    c->requests++;

    c->data = r;

    c->write->handler = ngx_http_upstream_handler;
    c->read->handler = ngx_http_upstream_handler;

    u->write_event_handler = ngx_http_socks_upstream_handler;
    u->read_event_handler = ngx_http_socks_upstream_handler;

    c->sendfile &= r->connection->sendfile;
    u->output.sendfile = c->sendfile;

    if (r->connection->tcp_nopush == NGX_TCP_NOPUSH_DISABLED) {
        c->tcp_nopush = NGX_TCP_NOPUSH_DISABLED;
    }

    if (c->pool == NULL) {
        c->pool = ngx_create_pool(128, r->connection->log);
        if (c->pool == NULL) {
            ngx_http_upstream_finalize_request(r, u,
                                               NGX_HTTP_INTERNAL_SERVER_ERROR);
            return;
        }
    }

    c->log = r->connection->log;
    c->pool->log = c->log;
    c->read->log = c->log;
    c->write->log = c->log;

    u->writer.out = NULL;
    u->writer.last = &u->writer.out;
    u->writer.connection = c;

    clcf = ngx_http_get_module_loc_conf(r, ngx_http_core_module);
    u->writer.limit = clcf->sendfile_max_chunk;

    if (u->request_sent) {
        if (ngx_http_upstream_reinit(r, u) != NGX_OK) {
            ngx_http_upstream_finalize_request(r, u,
                                               NGX_HTTP_INTERNAL_SERVER_ERROR);
            return;
        }
    }

    if (r->request_body && r->request_body->buf && r->request_body->temp_file &&
        r == r->main) {
        u->output.free = ngx_alloc_chain_link(r->pool);
        if (u->output.free == NULL) {
            ngx_http_upstream_finalize_request(r, u,
                                               NGX_HTTP_INTERNAL_SERVER_ERROR);
            return;
        }

        u->output.free->buf = r->request_body->buf;
        u->output.free->next = NULL;
        u->output.allocated = 1;

        r->request_body->buf->pos = r->request_body->buf->start;
        r->request_body->buf->last = r->request_body->buf->start;
        r->request_body->buf->tag = u->output.tag;
    }

    u->request_sent = 0;
    u->request_body_sent = 0;
    u->request_body_blocked = 0;

    if (ctx->tunnel) {
        ctx->state = socks_done;
        ngx_http_socks_handshake_done(r, u);
        return;
    }

    /* One deadline covers TCP connection and SOCKS negotiation. */
    ngx_add_timer(c->write, u->conf->connect_timeout);
    if (rc != NGX_AGAIN) {
        ngx_http_socks_upstream_handler(r, u);
    }
}


static ngx_int_t
ngx_http_socks_build_connect(ngx_pool_t *pool, ngx_http_proxy_vars_t *vars,
                             ngx_str_t *frame)
{
    ngx_str_t host = vars->host_header;
    ngx_int_t port;
    in_addr_t inaddr;
    u_char *p, *addr, type;
    size_t len;
#if (NGX_HAVE_INET6)
    u_char addr6[16];
#endif

    /* A non-default port is part of Host, but a separate field in CONNECT. */
    if (host.len > vars->port.len
        && vars->port.data == host.data + host.len - vars->port.len)
    {
        host.len -= vars->port.len + 1;
    }

    port = ngx_atoi(vars->port.data, vars->port.len);
    if (host.len == 0 || host.len > 255 || port <= 0 || port > 65535) {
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
    p = ngx_pnalloc(pool, frame->len);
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


static void
ngx_http_socks_upstream_handler(ngx_http_request_t *r, ngx_http_upstream_t *u)
{
    ssize_t n;
    ngx_str_t *frame;
    ngx_connection_t *c = u->peer.connection;
    ngx_http_socks_ctx_t *ctx = ngx_http_get_module_ctx(r, ngx_http_socks_module);
    ngx_http_socks_loc_conf_t *conf = ctx->conf;

    if (c->write->timedout || c->read->timedout) {
        ngx_http_upstream_next(r, u, NGX_HTTP_UPSTREAM_FT_TIMEOUT);
        return;
    }

    for (;;) {
        switch (ctx->state) {
        case socks_auth:
            frame = &conf->greeting;
            break;
        case socks_userpass:
            frame = &conf->auth;
            break;
        case socks_connect:
            frame = &ctx->connect;
            break;
        default:
            frame = NULL;
            break;
        }

        if (frame) {
            n = c->send(c, frame->data + ctx->offset, frame->len - ctx->offset);
            if (n == NGX_ERROR) {
                goto failed;
            }
            if (n == NGX_AGAIN) {
                if (ngx_handle_write_event(c->write, 0) != NGX_OK) {
                    goto failed;
                }
                return;
            }
            if (n == 0) {
                goto failed;
            }
            ctx->offset += n;
            if (ctx->offset < frame->len) {
                continue;
            }

            ctx->offset = 0;
            ctx->response_len = (ctx->state == socks_connect) ? 5 : 2;
            ctx->state++;
        }

        if (!c->read->ready) {
            if (ngx_handle_read_event(c->read, 0) != NGX_OK) {
                goto failed;
            }
            return;
        }

        n = c->recv(c, ctx->buf + ctx->offset, ctx->response_len - ctx->offset);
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
        if (ctx->offset < ctx->response_len) {
            continue;
        }

        switch (ctx->state) {
        case socks_auth_response:
            if (ctx->buf[0] != NGX_HTTP_SOCKS_VERSION) {
                goto invalid;
            }
            if (ctx->buf[1] == NGX_HTTP_SOCKS_AUTH_NO_AUTHENTICATION) {
                ctx->state = socks_connect;
            } else if (ctx->buf[1] == NGX_HTTP_SOCKS_AUTH_USERNAME_PASSWORD
                       && conf->auth.len)
            {
                ctx->state = socks_userpass;
            } else {
                ngx_log_error(NGX_LOG_ERR, c->log, 0,
                              "SOCKS authentication method rejected: %d", ctx->buf[1]);
                goto rejected;
            }
            break;

        case socks_userpass_response:
            if (ctx->buf[0] != NGX_HTTP_SOCKS_AUTH_SUBNEG_VERSION
                || ctx->buf[1] != 0)
            {
                ngx_log_error(NGX_LOG_ERR, c->log, 0, "SOCKS authentication failed");
                goto rejected;
            }
            ctx->state = socks_connect;
            break;

        case socks_connect_response:
            if (ctx->response_len == 5) {
                if (ctx->buf[0] != NGX_HTTP_SOCKS_VERSION || ctx->buf[2] != 0) {
                    goto invalid;
                }
                if (ctx->buf[1] != 0) {
                    ngx_uint_t code = ctx->buf[1];
                    if (code >= sizeof(ngx_http_socks_errors) / sizeof(char *)) {
                        code = 0;
                    }
                    ngx_log_error(NGX_LOG_ERR, c->log, 0,
                                  "SOCKS CONNECT failed: %s", ngx_http_socks_errors[code]);
                    goto rejected;
                }
                switch (ctx->buf[3]) {
                case NGX_HTTP_SOCKS_ADDR_IPv4:
                    ctx->response_len = 10;
                    break;
                case NGX_HTTP_SOCKS_ADDR_IPv6:
                    ctx->response_len = 22;
                    break;
                case NGX_HTTP_SOCKS_ADDR_DOMAIN_NAME:
                    ctx->response_len = 7 + ctx->buf[4];
                    break;
                default:
                    goto invalid;
                }
                continue;
            }

            if (c->write->timer_set) {
                ngx_del_timer(c->write);
            }
            ctx->state = socks_done;
            ngx_http_socks_handshake_done(r, u);
            return;

        default:
            goto invalid;
        }

        ctx->offset = 0;
    }

failed:
    ngx_http_upstream_next(r, u, NGX_HTTP_UPSTREAM_FT_ERROR);
    return;

invalid:
    ngx_log_error(NGX_LOG_ERR, c->log, 0, "invalid SOCKS handshake response");
rejected:
    ngx_http_upstream_finalize_request(r, u, NGX_HTTP_BAD_GATEWAY);
}


static void
ngx_http_socks_handshake_done(ngx_http_request_t *r, ngx_http_upstream_t *u)
{
    ngx_log_debug0(NGX_LOG_DEBUG_HTTP, u->peer.connection->log, 0,
                   "http socks handshake done");

#if (NGX_HTTP_SSL)

    if (u->ssl && u->peer.connection->ssl == NULL) {
        ngx_connection_t *c;
        ngx_http_proxy_ctx_t *pctx;

        c = u->peer.connection;
        pctx = ngx_http_get_module_ctx(r, ngx_http_proxy_module);

        /*
         * Override ssl_name with the target hostname so that TLS SNI
         * and certificate verification use the correct name, not the
         * SOCKS proxy hostname.
         */
        if (pctx != NULL && pctx->vars.host_header.len) {
            u->ssl_name = pctx->vars.host_header;
        }

        /*
         * Set upstream event handlers before SSL init, because the
         * async SSL handshake completion path calls
         * ngx_http_upstream_send_request() which expects the standard
         * read/write event handlers to be in place.
         */
        u->write_event_handler = ngx_http_upstream_send_request_handler;
        u->read_event_handler = ngx_http_upstream_process_header;

        ngx_http_upstream_ssl_init_connection(r, u, c);
        return;
    }

#endif

    u->write_event_handler = ngx_http_upstream_send_request_handler;
    u->read_event_handler = ngx_http_upstream_process_header;

    ngx_http_upstream_send_request(r, u, 1);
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
    ngx_queue_init(&conf->cache);
    return conf;
}

static char *
ngx_http_socks_merge_loc_conf(ngx_conf_t *cf, void *parent, void *child)
{
    ngx_http_socks_loc_conf_t *prev = parent;
    ngx_http_socks_loc_conf_t *conf = child;
    ngx_http_proxy_loc_conf_t *plcf;
    u_char *p;
    static u_char plain[] = { NGX_HTTP_SOCKS_VERSION, 1,
                              NGX_HTTP_SOCKS_AUTH_NO_AUTHENTICATION };
    static u_char auth[] = { NGX_HTTP_SOCKS_VERSION, 2,
                             NGX_HTTP_SOCKS_AUTH_NO_AUTHENTICATION,
                             NGX_HTTP_SOCKS_AUTH_USERNAME_PASSWORD };

    if (conf->proxy_lengths == NULL && conf->upstream == NULL) {
        conf->upstream = prev->upstream;
        conf->vars = prev->vars;
        conf->proxy_lengths = prev->proxy_lengths;
        conf->proxy_values = prev->proxy_values;
    }

    ngx_conf_merge_str_value(conf->username, prev->username, "");
    ngx_conf_merge_str_value(conf->password, prev->password, "");
    ngx_conf_merge_uint_value(conf->max_idle, prev->max_idle, 32);

    if (conf->upstream == NULL && conf->proxy_lengths == NULL) {
        return NGX_CONF_OK;
    }

    plcf = ngx_http_conf_get_module_loc_conf(cf, ngx_http_proxy_module);
    if (plcf->proxy_lengths == NULL && plcf->vars.host_header.len
        && ngx_http_socks_build_connect(cf->pool, &plcf->vars, &conf->connect) != NGX_OK)
    {
        return "invalid SOCKS destination";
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
