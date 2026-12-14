#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>

extern ngx_module_t ngx_http_realip_module;
typedef struct {
  ngx_flag_t enabled;
  ngx_array_t *keys;
} config_t;
/* Layout shared with ngx_http_realip_ctx_t in supported Nginx releases. */
typedef struct {
  ngx_connection_t *connection;
  struct sockaddr *sockaddr;
  socklen_t socklen;
  ngx_str_t addr_text;
} peer_t;
static ngx_int_t init(ngx_conf_t *cf);
static void *create(ngx_conf_t *cf) {
  config_t *c = ngx_pcalloc(cf->pool, sizeof(*c));
  if (c) {
    c->enabled = NGX_CONF_UNSET;
    c->keys = NGX_CONF_UNSET_PTR;
  }
  return c;
}
static ngx_command_t commands[] = {
    {ngx_string("moenet"), NGX_HTTP_MAIN_CONF | NGX_CONF_FLAG,
     ngx_conf_set_flag_slot, NGX_HTTP_MAIN_CONF_OFFSET,
     offsetof(config_t, enabled), NULL},
    {ngx_string("moenet_key"), NGX_HTTP_MAIN_CONF | NGX_CONF_TAKE1,
     ngx_conf_set_str_array_slot, NGX_HTTP_MAIN_CONF_OFFSET,
     offsetof(config_t, keys), NULL},
    ngx_null_command};
static ngx_http_module_t context = {NULL, init, create, NULL,
                                    NULL, NULL, NULL,   NULL};
ngx_module_t ngx_http_moenet_module = {
    NGX_MODULE_V1, &context, commands, NGX_HTTP_MODULE,
    NULL,          NULL,     NULL,     NULL,
    NULL,          NULL,     NULL,     NGX_MODULE_V1_PADDING};

static void restore(void *data) {
  peer_t *p = data;
  p->connection->sockaddr = p->sockaddr;
  p->connection->socklen = p->socklen;
  p->connection->addr_text = p->addr_text;
}
static ngx_int_t recover(ngx_http_request_t *r) {
  ngx_pool_cleanup_t *cl;
  if (!ngx_http_get_module_ctx(r, ngx_http_realip_module)) {
    for (cl = r->main->pool->cleanup; cl; cl = cl->next)
      if (cl->handler == restore) {
        ngx_http_set_ctx(r, cl->data, ngx_http_realip_module);
        break;
      }
  }
  return NGX_DECLINED;
}
static ngx_int_t address(ngx_http_request_t *r, ngx_str_t ip) {
  ngx_addr_t a;
  ngx_connection_t *c = r->connection;
  ngx_pool_cleanup_t *cl;
  peer_t *p;
  ngx_int_t rc = ngx_parse_addr(r->pool, &a, ip.data, ip.len);
  if (rc != NGX_OK)
    return rc == NGX_ERROR ? 500 : 400;
  cl = ngx_pool_cleanup_add(r->pool, sizeof(peer_t));
  if (!cl)
    return 500;
  p = cl->data;
  *p = (peer_t){c, c->sockaddr, c->socklen, c->addr_text};
  cl->handler = restore;
  ngx_http_set_ctx(r, p, ngx_http_realip_module);
  c->sockaddr = a.sockaddr;
  c->socklen = a.socklen;
  c->addr_text = ip;
  return NGX_DECLINED;
}
static ngx_int_t route(ngx_http_request_t *r, ngx_str_t host) {
  ngx_http_addr_conf_t *ac = r->http_connection->addr_conf;
  ngx_http_virtual_names_t *v = ac->virtual_names;
  ngx_http_core_srv_conf_t *s = NULL;
  ngx_http_server_name_t *names;
  ngx_http_core_loc_conf_t *loc;
  ngx_uint_t i, n;
  ngx_int_t rc;
  ngx_table_elt_t *h;
#if nginx_version >= 1029003
  in_port_t port = 0;
  rc = ngx_http_validate_host(&host, &port, r->pool, 1);
#else
  rc = ngx_http_validate_host(&host, r->pool, 1);
#endif
  if (rc != NGX_OK)
    return rc == NGX_ERROR ? 500 : 400;
  if (v)
    s = ngx_hash_find_combined(&v->names, ngx_hash_key(host.data, host.len),
                               host.data, host.len);
  if (!s) {
    if (!v) {
      names = ac->default_server->server_names.elts;
      n = ac->default_server->server_names.nelts;
    } else {
#if NGX_PCRE
      names = v->regex;
      n = v->nregex;
#else
      return 421;
#endif
    }
    for (i = 0; i < n; i++) {
      ngx_str_t k = names[i].name;
#if NGX_PCRE
      if (names[i].regex) {
        rc = ngx_http_regex_exec(r, names[i].regex, &host);
        if (rc == NGX_ERROR)
          return 500;
        if (rc == NGX_DECLINED)
          continue;
      } else
#endif
          if (!((k.len == host.len && !ngx_strncmp(k.data, host.data, k.len)) ||
                (k.len > 1 && k.data[0] == '.' &&
                 ((host.len == k.len - 1 &&
                   !ngx_strncmp(host.data, k.data + 1, host.len)) ||
                  (host.len > k.len &&
                   !ngx_strncmp(host.data + host.len - k.len, k.data,
                                k.len)))) ||
                (k.len > 2 && host.len >= k.len &&
                 ((k.data[0] == '*' &&
                   !ngx_strncmp(host.data + host.len - k.len + 1, k.data + 1,
                                k.len - 1)) ||
                  (k.data[k.len - 1] == '*' &&
                   !ngx_strncmp(k.data, host.data, k.len - 1))))))
        continue;
      s = names[i].server;
      break;
    }
  }
  if (!s)
    return 421;
#if NGX_HTTP_SSL && defined SSL_CTRL_SET_TLSEXT_HOSTNAME
  if (r->connection->ssl) {
    ngx_str_t *sn = r->http_connection->ssl_servername;
    ngx_http_ssl_srv_conf_t *ssl =
        ngx_http_get_module_srv_conf(s->ctx, ngx_http_ssl_module);
    if (ssl->verify && (!sn || sn->len != host.len ||
                        ngx_strncmp(sn->data, host.data, host.len)))
      return 421;
  }
#endif
  r->srv_conf = s->ctx->srv_conf;
  r->loc_conf = s->ctx->loc_conf;
  loc = ngx_http_get_module_loc_conf(r, ngx_http_core_module);
  ngx_set_connection_log(r->connection, loc->error_log);
  r->headers_in.server = host;
#if nginx_version >= 1029003
  r->port = 0;
#endif
  h = r->headers_in.host;
  if (!h) {
    h = ngx_list_push(&r->headers_in.headers);
    if (!h)
      return 500;
    ngx_memzero(h, sizeof(*h));
    ngx_str_set(&h->key, "Host");
    h->lowcase_key = (u_char *)"host";
    h->hash = ngx_hash_key(h->lowcase_key, 4);
    r->headers_in.host = h;
  }
  h->value = host;
  return NGX_OK;
}
#define STARTS(k, s)                                                           \
  ((k).len >= sizeof(s) - 1 &&                                                 \
   !ngx_strncasecmp((k).data, (u_char *)s, sizeof(s) - 1))
#define IS(k, s) ((k).len == sizeof(s) - 1 && STARTS(k, s))
#define GUEST "MoeNet-Gateway-Real-Guest-"
static ngx_uint_t valid(config_t *c, ngx_str_t t) {
  ngx_uint_t i, j, ok = 0;
  ngx_str_t *keys = c->keys->elts;
  for (i = 0; i < c->keys->nelts; i++) {
    volatile unsigned diff = 0;
    if (keys[i].len != t.len)
      continue;
    for (j = 0; j < t.len; j++)
      diff |= keys[i].data[j] ^ t.data[j];
    ok |= diff == 0;
  }
  return ok;
}
static ngx_int_t process(ngx_http_request_t *r) {
  ngx_list_t *l = &r->headers_in.headers;
  ngx_list_part_t *p, *q;
  ngx_table_elt_t *h, *token = NULL, *ip = NULL, *domain = NULL, **slot;
  ngx_uint_t i, dup = 0, found = 0, ok;
  ngx_int_t rc;
  config_t *c = ngx_http_get_module_main_conf(r, ngx_http_moenet_module);
  for (p = &l->part; p; p = p->next) {
    h = p->elts;
    for (i = 0; i < p->nelts; i++) {
      if (!STARTS(h[i].key, "MoeNet-"))
        continue;
      found = 1;
      if (IS(h[i].key, "MoeNet-Gateway-Token"))
        slot = &token;
      else if (IS(h[i].key, GUEST "IP"))
        slot = &ip;
      else if (IS(h[i].key, "MoeNet-Site-Domain"))
        slot = &domain;
      else
        continue;
      if (*slot)
        dup = 1;
      *slot = &h[i];
    }
  }
  if (!found)
    return NGX_DECLINED;
  ok = !dup && token && token->value.len && valid(c, token->value);
  /* Split list parts to preserve pointers to parsed standard headers. */
  for (p = &l->part; p; p = p->next) {
    h = p->elts;
    for (i = 0; i < p->nelts; i++) {
      if (!STARTS(h[i].key, "MoeNet-") ||
          (ok && STARTS(h[i].key, GUEST) && &h[i] != ip))
        continue;
      q = ngx_palloc(r->pool, sizeof(*q));
      if (!q)
        return 500;
      q->elts = h + i + 1;
      q->nelts = p->nelts - i - 1;
      q->next = p->next;
      p->nelts = i;
      p->next = q;
      if (l->last == p) {
        l->last = q;
        l->nalloc = q->nelts;
      }
      break;
    }
  }
  p = &l->part;
  while (!p->nelts && p->next)
    *p = *p->next;
  while (p->next) {
    if (!p->next->nelts)
      p->next = p->next->next;
    else
      p = p->next;
  }
  l->last = p;
  l->nalloc = p->nelts ? p->nelts : 1;
  if (!p->nelts) {
    p->elts = ngx_palloc(r->pool, l->size);
    if (!p->elts)
      return 500;
  }
  if (dup)
    return 400;
  if (token && token->value.len && !ok)
    return 403;
  if (domain) {
    if (!domain->value.len ||
        ngx_strlchr(domain->value.data, domain->value.data + domain->value.len,
                    ':'))
      return 400;
    rc = route(r, domain->value);
    if (rc != NGX_OK)
      return rc;
  }
  /* Only authenticated requests carry this marker, even without a guest IP. */
  if (ok)
    ngx_http_set_ctx(r, &ngx_http_moenet_module, ngx_http_moenet_module);
  if (ok && ip && ip->value.len)
    return address(r, ip->value);
  return NGX_DECLINED;
}
static ngx_int_t init(ngx_conf_t *cf) {
  config_t *c = ngx_http_conf_get_module_main_conf(cf, ngx_http_moenet_module);
  ngx_http_core_main_conf_t *m =
      ngx_http_conf_get_module_main_conf(cf, ngx_http_core_module);
  ngx_http_handler_pt *h;
  ngx_uint_t i;
  ngx_uint_t phases[] = {NGX_HTTP_POST_READ_PHASE, NGX_HTTP_PREACCESS_PHASE,
                         NGX_HTTP_SERVER_REWRITE_PHASE, NGX_HTTP_REWRITE_PHASE};
  if (c->enabled != 1)
    return NGX_OK;
  if (c->keys == NGX_CONF_UNSET_PTR)
    goto bad;
  for (i = 0; i < c->keys->nelts; i++)
    if (!((ngx_str_t *)c->keys->elts)[i].len)
      goto bad;
  for (i = 0; i < 4; i++) {
    h = ngx_array_push(&m->phases[phases[i]].handlers);
    if (!h)
      return NGX_ERROR;
    *h = i ? recover : process;
  }
  return NGX_OK;
bad:
  ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                     "moenet requires nonempty moenet_key");
  return NGX_ERROR;
}
