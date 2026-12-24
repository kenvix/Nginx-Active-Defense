#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>

extern ngx_module_t ngx_http_realip_module;
typedef struct {
  ngx_flag_t enabled, real_ip, reject_xff, x_real_ip;
  ngx_array_t *keys;
  ngx_radix_tree_t *trusted[2], *allow[2];
  ngx_int_t source_index, auth_index;
  ngx_http_variable_t *identity_vars[4];
} config_t;
/* Layout shared with ngx_http_realip_ctx_t in supported Nginx releases. */
typedef struct {
  ngx_connection_t *connection;
  struct sockaddr *sockaddr;
  socklen_t socklen;
  ngx_str_t addr_text;
} peer_t;
static ngx_int_t init(ngx_conf_t *cf);
static ngx_int_t variables(ngx_conf_t *cf);
static void *location(ngx_conf_t *cf);
static char *merge_location(ngx_conf_t *cf, void *parent, void *child);
static char *network(ngx_conf_t *cf, ngx_command_t *cmd, void *data);
static void *create(ngx_conf_t *cf) {
  config_t *c = ngx_pcalloc(cf->pool, sizeof(*c));
  if (c) {
    c->enabled = NGX_CONF_UNSET;
    c->real_ip = c->reject_xff = c->x_real_ip = NGX_CONF_UNSET;
    c->keys = NGX_CONF_UNSET_PTR;
    c->source_index = c->auth_index = -1;
  }
  return c;
}
static ngx_command_t commands[] = {
    {ngx_string("moenet_x_real_ip"), NGX_HTTP_MAIN_CONF | NGX_CONF_FLAG,
     ngx_conf_set_flag_slot, NGX_HTTP_MAIN_CONF_OFFSET, offsetof(config_t, x_real_ip), NULL},
    {ngx_string("moenet_real_ip"), NGX_HTTP_MAIN_CONF | NGX_CONF_FLAG,
     ngx_conf_set_flag_slot, NGX_HTTP_MAIN_CONF_OFFSET, offsetof(config_t, real_ip), NULL},
    {ngx_string("moenet_reject_untrusted_xff"), NGX_HTTP_MAIN_CONF | NGX_CONF_FLAG,
     ngx_conf_set_flag_slot, NGX_HTTP_MAIN_CONF_OFFSET, offsetof(config_t, reject_xff), NULL},
    {ngx_string("moenet_trusted_proxy"), NGX_HTTP_MAIN_CONF | NGX_CONF_TAKE1,
     network, NGX_HTTP_MAIN_CONF_OFFSET, offsetof(config_t, trusted), NULL},
    {ngx_string("moenet_allow_xff_from"), NGX_HTTP_MAIN_CONF | NGX_CONF_TAKE1,
     network, NGX_HTTP_MAIN_CONF_OFFSET, offsetof(config_t, allow), NULL},
    {ngx_string("moenet"), NGX_HTTP_MAIN_CONF | NGX_CONF_FLAG,
     ngx_conf_set_flag_slot, NGX_HTTP_MAIN_CONF_OFFSET,
     offsetof(config_t, enabled), NULL},
    {ngx_string("moenet_key"), NGX_HTTP_MAIN_CONF | NGX_CONF_TAKE1,
     ngx_conf_set_str_array_slot, NGX_HTTP_MAIN_CONF_OFFSET,
     offsetof(config_t, keys), NULL},
    ngx_null_command};
static ngx_http_module_t context = {variables, init, create, NULL,
                                    NULL, NULL, location, merge_location};
ngx_module_t ngx_http_moenet_module = {
    NGX_MODULE_V1, &context, commands, NGX_HTTP_MODULE,
    NULL,          NULL,     NULL,     NULL,
    NULL,          NULL,     NULL,     NGX_MODULE_V1_PADDING};

enum { DIRECT, XFF, PROTOCOL, MOENET, X_REAL_IP };
/* Reject two independent address resolvers, including nested locations.
 * The first field of ngx_http_realip_loc_conf_t is the 'from' array. */
static void *location(ngx_conf_t *cf) {
  return ngx_pcalloc(cf->pool, 1);
}
static char *merge_location(ngx_conf_t *cf, void *parent, void *child) {
  config_t *c = ngx_http_conf_get_module_main_conf(cf, ngx_http_moenet_module);
  if (c->real_ip == 1) {
    ngx_array_t *from;
    void *native = ngx_http_conf_get_module_loc_conf(cf, ngx_http_realip_module);
    ngx_memcpy(&from, native, sizeof(from));
    if (from) {
      ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                         "moenet_real_ip cannot be combined with set_real_ip_from");
      return NGX_CONF_ERROR;
    }
  }
  return NGX_CONF_OK;
}
static ngx_http_variable_value_t sources[] = {
    ngx_http_variable("direct"), ngx_http_variable("xff"),
    ngx_http_variable("proxy_protocol"), ngx_http_variable("moenet"),
    ngx_http_variable("x_real_ip")};
static ngx_str_t variable_names[] = {
    ngx_string("moenet_ip_source"), ngx_string("moenet_authenticated"),
    ngx_string("moenet_via_gateway"), ngx_string("moenet_direct")};

static ngx_int_t identity_disabled(ngx_http_request_t *r,
                                   ngx_http_variable_value_t *v,
                                   uintptr_t which) {
  *v = which == 0 ? sources[DIRECT] :
       which == 3 ? ngx_http_variable_true_value :
                    (ngx_http_variable_value_t)ngx_http_variable("0");
  return NGX_OK;
}

static ngx_int_t identity(ngx_http_request_t *r, ngx_http_variable_value_t *v,
                          uintptr_t which) {
  config_t *c = ngx_http_get_module_main_conf(r, ngx_http_moenet_module);
  ngx_http_variable_value_t *src = &r->variables[c->source_index];
  ngx_http_variable_value_t *auth = &r->variables[c->auth_index];
  if (which == 0) {
    *v = src->valid ? *src : sources[DIRECT];
    return NGX_OK;
  }
  int authenticated = auth->valid && auth->data == ngx_http_variable_true_value.data;
  int gateway = authenticated ||
                (src->valid && src->data != sources[DIRECT].data);
  int yes = which == 1 ? authenticated : (which == 2 ? gateway : !gateway);
  *v = yes ? ngx_http_variable_true_value : (ngx_http_variable_value_t)ngx_http_variable("0");
  return NGX_OK;
}

static ngx_int_t variables(ngx_conf_t *cf) {
  config_t *c = ngx_http_conf_get_module_main_conf(cf, ngx_http_moenet_module);
  for (ngx_uint_t i = 0; i < 4; i++) {
    ngx_http_variable_t *v = ngx_http_add_variable(cf, &variable_names[i], 0);
    if (!v)
      return NGX_ERROR;
    v->get_handler = identity_disabled;
    v->data = i;
    c->identity_vars[i] = v;
  }
  return NGX_OK;
}

static char *network(ngx_conf_t *cf, ngx_command_t *cmd, void *data) {
  ngx_radix_tree_t **trees = (ngx_radix_tree_t **)((u_char *)data + cmd->offset);
  ngx_str_t *args = cf->args->elts;
  ngx_cidr_t cidr;
  if (ngx_ptocidr(&args[1], &cidr) != NGX_OK)
    return "expected an IP or network CIDR without host bits";
  ngx_radix_tree_t **root = &trees[cidr.family != AF_INET];
  if (!*root && !(*root = ngx_radix_tree_create(cf->pool, 0)))
    return NGX_CONF_ERROR;
#if (NGX_HAVE_INET6)
  if (cidr.family == AF_INET6)
    return ngx_radix128tree_insert(*root, cidr.u.in6.addr.s6_addr,
           cidr.u.in6.mask.s6_addr, 1) == NGX_OK ? NGX_CONF_OK : NGX_CONF_ERROR;
#endif
  return ngx_radix32tree_insert(*root, ntohl(cidr.u.in.addr),
         ntohl(cidr.u.in.mask), 1) == NGX_OK ? NGX_CONF_OK : NGX_CONF_ERROR;
}

static int contains(ngx_radix_tree_t **trees, struct sockaddr *sa) {
  uint32_t key;
  if (sa->sa_family == AF_INET) {
    key = ((struct sockaddr_in *)sa)->sin_addr.s_addr;
#if (NGX_HAVE_INET6)
  } else if (sa->sa_family == AF_INET6) {
    struct in6_addr *a = &((struct sockaddr_in6 *)sa)->sin6_addr;
    if (!IN6_IS_ADDR_V4MAPPED(a))
      return trees[1] && ngx_radix128tree_find(trees[1], a->s6_addr) != NGX_RADIX_NO_VALUE;
    ngx_memcpy(&key, &a->s6_addr[12], sizeof(key));
#endif
  } else {
    return 0;
  }
  return trees[0] && ngx_radix32tree_find(trees[0], ntohl(key)) != NGX_RADIX_NO_VALUE;
}

static void restore(void *data) {
  peer_t *p = data;
  p->connection->sockaddr = p->sockaddr;
  p->connection->socklen = p->socklen;
  p->connection->addr_text = p->addr_text;
}
static ngx_int_t recover(ngx_http_request_t *r) {
  ngx_pool_cleanup_t *cl;
  if (!r->internal ||
      ngx_http_get_module_ctx(r, ngx_http_realip_module))
    return NGX_DECLINED;
  config_t *c = ngx_http_get_module_main_conf(r, ngx_http_moenet_module);
  ngx_http_variable_value_t *auth = &r->variables[c->auth_index];
  if (auth->valid && auth->data == ngx_http_variable_true_value.data)
    ngx_http_set_ctx(r, &ngx_http_moenet_module, ngx_http_moenet_module);
  ngx_http_variable_value_t *src = &r->variables[c->source_index];
  if (!src->valid || src->data == sources[DIRECT].data)
    return NGX_DECLINED;
  for (cl = r->main->pool->cleanup; cl; cl = cl->next)
    if (cl->handler == restore) {
      ngx_http_set_ctx(r, cl->data, ngx_http_realip_module);
      break;
    }
  return NGX_DECLINED;
}
static ngx_int_t apply_address(ngx_http_request_t *r, ngx_addr_t a,
                               ngx_str_t ip, ngx_uint_t source) {
  ngx_connection_t *c = r->connection;
  ngx_pool_cleanup_t *cl;
  peer_t *p;
  config_t *conf = ngx_http_get_module_main_conf(r, ngx_http_moenet_module);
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
  r->variables[conf->source_index] = sources[source];
  return NGX_DECLINED;
}

static ngx_int_t address(ngx_http_request_t *r, ngx_str_t ip, ngx_uint_t source,
                         in_port_t port) {
  ngx_addr_t a;
  ngx_int_t rc = ngx_parse_addr(r->pool, &a, ip.data, ip.len);
  if (rc != NGX_OK)
    return rc == NGX_ERROR ? 500 : 400;
  if (source == PROTOCOL)
    ngx_inet_set_port(a.sockaddr, port);
  return apply_address(r, a, ip, source);
}

/* Walk multiple XFF fields from right to left without changing the header list. */
static ngx_int_t forwarded(ngx_http_request_t *r, config_t *c,
                           ngx_table_elt_t *first) {
  ngx_table_elt_t *one = first, **fields = &one;
  size_t n = 1;
  if (first->next) {
    for (ngx_table_elt_t *h = first->next; h; h = h->next)
      n++;
    fields = ngx_palloc(r->pool, n * sizeof(*fields));
    if (!fields)
      return 500;
    size_t i = 0;
    for (ngx_table_elt_t *h = first; h; h = h->next)
      fields[i++] = h;
  }
  ngx_addr_t a;
  ngx_str_t text;
  do {
    ngx_str_t field = fields[--n]->value;
    u_char *end = field.data + field.len;
    for (;;) {
      while (end > field.data && (end[-1] == ' ' || end[-1] == '\t'))
        end--;
      u_char *start = end;
      while (start > field.data && start[-1] != ',')
        start--;
      u_char *p = start;
      while (p < end && (*p == ' ' || *p == '\t'))
        p++;
      if (p == end)
        return 400;
      ngx_int_t rc = ngx_parse_addr_port(r->pool, &a, p, end - p);
      if (rc != NGX_OK)
        return rc == NGX_ERROR ? 500 : 400;
      if ((!n && start == field.data) || !contains(c->trusted, a.sockaddr))
        goto selected;
      if (start == field.data)
        break;
      end = start - 1;
    }
  } while (n);
selected:
  text.data = ngx_pnalloc(r->pool, NGX_INET6_ADDRSTRLEN);
  if (!text.data)
    return 500;
  text.len = ngx_sock_ntop(a.sockaddr, a.socklen, text.data, NGX_INET6_ADDRSTRLEN, 0);
  return apply_address(r, a, text, XFF);
}

static ngx_int_t resolve_peer(ngx_http_request_t *r, config_t *c, int auth) {
  if (c->real_ip != 1)
    return NGX_DECLINED;
  ngx_connection_t *conn = r->connection;
  ngx_proxy_protocol_t *pp = conn->proxy_protocol;
  ngx_table_elt_t *xff = r->headers_in.x_forwarded_for;
  if (pp && pp->src_addr.len) {
    if (!auth && !contains(c->trusted, conn->sockaddr))
      return 403;
    return address(r, pp->src_addr, PROTOCOL, pp->src_port);
  }
  ngx_table_elt_t *xri = c->x_real_ip == 1 ? r->headers_in.x_real_ip : NULL;
  if (!xff && !xri)
    return NGX_DECLINED;
  if (contains(c->trusted, conn->sockaddr)) {
    if (xff)
      return forwarded(r, c, xff);
    if (xri->next || !xri->value.len)
      return 400;
    return address(r, xri->value, X_REAL_IP, 0);
  }
  if (!auth && c->reject_xff == 1 && !contains(c->allow, conn->sockaddr))
    return 428;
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
  rc = ngx_http_validate_host(&host, &port, r->pool, 0);
#else
  rc = ngx_http_validate_host(&host, r->pool, 0);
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
  ngx_list_part_t *first = NULL;
  ngx_uint_t i, first_index = 0, dup = 0, ok;
  ngx_int_t rc;
  config_t *c = ngx_http_get_module_main_conf(r, ngx_http_moenet_module);
  for (p = &l->part; p; p = p->next) {
    h = p->elts;
    for (i = 0; i < p->nelts; i++) {
      if (!STARTS(h[i].key, "MoeNet-"))
        continue;
      if (!first) {
        first = p;
        first_index = i;
      }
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
  if (!first)
    return resolve_peer(r, c, 0);
  ok = !dup && token && token->value.len && valid(c, token->value);
  /* Split list parts to preserve pointers to parsed standard headers. */
  for (p = first; p; p = p->next) {
    h = p->elts;
    for (i = p == first ? first_index : 0; i < p->nelts; i++) {
      if (!STARTS(h[i].key, "MoeNet-") ||
          (ok && STARTS(h[i].key, GUEST) && &h[i] != ip))
        continue;
      ngx_uint_t end = i + 1;
      while (end < p->nelts && STARTS(h[end].key, "MoeNet-") &&
             (!ok || !STARTS(h[end].key, GUEST) || &h[end] == ip))
        end++;
      if (end == p->nelts) {
        p->nelts = i;
        /* Parsed header pointers can still reference the removed entries. */
        if (l->last == p)
          l->nalloc = i;
        break;
      }
      q = ngx_palloc(r->pool, sizeof(*q));
      if (!q)
        return 500;
      q->elts = h + end;
      q->nelts = p->nelts - end;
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
  if (ok) {
    ngx_http_set_ctx(r, &ngx_http_moenet_module, ngx_http_moenet_module);
    r->variables[c->auth_index] = ngx_http_variable_true_value;
  }
  if (ok && ip && ip->value.len)
    return address(r, ip->value, MOENET, 0);
  return resolve_peer(r, c, ok);
}
static ngx_int_t init(ngx_conf_t *cf) {
  config_t *c = ngx_http_conf_get_module_main_conf(cf, ngx_http_moenet_module);
  ngx_http_core_main_conf_t *m =
      ngx_http_conf_get_module_main_conf(cf, ngx_http_core_module);
  ngx_http_handler_pt *h;
  ngx_uint_t i;
  ngx_uint_t phases[] = {NGX_HTTP_POST_READ_PHASE, NGX_HTTP_PREACCESS_PHASE,
                         NGX_HTTP_SERVER_REWRITE_PHASE, NGX_HTTP_REWRITE_PHASE};
  if ((c->real_ip == 1 && c->enabled != 1) ||
      (c->real_ip != 1 && (c->reject_xff == 1 || c->x_real_ip == 1 || c->trusted[0] ||
       c->trusted[1] || c->allow[0] || c->allow[1]))) {
    ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                       "MoeNet proxy settings require moenet on and moenet_real_ip on");
    return NGX_ERROR;
  }
  if (c->enabled != 1)
    return NGX_OK;
  c->source_index = ngx_http_get_variable_index(cf, &variable_names[0]);
  c->auth_index = ngx_http_get_variable_index(cf, &variable_names[1]);
  if (c->source_index < 0 || c->auth_index < 0)
    return NGX_ERROR;
  if (c->keys == NGX_CONF_UNSET_PTR)
    goto bad;
  for (i = 0; i < c->keys->nelts; i++)
    if (!((ngx_str_t *)c->keys->elts)[i].len)
      goto bad;
  for (i = 0; i < 4; i++)
    c->identity_vars[i]->get_handler = identity;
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
