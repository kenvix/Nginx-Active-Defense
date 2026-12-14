#include <ngx_config.h>

#include "table.h"
#include <ngx_core.h>
#include <ngx_http.h>
#include <sys/random.h>
typedef struct {
  ngx_uint_t level;
  ngx_array_t *trusted, *exclude, *direct;
  ngx_flag_t headers;
  time_t duration;
  ngx_str_t path;
  ngx_http_complex_value_t *proxy, *client;
  ngx_flag_t late;
  ngx_uint_t profile;
  ngx_str_t bait;
} cfg;
extern ngx_module_t ngx_http_honeypot_module;
static table *db;
static ngx_http_output_header_filter_pt next_header;
static ngx_conf_enum_t modes[] = {
    {ngx_string("off"), 0},      {ngx_string("observe"), 1},
    {ngx_string("standard"), 2}, {ngx_string("strong"), 3},
    {ngx_string("strict"), 4},   {ngx_string("extreme"), 5},
    {ngx_string("0"), 0},        {ngx_string("1"), 1},
    {ngx_string("2"), 2},        {ngx_string("3"), 3},
    {ngx_string("4"), 4},        {ngx_string("5"), 5},
    {ngx_null_string, 0}};
static ngx_conf_enum_t profiles[] = {
    {ngx_string("thinkphp"), 0}, {ngx_string("php"), 1},
    {ngx_string("laravel"), 2},  {ngx_string("wordpress"), 3},
    {ngx_string("none"), 4},     {ngx_null_string, 0}};
static char *trust(ngx_conf_t *cf, ngx_command_t *cmd, void *data) {
  cfg *c = data;
  ngx_str_t *v = cf->args->elts;
  ngx_cidr_t *a;
  if (!c->trusted)
    c->trusted = ngx_array_create(cf->pool, 4, sizeof(ngx_cidr_t));
  if (!c->trusted || (a = ngx_array_push(c->trusted)) == NULL)
    return NGX_CONF_ERROR;
  return ngx_ptocidr(v + 1, a) == NGX_ERROR ? "invalid CIDR" : NGX_CONF_OK;
}
#define OPT(n, h, m, p)                                                        \
  {                                                                            \
    ngx_string("honeypot" n),                                                  \
        NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_CONF_TAKE1, h,            \
        NGX_HTTP_SRV_CONF_OFFSET, offsetof(cfg, m), p                          \
  }
static ngx_command_t commands[] = {
    OPT("", ngx_conf_set_enum_slot, level, modes),
    OPT("_profile", ngx_conf_set_enum_slot, profile, profiles),
    OPT("_proxy", ngx_http_set_complex_value_slot, proxy, NULL),
    OPT("_client_ip", ngx_http_set_complex_value_slot, client, NULL),
    {ngx_string("honeypot_after_rewrite"),
     NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_CONF_FLAG,
     ngx_conf_set_flag_slot, NGX_HTTP_SRV_CONF_OFFSET, offsetof(cfg, late),
     NULL},
    OPT("_trusted_proxy", trust, trusted, NULL),
    OPT("_exclude", ngx_conf_set_str_array_slot, exclude, NULL),
    OPT("_direct", ngx_conf_set_str_array_slot, direct, NULL),
    OPT("_ban_duration", ngx_conf_set_sec_slot, duration, NULL),
    {ngx_string("honeypot_headers"),
     NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_CONF_FLAG,
     ngx_conf_set_flag_slot, NGX_HTTP_SRV_CONF_OFFSET, offsetof(cfg, headers),
     NULL},
    {ngx_string("honeypot_table"), NGX_HTTP_MAIN_CONF | NGX_CONF_TAKE1,
     ngx_conf_set_str_slot, NGX_HTTP_MAIN_CONF_OFFSET, offsetof(cfg, path),
     NULL},
    ngx_null_command};
static void *create(ngx_conf_t *cf) {
  cfg *c = ngx_pcalloc(cf->pool, sizeof(cfg));
  if (c) {
    c->profile = NGX_CONF_UNSET_UINT;
    c->proxy = NGX_CONF_UNSET_PTR;
    c->client = NGX_CONF_UNSET_PTR;
    c->late = NGX_CONF_UNSET;
    c->level = NGX_CONF_UNSET_UINT;
    c->headers = NGX_CONF_UNSET;
    c->duration = NGX_CONF_UNSET;
    c->exclude = NGX_CONF_UNSET_PTR;
    c->direct = NGX_CONF_UNSET_PTR;
  }
  return c;
}
static char *merge(ngx_conf_t *cf, void *parent, void *child) {
  cfg *p = parent, *c = child;
  u_char nonce[16];
  ngx_conf_merge_uint_value(c->profile, p->profile, 0);
  if (getrandom(nonce, sizeof(nonce), 0) != (ssize_t)sizeof(nonce))
    return NGX_CONF_ERROR;
  c->bait.data = ngx_pnalloc(cf->pool, 33);
  if (!c->bait.data)
    return NGX_CONF_ERROR;
  *c->bait.data = '/';
  ngx_hex_dump(c->bait.data + 1, nonce, 16);
  c->bait.len = 33;
  ngx_conf_merge_uint_value(c->level, p->level, 0);
  ngx_conf_merge_value(c->headers, p->headers, 1);
  ngx_conf_merge_sec_value(c->duration, p->duration, 0);
  ngx_conf_merge_ptr_value(c->direct, p->direct, NULL);
  ngx_conf_merge_ptr_value(c->exclude, p->exclude, NULL);
  ngx_conf_merge_ptr_value(c->proxy, p->proxy, NULL);
  ngx_conf_merge_ptr_value(c->client, p->client, NULL);
  ngx_conf_merge_value(c->late, p->late, 0);
  if (!c->trusted)
    c->trusted = p->trusted;
  return NGX_CONF_OK;
}
static ip address(struct sockaddr *sa) {
  ip k = {0, 0};
  u_char *b = (u_char *)&k;
  if (sa->sa_family == AF_INET) {
    b[10] = b[11] = 255;
    ngx_memcpy(b + 12, &((struct sockaddr_in *)sa)->sin_addr, 4);
  } else if (sa->sa_family == AF_INET6)
    ngx_memcpy(b, &((struct sockaddr_in6 *)sa)->sin6_addr, 16);
  return k;
}
#define CONF(r) ngx_http_get_module_srv_conf(r, ngx_http_honeypot_module)
typedef struct {
  ip peer;
  ngx_str_t uri, args;
  int trusted;
} origin;
static ngx_int_t capture(ngx_http_request_t *r) {
  cfg *c = CONF(r);
  struct sockaddr *sa = r->connection->sockaddr;
  origin *peer;
  if (c->trusted || c->proxy || c->client || c->late) {
    peer = ngx_palloc(r->pool, sizeof(origin));
    if (!peer)
      return NGX_ERROR;
    peer->trusted = c->trusted && ngx_cidr_match(sa, c->trusted) == NGX_OK;
    peer->uri = r->uri;
    peer->args = r->args;
    peer->peer = address(sa);
    ngx_http_set_ctx(r, peer, ngx_http_honeypot_module);
  } else {
    ngx_http_set_ctx(r, sa, ngx_http_honeypot_module);
  }
  return NGX_DECLINED;
}
static int match(ngx_array_t *a, ngx_str_t u, int prefix) {
  ngx_str_t *v;
  if (!a)
    return 0;
  v = a->elts;
  for (ngx_uint_t j = 0; j < a->nelts; j++)
    if ((prefix ? u.len >= v[j].len : u.len == v[j].len) &&
        !ngx_memcmp(u.data, v[j].data, v[j].len))
      return 1;
  return 0;
}
static int has(ngx_str_t s, const char *word) {
  size_t n = ngx_strlen(word);
  return s.len >= n && ngx_strlcasestrn(s.data, s.data + s.len, (u_char *)word,
                                        n - 1) != NULL;
}
static int detect(cfg *c, ngx_str_t u, ngx_str_t args) {
  static const char *sensitive[] = {"/.env",
                                    "/.env.local",
                                    "/.env.production",
                                    "/.git/config",
                                    "/.git/HEAD",
                                    "/.svn/entries",
                                    "/.aws/credentials",
                                    "/dump.sql",
                                    "/backup.zip",
                                    "/wp-config.php.bak",
                                    "/.docker/config.json",
                                    "/.idea/workspace.xml",
                                    NULL};
  static const char *extra[] = {"/wp-login.php",
                                "/xmlrpc.php",
                                "/phpmyadmin/",
                                "/phpinfo.php",
                                "/actuator/env",
                                "/server-status",
                                "/adminer.php",
                                "/debug/pprof/",
                                "/web.config",
                                "/manager/html",
                                "/jenkins/",
                                "/swagger-ui/",
                                NULL};
  ngx_uint_t l = c->level == 1 ? 5 : c->level;
  if (match(c->exclude, u, 1))
    return 0;
  if (match(c->direct, u, 0))
    return 1;
  if (u.len == c->bait.len && !ngx_memcmp(u.data, c->bait.data, u.len))
    return 6;
  if (l == 2 && u.len == 5 && !ngx_memcmp(u.data, "/.env", 5))
    return -1;
  if (l >= 5)
    for (size_t j = 0; j + 4 <= u.len; j++)
      if (u.data[j] == '.' && (j + 4 == u.len || u.data[j + 4] == '/') &&
          !ngx_strncasecmp(u.data + j, (u_char *)".php", 4))
        return 2;
  if (l >= 3)
    for (int i = 0; sensitive[i]; i++)
      if (u.len == ngx_strlen(sensitive[i]) &&
          !ngx_memcmp(u.data, sensitive[i], u.len))
        return 3;
  if (l >= 4)
    for (int i = 0; extra[i]; i++)
      if (u.len == ngx_strlen(extra[i]) && !ngx_memcmp(u.data, extra[i], u.len))
        return 4;
  if (args.len > 8192)
    args.len = 8192;
  if (has(args, "think") && has(args, "invokefunction") &&
      has(args, "call_user_func"))
    return 5;
  return 0;
}
static ngx_int_t reject(ngx_http_request_t *r, int proxy) {
  ngx_table_elt_t *h;
  if (!proxy)
    return NGX_HTTP_CLOSE;
  h = ngx_list_push(&r->headers_out.headers);
  if (!h)
    return NGX_ERROR;
  ngx_memzero(h, sizeof(*h));
  h->hash = 1;
  ngx_str_set(&h->key, "Cache-Control");
  ngx_str_set(&h->value, "no-store, private, max-age=0");
  r->headers_out.status = 403;
  r->headers_out.content_length_n = 0;
  r->header_only = 1;
  ngx_http_finalize_request(r, ngx_http_send_header(r));
  return NGX_DONE;
}
static ngx_int_t decoy(ngx_http_request_t *r, cfg *c) {
  ngx_buf_t *b = ngx_create_temp_buf(r->pool, 96);
  ngx_chain_t out;
  ngx_table_elt_t *h;
  ngx_int_t rc;
  if (!b)
    return NGX_ERROR;
  b->last = ngx_cpymem(b->pos, "APP_ENV=production",
                       sizeof("APP_ENV=production") - 1);
  b->last = ngx_sprintf(b->last, "%cAPP_STATUS_PATH=%V%c", 10, &c->bait, 10);
  b->last_buf = 1;
  h = ngx_list_push(&r->headers_out.headers);
  if (!h)
    return NGX_ERROR;
  ngx_memzero(h, sizeof(*h));
  h->hash = 1;
  ngx_str_set(&h->key, "Cache-Control");
  ngx_str_set(&h->value, "no-store");
  ngx_str_set(&r->headers_out.content_type, "text/plain");
  r->headers_out.status = NGX_HTTP_OK;
  r->headers_out.content_length_n = b->last - b->pos;
  rc = ngx_http_send_header(r);
  if (rc == NGX_OK && !r->header_only) {
    out.buf = b;
    out.next = NULL;
    rc = ngx_http_output_filter(r, &out);
  }
  ngx_http_finalize_request(r, rc);
  return NGX_DONE;
}
static ngx_int_t inspect(ngx_http_request_t *r, int late) {
  cfg *c = CONF(r);
  origin *src = ngx_http_get_module_ctx(r, ngx_http_honeypot_module);
  struct sockaddr *sa = r->connection->sockaddr;
  ip k = address(sa);
  unsigned now = ngx_time(), f;
  int rule, proxy = 0;
  ngx_str_t v;
  ngx_addr_t parsed;
  if (c->late != late || !db || r != r->main || r->internal || !(k.a | k.b))
    return NGX_DECLINED;
  if (!src)
    return NGX_DECLINED;
  if (!(c->proxy || c->client || c->trusted || late)) {
    proxy = (void *)src != (void *)sa;
    src = NULL;
  } else
    proxy = src->trusted || src->peer.a != k.a || src->peer.b != k.b;
  if (c->proxy) {
    if (ngx_http_complex_value(r, c->proxy, &v) != NGX_OK)
      return NGX_DECLINED;
    if ((v.len == 1 && v.data[0] == '1') ||
        (v.len == 2 && !ngx_strncasecmp(v.data, (u_char *)"on", 2)) ||
        (v.len == 4 && !ngx_strncasecmp(v.data, (u_char *)"true", 4)))
      proxy = 1;
    else if ((v.len == 1 && v.data[0] == '0') ||
             (v.len == 3 && !ngx_strncasecmp(v.data, (u_char *)"off", 3)) ||
             (v.len == 5 && !ngx_strncasecmp(v.data, (u_char *)"false", 5)))
      proxy = 0;
    else if (v.len != 4 || ngx_strncasecmp(v.data, (u_char *)"auto", 4))
      return NGX_DECLINED;
  }
  if (proxy) {
    if (c->trusted && !src->trusted)
      return NGX_DECLINED;
    if (c->client) {
      if (ngx_http_complex_value(r, c->client, &v) != NGX_OK || !v.len ||
          v.len > 45 ||
          ngx_parse_addr(r->pool, &parsed, v.data, v.len) != NGX_OK)
        return NGX_DECLINED;
      k = address(parsed.sockaddr);
      sa = parsed.sockaddr;
    }
    if (!(k.a | k.b) || (src && k.a == src->peer.a && k.b == src->peer.b) ||
        (c->trusted && ngx_cidr_match(sa, c->trusted) == NGX_OK))
      return NGX_DECLINED;
  } else {
    if ((src && (src->trusted || src->peer.a != k.a || src->peer.b != k.b)) ||
        r->connection->proxy_protocol)
      return NGX_DECLINED;
    if (src)
      k = src->peer;
  }
  f = lookup(db, k, now, 1);
  if (f == UINT32_MAX || f == WHITE)
    return NGX_DECLINED;
  if (f)
    return reject(r, proxy);
  if (!c->level)
    return NGX_DECLINED;
  rule = detect(c, src ? src->uri : r->uri, src ? src->args : r->args);
  if (!rule)
    return NGX_DECLINED;
  if (rule == -1)
    return decoy(r, c);
  ngx_log_error(NGX_LOG_NOTICE, r->connection->log, 0,
                "honeypot level=%ui rule=%d", c->level, rule);
  if (c->level == 1)
    return NGX_DECLINED;
  change(db, k, AUTO | (proxy ? 0 : HOST), c->duration ? now + c->duration : 0,
         now);
  return reject(r, proxy);
}
static ngx_int_t early(ngx_http_request_t *r) { return inspect(r, 0); }
static ngx_int_t late_check(ngx_http_request_t *r) { return inspect(r, 1); }
static ngx_int_t protocol(ngx_http_request_t *r) {
  cfg *c = CONF(r);
  ngx_buf_t *b;
  u_char *end;
  ip k;
  unsigned now = ngx_time();
  if (!db || c->level < 2 || r != r->main || c->proxy || c->client ||
      c->trusted || r->connection->proxy_protocol || r->request_line.len ||
      r->internal || r->err_status != 400 || !r->request_start ||
      !(b = r->header_in))
    return NGX_OK;
  if (r->request_start < b->start || r->request_start >= b->last)
    return NGX_OK;
  end = ngx_strlchr(r->request_start, b->last, ' ');
  if (!end || end == r->request_start || end - r->request_start > 32)
    return NGX_OK;
  for (u_char *s = r->request_start; s < end; s++) {
    if (*s >= 0x21 && *s <= 0x7e && ngx_strchr("()<>@,;:[]{}=", *s)) {
      k = address(r->connection->sockaddr);
      if (k.a | k.b)
        change(db, k, AUTO | PROTO, c->duration ? now + c->duration : 0, now);
      break;
    }
  }
  return NGX_OK;
}
static ngx_int_t filter(ngx_http_request_t *r) {
  cfg *c = CONF(r);
  ngx_table_elt_t *h;
  static ngx_str_t powered[] = {
      ngx_string("PHP/5.6.40 ThinkPHP/5.0"), ngx_string("PHP/5.6.40"),
      ngx_string("PHP/7.4 Laravel"), ngx_string("PHP/7.4 WordPress")};
  if (c->level >= 2 && c->headers && c->profile < 4 && r == r->main) {
    ngx_list_part_t *part = &r->headers_out.headers.part;
    while (part) {
      h = part->elts;
      for (ngx_uint_t i = 0; i < part->nelts; i++)
        if (h[i].key.len == 12 &&
            !ngx_strncasecmp(h[i].key.data, (u_char *)"X-Powered-By", 12))
          h[i].hash = 0;
      part = part->next;
    }
    h = ngx_list_push(&r->headers_out.headers);
    if (!h)
      return NGX_ERROR;
    ngx_memzero(h, sizeof(*h));
    h->hash = 1;
    ngx_str_set(&h->key, "X-Powered-By");
    h->value = powered[c->profile];
  }
  return next_header(r);
}
static ngx_int_t init(ngx_conf_t *cf) {
  ngx_http_core_main_conf_t *m =
      ngx_http_conf_get_module_main_conf(cf, ngx_http_core_module);
  ngx_http_handler_pt *h;
  h = ngx_array_push(&m->phases[NGX_HTTP_POST_READ_PHASE].handlers);
  if (!h)
    return NGX_ERROR;
  *h = capture;
  h = ngx_array_push(&m->phases[NGX_HTTP_SERVER_REWRITE_PHASE].handlers);
  if (!h)
    return NGX_ERROR;
  *h = early;
  h = ngx_array_push(&m->phases[NGX_HTTP_PREACCESS_PHASE].handlers);
  if (!h)
    return NGX_ERROR;
  *h = late_check;
  h = ngx_array_push(&m->phases[NGX_HTTP_LOG_PHASE].handlers);
  if (!h)
    return NGX_ERROR;
  *h = protocol;
  next_header = ngx_http_top_header_filter;
  ngx_http_top_header_filter = filter;
  return NGX_OK;
}
static ngx_int_t worker(ngx_cycle_t *cycle) {
  cfg *c = ngx_http_cycle_get_module_main_conf(cycle, ngx_http_honeypot_module);
  if (!c)
    return NGX_OK;
  db = attach_table(c->path.data ? (char *)c->path.data : "/run/honeypot/table",
                    0);
  if (!db)
    ngx_log_error(NGX_LOG_ALERT, cycle->log, ngx_errno,
                  "honeypot shared table unavailable");
  return NGX_OK;
}
static ngx_http_module_t context = {NULL,   init,  create, NULL,
                                    create, merge, NULL,   NULL};
ngx_module_t ngx_http_honeypot_module = {
    NGX_MODULE_V1, &context, commands, NGX_HTTP_MODULE,
    NULL,          NULL,     worker,   NULL,
    NULL,          NULL,     NULL,     NGX_MODULE_V1_PADDING};
