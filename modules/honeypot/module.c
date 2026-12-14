#include <ngx_config.h>

#include "table.h"
#include <ngx_core.h>
#include <ngx_http.h>
#include <stdint.h>
#include <sys/random.h>
#include <zlib.h>

#define HP_DEFENSE_UNIT ((size_t) 1 << 20)
#define HP_DEFENSE_GROUP 256
#define HP_DEFENSE_MIN HP_DEFENSE_UNIT
#define HP_DEFENSE_MAX ((size_t) 64 << 30)
#define HP_DEFENSE_DEFAULT ((size_t) 4 << 30)

typedef struct {
  size_t units;
  size_t total;
  u_char *ending;
  size_t ending_len;
} hp_defense_payload;
typedef struct {
  ngx_uint_t level;
  ngx_uint_t robots;
  ngx_str_t robots_source, robots_text;
  ngx_array_t *trusted, *exclude, *direct;
  ngx_flag_t headers;
  time_t duration;
  ngx_str_t path;
  ngx_http_complex_value_t *proxy, *client;
  ngx_flag_t late;
  ngx_uint_t profile;
  ngx_str_t bait;
  ngx_uint_t response;
  size_t defense_size;
  hp_defense_payload *defense;
} cfg;
extern ngx_module_t ngx_http_honeypot_module;
static table *db;
static ngx_http_output_header_filter_pt next_header;
static u_char hp_defense_header[10];
static u_char *hp_defense_unit, *hp_defense_group, *hp_defense_final;
static size_t hp_defense_unit_len, hp_defense_group_len, hp_defense_final_len;
static uLong hp_defense_unit_crc;
#define HP_H3_FILTERS 10
static const char *hp_h3_filter_names[HP_H3_FILTERS] = {
    "ngx_http_gzip_filter_module",    "ngx_http_gunzip_filter_module",
    "ngx_http_charset_filter_module", "ngx_http_ssi_filter_module",
    "ngx_http_sub_filter_module",     "ngx_http_addition_filter_module",
    "ngx_http_xslt_filter_module",    "ngx_http_image_filter_module",
    "ngx_http_slice_filter_module",   "ngx_http_range_body_filter_module"};
static ngx_int_t hp_h3_filter_ctx[HP_H3_FILTERS];
static ngx_conf_enum_t modes[] = {
    {ngx_string("off"), 0},      {ngx_string("observe"), 1},
    {ngx_string("standard"), 2}, {ngx_string("strong"), 3},
    {ngx_string("strict"), 4},   {ngx_string("extreme"), 5},
    {ngx_string("0"), 0},        {ngx_string("1"), 1},
    {ngx_string("2"), 2},        {ngx_string("3"), 3},
    {ngx_string("4"), 4},        {ngx_string("5"), 5},
    {ngx_null_string, 0}};
static ngx_conf_enum_t robots_modes[] = {
    {ngx_string("off"), 0}, {ngx_string("bait"), 1},
    {ngx_string("disallow"), 2}, {ngx_string("both"), 3},
    {ngx_null_string, 0}};
static ngx_conf_enum_t profiles[] = {
    {ngx_string("thinkphp"), 0}, {ngx_string("php"), 1},
    {ngx_string("laravel"), 2},  {ngx_string("wordpress"), 3},
    {ngx_string("none"), 4},     {ngx_null_string, 0}};
static ngx_conf_enum_t responses[] = {
    {ngx_string("default"), 0}, {ngx_string("active_defense"), 1},
    {ngx_null_string, 0}};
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
static char *defense_size(ngx_conf_t *cf, ngx_command_t *cmd, void *data) {
  cfg *c = data;
  ngx_str_t *v = cf->args->elts, s = v[1];
  size_t scale = 1, n;
  ssize_t k;
  if (c->defense_size != NGX_CONF_UNSET_SIZE)
    return "is duplicate";
  /* ngx_parse_size() has no gigabyte suffix; strip our own and scale after. */
  if (s.len) {
    switch (s.data[s.len - 1]) {
    case 'k':
    case 'K':
      scale = 1024;
      break;
    case 'm':
    case 'M':
      scale = 1024 * 1024;
      break;
    case 'g':
    case 'G':
      scale = (size_t)1024 * 1024 * 1024;
      break;
    }
    if (scale != 1)
      s.len--;
  }
  k = ngx_parse_size(&s);
  if (k == NGX_ERROR || (size_t)k > HP_DEFENSE_MAX / scale)
    return "invalid active defense size, expected a multiple of 1m between "
           "1m and 64g, with an optional k, m or g suffix";
  n = (size_t)k * scale;
  if (n < HP_DEFENSE_MIN || n % HP_DEFENSE_UNIT)
    return "invalid active defense size, expected a multiple of 1m between "
           "1m and 64g, with an optional k, m or g suffix";
  c->defense_size = n;
  return NGX_CONF_OK;
}
#define OPT(n, h, m, p)                                                        \
  {                                                                            \
    ngx_string("honeypot" n),                                                  \
        NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_CONF_TAKE1, h,            \
        NGX_HTTP_SRV_CONF_OFFSET, offsetof(cfg, m), p                          \
  }
static ngx_command_t commands[] = {
    OPT("", ngx_conf_set_enum_slot, level, modes),
    OPT("_robots", ngx_conf_set_enum_slot, robots, robots_modes),
    OPT("_robots_source", ngx_conf_set_str_slot, robots_source, NULL),
    OPT("_response", ngx_conf_set_enum_slot, response, responses),
    {ngx_string("honeypot_active_defense_size"),
     NGX_HTTP_MAIN_CONF | NGX_CONF_TAKE1, defense_size,
     NGX_HTTP_MAIN_CONF_OFFSET, offsetof(cfg, defense_size), NULL},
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
    c->robots = NGX_CONF_UNSET_UINT;
    c->headers = NGX_CONF_UNSET;
    c->duration = NGX_CONF_UNSET;
    c->exclude = NGX_CONF_UNSET_PTR;
    c->direct = NGX_CONF_UNSET_PTR;
    c->response = NGX_CONF_UNSET_UINT;
    c->defense_size = NGX_CONF_UNSET_SIZE;
  }
  return c;
}
static int match(ngx_array_t *a, ngx_str_t u, int prefix);
static ngx_str_t robots_paths[] = {
    ngx_string("/.git"), ngx_string("/.htaccess"), ngx_string("/phpinfo.php"),
    ngx_string("/php.ini"), ngx_string("/wp-config.php.bak"),
    ngx_string("/.svn/entries"), ngx_string("/.hg/requires"),
    ngx_string("/.env.local"), ngx_string("/.env.production"),
    ngx_string("/.aws/credentials"), ngx_string("/.docker/config.json"),
    ngx_string("/.idea/workspace.xml"), ngx_string("/backup.sql"),
    ngx_string("/dump.sql"), ngx_string("/backup.zip"),
    ngx_string("/config.php.bak"), ngx_string("/.htpasswd"),
    ngx_string("/docker-compose.yml"), ngx_null_string};
static char *prepare_robots(ngx_conf_t *cf, cfg *c) {
  static const char group[] = "User-agent: *\n";
  static const char prefix[] = "Disallow: ";
  ngx_str_t *path;
  static const char all[] = "Disallow: /\n";
  size_t capacity = sizeof(group) + sizeof(all);
  ngx_file_info_t info;
  ngx_file_t file;
  size_t n = 0;
  u_char *p;
  ngx_memzero(&file, sizeof(file));
  file.fd = NGX_INVALID_FILE;
  if (c->robots == 1 && c->robots_source.len) {
    file.name = c->robots_source;
    file.log = cf->log;
    if (file.name.data[0] != '/')
      return "honeypot_robots_source requires an absolute path";
    file.fd = ngx_open_file(file.name.data, NGX_FILE_RDONLY | NGX_FILE_NONBLOCK,
                            NGX_FILE_OPEN, 0);
    if (file.fd == NGX_INVALID_FILE ||
        ngx_fd_info(file.fd, &info) == NGX_FILE_ERROR || !ngx_is_file(&info) ||
        ngx_file_size(&info) < 0 || ngx_file_size(&info) > 499 * 1024)
      goto failed;
    n = (size_t)ngx_file_size(&info);
  }
  for (path = robots_paths; path->len; path++)
    capacity += sizeof(prefix) + path->len;
  if (n + capacity > 500 * 1024)
    goto failed;
  p = ngx_pnalloc(cf->pool, n + capacity);
  if (!p)
    goto failed;
  c->robots_text.data = p;
  if (n) {
    if (ngx_read_file(&file, p, n, 0) != (ssize_t)n)
      goto failed;
    p += n;
    *p++ = '\n';
    *p++ = '\n';
  }
  if (file.fd != NGX_INVALID_FILE)
    ngx_close_file(file.fd);
  p = ngx_cpymem(p, group, sizeof(group) - 1);
  if (c->robots & 2)
    p = ngx_cpymem(p, all, sizeof(all) - 1);
  if (c->robots & 1) {
    for (path = robots_paths; path->len; path++) {
      if (match(c->exclude, *path, 1))
        continue;
      p = ngx_cpymem(p, prefix, sizeof(prefix) - 1);
      p = ngx_cpymem(p, path->data, path->len);
      *p++ = '\n';
    }
  }
  c->robots_text.len = p - c->robots_text.data;
  return NGX_CONF_OK;
failed:
  if (file.fd != NGX_INVALID_FILE)
    ngx_close_file(file.fd);
  ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                     "cannot prepare robots.txt from \"%V\"", &file.name);
  return NGX_CONF_ERROR;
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
  ngx_conf_merge_uint_value(c->response, p->response, 0);
  ngx_conf_merge_uint_value(c->robots, p->robots, 0);
  ngx_conf_merge_str_value(c->robots_source, p->robots_source, "");
  if (c->robots_source.len == 3 &&
      !ngx_strncmp(c->robots_source.data, "off", 3))
    c->robots_source.len = 0;
  if (!c->trusted)
    c->trusted = p->trusted;
  return c->robots ? prepare_robots(cf, c) : NGX_CONF_OK;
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
  if ((c->robots & 1) && u.len >= 5) {
    for (ngx_str_t *path = robots_paths; path->len; path++)
      if ((u.len == path->len ||
           (path == robots_paths && u.len > path->len && u.data[path->len] == '/')) &&
          !ngx_memcmp(u.data, path->data, path->len))
        return 7;
  }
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
static ngx_int_t defense_template(ngx_conf_t *cf) {
  z_stream zs;
  u_char *out, *zero;
  size_t cap = HP_DEFENSE_UNIT + 65536, used = 0, left = HP_DEFENSE_UNIT;
  size_t finish;
  uLong crc;
  int rc, opened = 0;
  out = ngx_alloc(cap, cf->log);
  zero = ngx_alloc(65536, cf->log);
  if (!out || !zero)
    goto fail;
  ngx_memzero(zero, 65536);
  ngx_memzero(&zs, sizeof(zs));
  if (deflateInit2(&zs, Z_BEST_COMPRESSION, Z_DEFLATED, 15 + 16, 8,
                   Z_DEFAULT_STRATEGY) != Z_OK)
    goto fail;
  opened = 1;
  crc = crc32(0L, Z_NULL, 0);
  while (left) {
    size_t n = left > 65536 ? 65536 : left;
    zs.next_in = zero;
    zs.avail_in = (uInt)n;
    left -= n;
    while (zs.avail_in) {
      zs.next_out = out + used;
      zs.avail_out = (uInt)(cap - used);
      rc = deflate(&zs, Z_NO_FLUSH);
      used = cap - zs.avail_out;
      if (rc != Z_OK || cap - used <= 65536)
        goto fail;
    }
    crc = crc32(crc, zero, (uInt)n);
  }
  do {
    zs.next_out = out + used;
    zs.avail_out = (uInt)(cap - used);
    rc = deflate(&zs, Z_SYNC_FLUSH);
    used = cap - zs.avail_out;
    if (rc != Z_OK || cap - used <= 65536)
      goto fail;
  } while (zs.avail_out == 0);
  if (used <= 10 || out[0] != 0x1f || out[1] != 0x8b)
    goto fail;
  ngx_memcpy(hp_defense_header, out, 10);
  hp_defense_unit_len = used - 10;
  hp_defense_unit = ngx_pnalloc(cf->pool, hp_defense_unit_len);
  if (!hp_defense_unit)
    goto fail;
  ngx_memcpy(hp_defense_unit, out + 10, hp_defense_unit_len);
  finish = used;
  for (;;) {
    zs.next_out = out + used;
    zs.avail_out = (uInt)(cap - used);
    rc = deflate(&zs, Z_FINISH);
    used = cap - zs.avail_out;
    if (rc == Z_STREAM_END)
      break;
    if (rc != Z_OK || zs.avail_out == 0)
      goto fail;
  }
  if (used - finish <= 8)
    goto fail;
  hp_defense_final_len = used - finish - 8;
  hp_defense_final = ngx_pnalloc(cf->pool, hp_defense_final_len);
  if (!hp_defense_final)
    goto fail;
  ngx_memcpy(hp_defense_final, out + finish, hp_defense_final_len);
  hp_defense_unit_crc = crc;
  if (hp_defense_unit_len > (size_t)-1 / HP_DEFENSE_GROUP)
    goto fail;
  hp_defense_group_len = hp_defense_unit_len * HP_DEFENSE_GROUP;
  hp_defense_group = ngx_pnalloc(cf->pool, hp_defense_group_len);
  if (!hp_defense_group)
    goto fail;
  for (ngx_uint_t i = 0; i < HP_DEFENSE_GROUP; i++)
    ngx_memcpy(hp_defense_group + i * hp_defense_unit_len, hp_defense_unit,
               hp_defense_unit_len);
  deflateEnd(&zs);
  ngx_free(out);
  ngx_free(zero);
  return NGX_OK;
fail:
  if (opened)
    deflateEnd(&zs);
  if (out)
    ngx_free(out);
  if (zero)
    ngx_free(zero);
  ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                     "honeypot active defense template failed");
  return NGX_ERROR;
}
static uLong defense_crc(size_t units) {
  uLong crc = crc32(0L, Z_NULL, 0), block_crc = hp_defense_unit_crc;
  size_t block_units = 1;
  while (units) {
    if (units & 1)
      crc = crc32_combine(crc, block_crc,
                          (z_off_t)(block_units * HP_DEFENSE_UNIT));
    units >>= 1;
    if (units) {
      block_crc = crc32_combine(
          block_crc, block_crc, (z_off_t)(block_units * HP_DEFENSE_UNIT));
      block_units <<= 1;
    }
  }
  return crc;
}
static hp_defense_payload *defense_build(ngx_conf_t *cf, size_t size) {
  hp_defense_payload *p;
  size_t units = size / HP_DEFENSE_UNIT, total;
  u_char *q;
  uLong crc;
  uint32_t isize;
  if (!units || !hp_defense_unit || !hp_defense_group || !hp_defense_final ||
      hp_defense_unit_len > ((size_t)-1 - 18 - hp_defense_final_len) / units)
    return NULL;
  total = 10 + units * hp_defense_unit_len + hp_defense_final_len + 8;
  p = ngx_pcalloc(cf->pool, sizeof(hp_defense_payload));
  if (!p)
    return NULL;
  p->ending_len = hp_defense_final_len + 8;
  p->ending = ngx_pnalloc(cf->pool, p->ending_len);
  if (!p->ending)
    return NULL;
  p->units = units;
  p->total = total;
  ngx_memcpy(p->ending, hp_defense_final, hp_defense_final_len);
  q = p->ending + hp_defense_final_len;
  crc = defense_crc(units);
  isize = (uint32_t)(units * HP_DEFENSE_UNIT);
  q[0] = (u_char)(crc & 0xff);
  q[1] = (u_char)((crc >> 8) & 0xff);
  q[2] = (u_char)((crc >> 16) & 0xff);
  q[3] = (u_char)((crc >> 24) & 0xff);
  q[4] = (u_char)(isize & 0xff);
  q[5] = (u_char)((isize >> 8) & 0xff);
  q[6] = (u_char)((isize >> 16) & 0xff);
  q[7] = (u_char)((isize >> 24) & 0xff);
  return p;
}
static ngx_int_t defense_prepare(ngx_conf_t *cf,
                                 ngx_http_core_main_conf_t *m, cfg *mc) {
  ngx_http_core_srv_conf_t **cscfp = m->servers.elts;
  ngx_http_conf_ctx_t *ctx;
  cfg *c;
  ngx_uint_t need = 0;
  /* One shared payload per http{}; build it only if a server uses it. */
  for (ngx_uint_t i = 0; i < m->servers.nelts; i++) {
    ctx = cscfp[i]->ctx;
    c = ctx->srv_conf[ngx_http_honeypot_module.ctx_index];
    if (c && c->response == 1) {
      need = 1;
      break;
    }
  }
  if (mc->defense_size == NGX_CONF_UNSET_SIZE)
    mc->defense_size = HP_DEFENSE_DEFAULT;
  if (!need)
    return NGX_OK;
  if (defense_template(cf) != NGX_OK)
    return NGX_ERROR;
  mc->defense = defense_build(cf, mc->defense_size);
  if (!mc->defense)
    return NGX_ERROR;
  return NGX_OK;
}
static ngx_int_t defense_buf(ngx_http_request_t *r, ngx_chain_t **head,
                             ngx_chain_t **last, u_char *data, size_t len,
                             ngx_uint_t final) {
  ngx_chain_t *cl = ngx_alloc_chain_link(r->pool);
  ngx_buf_t *b;
  if (!cl)
    return NGX_ERROR;
  b = ngx_calloc_buf(r->pool);
  if (!b)
    return NGX_ERROR;
  b->pos = data;
  b->last = data + len;
  b->memory = 1;
  if (final) {
    b->last_buf = 1;
    b->last_in_chain = 1;
  }
  cl->buf = b;
  cl->next = NULL;
  if (*last)
    (*last)->next = cl;
  else
    *head = cl;
  *last = cl;
  return NGX_OK;
}
static ngx_int_t defense_raw_header(ngx_http_request_t *r, size_t len,
                                    ngx_buf_t **out) {
  u_char *p = ngx_pnalloc(r->pool, 512), *last;
  ngx_buf_t *b;
  if (!p)
    return NGX_ERROR;
  last = p;
  if (r->http_version == NGX_HTTP_VERSION_10)
    last = ngx_cpymem(last, "HTTP/1.0 200 OK\r\n",
                      sizeof("HTTP/1.0 200 OK\r\n") - 1);
  else
    last = ngx_cpymem(last, "HTTP/1.1 200 OK\r\n",
                      sizeof("HTTP/1.1 200 OK\r\n") - 1);
  last = ngx_cpymem(last, "Date: ", sizeof("Date: ") - 1);
  last = ngx_copy(last, ngx_cached_http_time.data, ngx_cached_http_time.len);
  last = ngx_cpymem(last, "\r\n", 2);
  last = ngx_cpymem(last, "Content-Type: text/html; charset=utf-8\r\n",
                    sizeof("Content-Type: text/html; charset=utf-8\r\n") - 1);
  last = ngx_sprintf(last, "Content-Length: %O\r\n", (off_t)len);
  last = ngx_cpymem(last, "Connection: close\r\n",
                    sizeof("Connection: close\r\n") - 1);
  last = ngx_cpymem(last, "Cache-Control: no-store, private, max-age=0\r\n",
                    sizeof("Cache-Control: no-store, private, max-age=0\r\n") -
                        1);
  last = ngx_cpymem(last, "Content-Encoding: gzip\r\n",
                    sizeof("Content-Encoding: gzip\r\n") - 1);
  last = ngx_cpymem(last, "\r\n", 2);
  b = ngx_calloc_buf(r->pool);
  if (!b)
    return NGX_ERROR;
  b->pos = p;
  b->last = last;
  b->memory = 1;
  *out = b;
  r->header_size = last - p;
  return NGX_OK;
}
static ngx_int_t defense(ngx_http_request_t *r) {
  cfg *mc = ngx_http_get_module_main_conf(r, ngx_http_honeypot_module);
  hp_defense_payload *p = mc ? mc->defense : NULL;
  ngx_chain_t *head = NULL, *last = NULL;
  ngx_chain_t *hcl = NULL;
  ngx_buf_t *raw = NULL;
  ngx_table_elt_t *h;
  ngx_int_t rc;
  size_t groups, rem;
  ngx_uint_t direct = r->http_version == NGX_HTTP_VERSION_10 ||
                      r->http_version == NGX_HTTP_VERSION_11;
  if (!p || !p->ending || !p->total || !p->units || !hp_defense_header[0] ||
      !hp_defense_unit || !hp_defense_group)
    return NGX_DECLINED;
  groups = p->units / HP_DEFENSE_GROUP;
  rem = p->units % HP_DEFENSE_GROUP;
  if (defense_buf(r, &head, &last, hp_defense_header,
                  sizeof(hp_defense_header), 0) != NGX_OK)
    return NGX_DECLINED;
  for (size_t i = 0; i < groups; i++)
    if (defense_buf(r, &head, &last, hp_defense_group, hp_defense_group_len,
                    0) != NGX_OK)
      return NGX_DECLINED;
  for (size_t i = 0; i < rem; i++)
    if (defense_buf(r, &head, &last, hp_defense_unit, hp_defense_unit_len,
                    0) != NGX_OK)
      return NGX_DECLINED;
  if (defense_buf(r, &head, &last, p->ending, p->ending_len, 1) != NGX_OK)
    return NGX_DECLINED;
  if (direct) {
    if (defense_raw_header(r, p->total, &raw) != NGX_OK)
      return NGX_DECLINED;
    hcl = ngx_alloc_chain_link(r->pool);
    if (!hcl)
      return NGX_DECLINED;
  }
  r->headers_out.status = NGX_HTTP_OK;
  r->headers_out.content_length_n = (off_t)p->total;
  if (r->http_version == NGX_HTTP_VERSION_30) {
    ngx_str_set(&r->headers_out.content_type, "application/octet-stream");
  } else {
    ngx_str_set(&r->headers_out.content_type, "text/html; charset=utf-8");
  }
  r->allow_ranges = 0;
  h = ngx_list_push(&r->headers_out.headers);
  if (!h)
    return NGX_DECLINED;
  ngx_memzero(h, sizeof(*h));
  h->hash = 1;
  ngx_str_set(&h->key, "Cache-Control");
  ngx_str_set(&h->value, "no-store, private, max-age=0");
  h = ngx_list_push(&r->headers_out.headers);
  if (!h)
    return NGX_DECLINED;
  ngx_memzero(h, sizeof(*h));
  h->hash = 1;
  ngx_str_set(&h->key, "Content-Encoding");
  ngx_str_set(&h->value, "gzip");
  r->headers_out.content_encoding = h;
  r->keepalive = 0;
  r->disable_not_modified = 1;
#if (NGX_HTTP_GZIP)
  r->gzip_tested = 1;
  r->gzip_ok = 1;
#endif
  if (direct) {
    if (r->method == NGX_HTTP_HEAD) {
      r->header_only = 1;
      raw->last_buf = 1;
      raw->last_in_chain = 1;
      hcl->next = NULL;
    } else {
      hcl->next = head;
    }
    hcl->buf = raw;
    r->header_sent = 1;
    rc = ngx_http_write_filter(r, hcl);
    ngx_http_finalize_request(r, rc);
    return NGX_DONE;
  }
  rc = ngx_http_send_header(r);
  if (rc == NGX_OK && !r->header_only) {
    if (r->http_version == NGX_HTTP_VERSION_30) {
      for (ngx_uint_t i = 0; i < HP_H3_FILTERS; i++)
        if (hp_h3_filter_ctx[i] >= 0)
          r->ctx[hp_h3_filter_ctx[i]] = NULL;
      r->expect_trailers = 0;
      rc = ngx_http_output_filter(r, head);
    } else {
      rc = ngx_http_write_filter(r, head);
    }
  }
  ngx_http_finalize_request(r, rc);
  return NGX_DONE;
}
static ngx_int_t block_response(ngx_http_request_t *r, int proxy, cfg *c) {
  if (!proxy && c->response == 1) {
    ngx_int_t rc = defense(r);
    if (rc != NGX_DECLINED)
      return rc;
  }
  return reject(r, proxy);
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
    return block_response(r, proxy, c);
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
  return rule == 7 ? reject(r, proxy) : block_response(r, proxy, c);
}
static ngx_int_t handle_request(ngx_http_request_t *r, int late) {
  cfg *c = CONF(r);
  ngx_http_complex_value_t body;
  ngx_str_t type = ngx_string("text/plain; charset=utf-8");
  ngx_int_t rc = inspect(r, late);
  if (rc != NGX_DECLINED || !c->robots || c->late != late ||
      r != r->main || r->internal || !(r->method & (NGX_HTTP_GET | NGX_HTTP_HEAD)) ||
      r->uri.len != 11 || ngx_memcmp(r->uri.data, "/robots.txt", 11))
    return rc;
  ngx_memzero(&body, sizeof(body));
  body.value = c->robots_text;
  rc = ngx_http_send_response(r, NGX_HTTP_OK, &type, &body);
  ngx_http_finalize_request(r, rc);
  return NGX_DONE;
}
static ngx_int_t early(ngx_http_request_t *r) { return handle_request(r, 0); }
static ngx_int_t late_check(ngx_http_request_t *r) { return handle_request(r, 1); }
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
  cfg *mc = ngx_http_conf_get_module_main_conf(cf, ngx_http_honeypot_module);
  ngx_http_handler_pt *h;
  ngx_module_t **module;
  ngx_uint_t i;
  for (i = 0; i < HP_H3_FILTERS; i++)
    hp_h3_filter_ctx[i] = -1;
  for (module = cf->cycle->modules; *module; module++) {
    if ((*module)->type != NGX_HTTP_MODULE || (*module)->name == NULL)
      continue;
    for (i = 0; i < HP_H3_FILTERS; i++)
      if (ngx_strcmp((*module)->name, hp_h3_filter_names[i]) == 0)
        hp_h3_filter_ctx[i] = (ngx_int_t)(*module)->ctx_index;
  }
  if (defense_prepare(cf, m, mc) != NGX_OK) {
    ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                       "honeypot active defense unavailable");
    return NGX_ERROR;
  }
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
