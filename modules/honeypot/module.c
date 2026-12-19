#include <ngx_config.h>

#include "table.h"
#include <ngx_core.h>
#include <ngx_http.h>
#include <stdint.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/random.h>
#include <zlib.h>

#define HP_DEFENSE_UNIT ((size_t) 1 << 20)
#define HP_DEFENSE_GROUP 256
#define HP_DEFENSE_MIN HP_DEFENSE_UNIT
#define HP_DEFENSE_MAX ((size_t) 64 << 30)
#define HP_DEFENSE_DEFAULT ((size_t) 4 << 30)
#define HP_DEFENSE_METHODS 3
#define HP_DEFENSE_GZIP 0
#define HP_DEFENSE_ZSTD 1
#define HP_DEFENSE_BR 2
#define HP_ZSTD_BLOCK ((size_t) 128 << 10)
#define HP_BR_BLOCK ((size_t) 16 << 20)

typedef struct {
  ngx_uint_t method;
  size_t units;
  size_t total;
  u_char *start;
  size_t start_len;
  u_char *ending;
  size_t ending_len;
  u_char *whole;
  size_t whole_len;
} hp_defense_payload;
typedef struct {
  ngx_uint_t level;
  ngx_uint_t require_encoding;
  ngx_uint_t robots;
  ngx_str_t robots_source, robots_text;
  ngx_array_t *trusted, *exclude, *direct;
  ngx_flag_t headers, error_pages;
  ngx_str_t *pages;
  time_t duration;
  ngx_str_t path, metrics_path, pause_path;
  ngx_http_complex_value_t *proxy, *client;
  ngx_flag_t late;
  ngx_uint_t profile;
  ngx_str_t bait;
  ngx_uint_t response;
  size_t defense_size;
  size_t gzip_budget, zstd_budget, br_budget;
  hp_defense_payload *defense[HP_DEFENSE_METHODS];
} cfg;
extern ngx_module_t ngx_http_honeypot_module;
static table *db;
static _Atomic uint32_t *pause_until;
static inline int paused(unsigned now) {
  return pause_until &&
         atomic_load_explicit(pause_until, memory_order_relaxed) > now;
}
enum { METRIC_PROTOCOL = 7, METRIC_REPEAT, METRIC_OBSERVE, METRIC_COLUMNS };
typedef _Atomic uint64_t metric_ring[2016][METRIC_COLUMNS];
static metric_ring *metrics;

/* Each counter carries its own five-minute epoch. A late worker must never
 * clear a newer bucket when the seven-day ring wraps. */
static inline void count_event(unsigned now, unsigned column) {
  if (!metrics)
    return;
  uint64_t epoch = now / 300;
  _Atomic uint64_t *cell = &(*metrics)[epoch % 2016][column];
  uint64_t old = atomic_load_explicit(cell, memory_order_relaxed);
  for (;;) {
    uint64_t stamp = old >> 32;
    if (stamp > epoch || (stamp == epoch && (uint32_t)old == UINT32_MAX))
      return;
    uint64_t next = stamp == epoch ? old + 1 : (epoch << 32) | 1;
    if (atomic_compare_exchange_weak_explicit(cell, &old, next,
          memory_order_relaxed, memory_order_relaxed))
      return;
  }
}

static metric_ring *open_metrics(const char *path) {
  int fd = open(path, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0640);
  struct stat st;
  void *p = MAP_FAILED;
  if (fd < 0)
    return NULL;
  if (!flock(fd, LOCK_EX) && !fstat(fd, &st) && S_ISREG(st.st_mode) &&
      (st.st_size == (off_t)sizeof(metric_ring) ||
       (!st.st_size && !posix_fallocate(fd, 0, sizeof(metric_ring)))))
    p = mmap(NULL, sizeof(metric_ring), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  flock(fd, LOCK_UN);
  close(fd);
  return p == MAP_FAILED ? NULL : p;
}
static ngx_http_output_header_filter_pt next_header;
static ngx_module_t *realip_module, *moenet_module;
static u_char hp_defense_header[10];
static u_char *hp_defense_unit, *hp_defense_group, *hp_defense_final;
static size_t hp_defense_unit_len, hp_defense_group_len, hp_defense_final_len;
static uLong hp_defense_unit_crc;
static u_char hp_zstd_block[4] = {0x02, 0x00, 0x10, 0xff};
static u_char hp_zstd_final[4] = {0x03, 0x00, 0x10, 0xff};
static u_char *hp_zstd_group;
static size_t hp_zstd_group_len;
static const u_char hp_br_template[54] = {
    0xcf, 0xff, 0xff, 0x7f, 0xf8, 0x27, 0xfe, 0xe3, 0xb1, 0x40, 0x20, 0xf7,
    0xfe, 0x9f, 0xff, 0xff, 0xff, 0xf0, 0x4f, 0x00, 0xc4, 0x61, 0x01, 0x80,
    0xee, 0xfd, 0x3f, 0xff, 0xff, 0xff, 0xe1, 0x9f, 0x00, 0x88, 0xc3, 0x22,
    0x00, 0xdd, 0xfb, 0x7f, 0xfe, 0xff, 0xff, 0xc3, 0x3f, 0x01, 0x10, 0x87,
    0x05, 0x00, 0xba, 0xf7, 0xff, 0x03};
static const u_char hp_br_small[15][14] = {
    {0x5f, 0xff, 0xff, 0x8f, 0x7f, 0xe2, 0x3f, 0x1e, 0x0b, 0x04, 0x72, 0xef,
     0x1f, 0x00},
    {0x9f, 0xff, 0xff, 0x1f, 0xf8, 0x27, 0xfe, 0xe3, 0xb1, 0x40, 0x20, 0xf7,
     0xfe, 0x03},
    {0x9f, 0xff, 0xff, 0x2f, 0xf8, 0x27, 0xfe, 0xe3, 0xb1, 0x40, 0x20, 0xf7,
     0xfe, 0x05},
    {0x9f, 0xff, 0xff, 0x3f, 0xf8, 0x27, 0xfe, 0xe3, 0xb1, 0x40, 0x20, 0xf7,
     0xfe, 0x07},
    {0x9f, 0xff, 0xff, 0x4f, 0xf8, 0x27, 0xfe, 0xe3, 0xb1, 0x40, 0x20, 0xf7,
     0xfe, 0x09},
    {0x9f, 0xff, 0xff, 0x5f, 0xf8, 0x27, 0xfe, 0xe3, 0xb1, 0x40, 0x20, 0xf7,
     0xfe, 0x0b},
    {0x9f, 0xff, 0xff, 0x6f, 0xf8, 0x27, 0xfe, 0xe3, 0xb1, 0x40, 0x20, 0xf7,
     0xfe, 0x0d},
    {0x9f, 0xff, 0xff, 0x7f, 0xf8, 0x27, 0xfe, 0xe3, 0xb1, 0x40, 0x20, 0xf7,
     0xfe, 0x0f},
    {0x9f, 0xff, 0xff, 0x8f, 0xf8, 0x27, 0xfe, 0xe3, 0xb1, 0x40, 0x20, 0xf7,
     0xfe, 0x11},
    {0x9f, 0xff, 0xff, 0x9f, 0xf8, 0x27, 0xfe, 0xe3, 0xb1, 0x40, 0x20, 0xf7,
     0xfe, 0x13},
    {0x9f, 0xff, 0xff, 0xaf, 0xf8, 0x27, 0xfe, 0xe3, 0xb1, 0x40, 0x20, 0xf7,
     0xfe, 0x15},
    {0x9f, 0xff, 0xff, 0xbf, 0xf8, 0x27, 0xfe, 0xe3, 0xb1, 0x40, 0x20, 0xf7,
     0xfe, 0x17},
    {0x9f, 0xff, 0xff, 0xcf, 0xf8, 0x27, 0xfe, 0xe3, 0xb1, 0x40, 0x20, 0xf7,
     0xfe, 0x19},
    {0x9f, 0xff, 0xff, 0xdf, 0xf8, 0x27, 0xfe, 0xe3, 0xb1, 0x40, 0x20, 0xf7,
     0xfe, 0x1b},
    {0x9f, 0xff, 0xff, 0xef, 0xf8, 0x27, 0xfe, 0xe3, 0xb1, 0x40, 0x20, 0xf7,
     0xfe, 0x1d}};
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
enum { ACCEPT_GZIP = 1, ACCEPT_ZSTD = 2, ACCEPT_BR = 4, ACCEPT_ANY = 8 };
static ngx_conf_enum_t encoding_modes[] = {
    {ngx_string("off"), 0},
    {ngx_string("gzip_or_zstd_or_br"), ACCEPT_GZIP | ACCEPT_ZSTD | ACCEPT_BR},
    {ngx_string("zstd_or_br"), ACCEPT_ZSTD | ACCEPT_BR},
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
  ngx_str_t *v = cf->args->elts;
  ssize_t n;
  if (c->defense_size != NGX_CONF_UNSET_SIZE)
    return "is duplicate";
  n = ngx_parse_size(&v[1]);
  if (n == NGX_ERROR || n < (ssize_t)HP_DEFENSE_MIN ||
      n > (ssize_t)HP_DEFENSE_MAX || n % (ssize_t)HP_DEFENSE_UNIT)
    return "invalid active defense size, expected a multiple of 1m between "
           "1m and 64g";
  c->defense_size = (size_t)n;
  return NGX_CONF_OK;
}
static char *defense_budget(ngx_conf_t *cf, ngx_command_t *cmd, void *data) {
  cfg *c = data;
  ngx_str_t *v = cf->args->elts;
  size_t *slot = (size_t *)((char *)c + cmd->offset);
  ssize_t n;
  if (*slot != NGX_CONF_UNSET_SIZE)
    return "is duplicate";
  if ((v[1].len == 3 && !ngx_strncasecmp(v[1].data, (u_char *)"off", 3)) ||
      (v[1].len == 1 && v[1].data[0] == '0')) {
    *slot = 0;
    return NGX_CONF_OK;
  }
  n = ngx_parse_size(&v[1]);
  if (n == NGX_ERROR || n < (ssize_t)HP_DEFENSE_MIN ||
      n > (ssize_t)HP_DEFENSE_MAX || n % (ssize_t)HP_DEFENSE_UNIT)
    return "invalid active defense budget, expected off or a multiple of 1m "
           "between 1m and 65536m";
  *slot = (size_t)n;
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
    OPT("_require_encoding", ngx_conf_set_enum_slot, require_encoding,
        encoding_modes),
    OPT("_robots", ngx_conf_set_enum_slot, robots, robots_modes),
    OPT("_robots_source", ngx_conf_set_str_slot, robots_source, NULL),
    OPT("_response", ngx_conf_set_enum_slot, response, responses),
    {ngx_string("honeypot_active_defense_size"),
     NGX_HTTP_MAIN_CONF | NGX_CONF_TAKE1, defense_size,
     NGX_HTTP_MAIN_CONF_OFFSET, offsetof(cfg, defense_size), NULL},
    {ngx_string("honeypot_active_defense_gzip_budget"),
     NGX_HTTP_MAIN_CONF | NGX_CONF_TAKE1, defense_budget,
     NGX_HTTP_MAIN_CONF_OFFSET, offsetof(cfg, gzip_budget), NULL},
    {ngx_string("honeypot_active_defense_zstd_budget"),
     NGX_HTTP_MAIN_CONF | NGX_CONF_TAKE1, defense_budget,
     NGX_HTTP_MAIN_CONF_OFFSET, offsetof(cfg, zstd_budget), NULL},
    {ngx_string("honeypot_active_defense_br_budget"),
     NGX_HTTP_MAIN_CONF | NGX_CONF_TAKE1, defense_budget,
     NGX_HTTP_MAIN_CONF_OFFSET, offsetof(cfg, br_budget), NULL},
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
    {ngx_string("honeypot_error_pages"),
     NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_CONF_FLAG,
     ngx_conf_set_flag_slot, NGX_HTTP_SRV_CONF_OFFSET, offsetof(cfg, error_pages),
     NULL},
    {ngx_string("honeypot_headers"),
     NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_CONF_FLAG,
     ngx_conf_set_flag_slot, NGX_HTTP_SRV_CONF_OFFSET, offsetof(cfg, headers),
     NULL},
    {ngx_string("honeypot_pause_file"), NGX_HTTP_MAIN_CONF | NGX_CONF_TAKE1,
     ngx_conf_set_str_slot, NGX_HTTP_MAIN_CONF_OFFSET, offsetof(cfg, pause_path),
     NULL},
    {ngx_string("honeypot_metrics"), NGX_HTTP_MAIN_CONF | NGX_CONF_TAKE1,
     ngx_conf_set_str_slot, NGX_HTTP_MAIN_CONF_OFFSET, offsetof(cfg, metrics_path),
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
    c->require_encoding = NGX_CONF_UNSET_UINT;
    c->error_pages = NGX_CONF_UNSET;
    c->headers = NGX_CONF_UNSET;
    c->duration = NGX_CONF_UNSET;
    c->exclude = NGX_CONF_UNSET_PTR;
    c->direct = NGX_CONF_UNSET_PTR;
    c->response = NGX_CONF_UNSET_UINT;
    c->defense_size = NGX_CONF_UNSET_SIZE;
    c->gzip_budget = NGX_CONF_UNSET_SIZE;
    c->zstd_budget = NGX_CONF_UNSET_SIZE;
    c->br_budget = NGX_CONF_UNSET_SIZE;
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
  ngx_conf_merge_value(c->error_pages, p->error_pages, 1);
  ngx_conf_merge_value(c->headers, p->headers, 1);
  ngx_conf_merge_sec_value(c->duration, p->duration, 0);
  ngx_conf_merge_ptr_value(c->direct, p->direct, NULL);
  ngx_conf_merge_ptr_value(c->exclude, p->exclude, NULL);
  ngx_conf_merge_ptr_value(c->proxy, p->proxy, NULL);
  ngx_conf_merge_ptr_value(c->client, p->client, NULL);
  ngx_conf_merge_value(c->late, p->late, 0);
  ngx_conf_merge_uint_value(c->response, p->response, 0);
  ngx_conf_merge_uint_value(c->robots, p->robots, 0);
  ngx_conf_merge_uint_value(c->require_encoding, p->require_encoding, 0);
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
  /* MoeNet can run first in POST_READ. Keep the actual transport peer. */
  if (realip_module) {
    void *ctx = ngx_http_get_module_ctx(r, (*realip_module));
    if (ctx) {
      /* ngx_http_realip_ctx_t begins with connection and original sockaddr. */
      typedef struct {
        ngx_connection_t *connection;
        struct sockaddr *sockaddr;
      } realip_prefix;
      ngx_memcpy(&sa, (u_char *)ctx + offsetof(realip_prefix, sockaddr),
                 sizeof(sa));
    }
  }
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
  static const ngx_str_t sensitive[] = {
      ngx_string("/.env"), ngx_string("/.env.local"),
      ngx_string("/.env.production"), ngx_string("/.git/config"),
      ngx_string("/.git/HEAD"), ngx_string("/.svn/entries"),
      ngx_string("/.aws/credentials"), ngx_string("/dump.sql"),
      ngx_string("/backup.zip"), ngx_string("/wp-config.php.bak"),
      ngx_string("/.docker/config.json"), ngx_string("/.idea/workspace.xml"),
      ngx_null_string};
  static const ngx_str_t extra[] = {
      ngx_string("/wp-login.php"), ngx_string("/xmlrpc.php"),
      ngx_string("/phpmyadmin/"), ngx_string("/phpinfo.php"),
      ngx_string("/actuator/env"), ngx_string("/server-status"),
      ngx_string("/adminer.php"), ngx_string("/debug/pprof/"),
      ngx_string("/web.config"), ngx_string("/manager/html"),
      ngx_string("/jenkins/"), ngx_string("/swagger-ui/"), ngx_null_string};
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
    for (const ngx_str_t *path = sensitive; path->len; path++)
      if (u.len == path->len && !ngx_memcmp(u.data, path->data, u.len))
        return 3;
  if (l >= 4)
    for (const ngx_str_t *path = extra; path->len; path++)
      if (u.len == path->len && !ngx_memcmp(u.data, path->data, u.len))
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
  ngx_memset(zero, 0xff, 65536);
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
static hp_defense_payload *defense_build_gzip(ngx_conf_t *cf, size_t size) {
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
  p->method = HP_DEFENSE_GZIP;
  p->start = hp_defense_header;
  p->start_len = sizeof(hp_defense_header);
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
static ngx_int_t defense_zstd_template(ngx_conf_t *cf) {
  hp_zstd_group_len = HP_DEFENSE_GROUP * sizeof(hp_zstd_block);
  hp_zstd_group = ngx_pnalloc(cf->pool, hp_zstd_group_len);
  if (!hp_zstd_group)
    return NGX_ERROR;
  for (ngx_uint_t i = 0; i < HP_DEFENSE_GROUP; i++)
    ngx_memcpy(hp_zstd_group + i * sizeof(hp_zstd_block), hp_zstd_block,
               sizeof(hp_zstd_block));
  return NGX_OK;
}
static hp_defense_payload *defense_build_zstd(ngx_conf_t *cf, size_t size) {
  hp_defense_payload *p;
  size_t blocks, total, i;
  u_char *q;
  if (!hp_zstd_group || size % HP_ZSTD_BLOCK)
    return NULL;
  blocks = size / HP_ZSTD_BLOCK;
  if (!blocks)
    return NULL;
  total = 14 + blocks * sizeof(hp_zstd_block);
  p = ngx_pcalloc(cf->pool, sizeof(hp_defense_payload));
  if (!p)
    return NULL;
  p->method = HP_DEFENSE_ZSTD;
  p->units = blocks - 1;
  p->total = total;
  p->start = ngx_pnalloc(cf->pool, 14);
  if (!p->start)
    return NULL;
  p->start_len = 14;
  q = p->start;
  q = ngx_cpymem(q, "\x28\xb5\x2f\xfd\xc0\x38", 6);
  for (i = 0; i < 8; i++)
    q[i] = (u_char)(((uint64_t)size >> (i * 8)) & 0xff);
  p->ending = hp_zstd_final;
  p->ending_len = sizeof(hp_zstd_final);
  return p;
}
static void defense_copy_bits(u_char *dst, size_t *pos, const u_char *src,
                              size_t from, size_t nbits) {
  for (size_t i = 0; i < nbits; i++) {
    size_t at = from + i;
    if ((src[at >> 3] >> (at & 7)) & 1)
      dst[(*pos + i) >> 3] |= (u_char)(1 << ((*pos + i) & 7));
  }
  *pos += nbits;
}
static hp_defense_payload *defense_build_br(ngx_conf_t *cf, size_t size) {
  hp_defense_payload *p;
  size_t blocks, bits, bytes, pos;
  u_char *q;
  if (!size)
    return NULL;
  p = ngx_pcalloc(cf->pool, sizeof(hp_defense_payload));
  if (!p)
    return NULL;
  p->method = HP_DEFENSE_BR;
  if (size < HP_BR_BLOCK) {
    if (size % HP_DEFENSE_UNIT || size / HP_DEFENSE_UNIT > 15)
      return NULL;
    q = ngx_pnalloc(cf->pool, sizeof(hp_br_small[0]));
    if (!q)
      return NULL;
    ngx_memcpy(q, hp_br_small[size / HP_DEFENSE_UNIT - 1],
               sizeof(hp_br_small[0]));
    p->whole = q;
    p->whole_len = sizeof(hp_br_small[0]);
    p->total = p->whole_len;
    return p;
  }
  blocks = size / HP_BR_BLOCK;
  bits = 4 + blocks * 105 + 2;
  bytes = (bits + 7) / 8;
  p->whole = ngx_pnalloc(cf->pool, bytes);
  if (!p->whole)
    return NULL;
  ngx_memzero(p->whole, bytes);
  pos = 0;
  defense_copy_bits(p->whole, &pos, hp_br_template, 0, 4);
  defense_copy_bits(p->whole, &pos, hp_br_template, 4, 105);
  if (blocks >= 2)
    defense_copy_bits(p->whole, &pos, hp_br_template, 109, 105);
  if (blocks >= 3)
    defense_copy_bits(p->whole, &pos, hp_br_template, 214, 105);
  for (size_t i = 3; i < blocks; i++)
    defense_copy_bits(p->whole, &pos, hp_br_template, 109, 105);
  p->whole[pos >> 3] |= (u_char)(1 << (pos & 7));
  pos++;
  p->whole[pos >> 3] |= (u_char)(1 << (pos & 7));
  pos++;
  p->whole_len = bytes;
  p->total = bytes;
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
  if (mc->gzip_budget == NGX_CONF_UNSET_SIZE)
    mc->gzip_budget = mc->defense_size;
  if (mc->zstd_budget == NGX_CONF_UNSET_SIZE)
    mc->zstd_budget = mc->defense_size;
  if (mc->br_budget == NGX_CONF_UNSET_SIZE)
    mc->br_budget = mc->defense_size;
  if (!need)
    return NGX_OK;
  if (mc->gzip_budget) {
    if (defense_template(cf) != NGX_OK)
      return NGX_ERROR;
    mc->defense[HP_DEFENSE_GZIP] = defense_build_gzip(cf, mc->gzip_budget);
    if (!mc->defense[HP_DEFENSE_GZIP])
      return NGX_ERROR;
  }
  if (mc->zstd_budget) {
    if (defense_zstd_template(cf) != NGX_OK)
      return NGX_ERROR;
    mc->defense[HP_DEFENSE_ZSTD] = defense_build_zstd(cf, mc->zstd_budget);
    if (!mc->defense[HP_DEFENSE_ZSTD])
      return NGX_ERROR;
  }
  if (mc->br_budget) {
    mc->defense[HP_DEFENSE_BR] = defense_build_br(cf, mc->br_budget);
    if (!mc->defense[HP_DEFENSE_BR])
      return NGX_ERROR;
  }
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
                                    const ngx_str_t *encoding, ngx_buf_t **out) {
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
  last = ngx_cpymem(last, "Content-Encoding: ",
                    sizeof("Content-Encoding: ") - 1);
  last = ngx_copy(last, encoding->data, encoding->len);
  last = ngx_cpymem(last, "\r\n", 2);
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
static const ngx_str_t hp_encoding_names[HP_DEFENSE_METHODS] = {
    ngx_string("gzip"), ngx_string("zstd"), ngx_string("br")};
static ngx_int_t defense_qvalue(u_char *p, u_char *end) {
  ngx_int_t whole = 0, frac = 0, digits = 0, q;
  while (p < end && (*p == ' ' || *p == '\t'))
    p++;
  while (p < end && *p >= '0' && *p <= '9') {
    if (whole < 100)
      whole = whole * 10 + (*p - '0');
    p++;
  }
  if (p < end && *p == '.') {
    p++;
    while (p < end && *p >= '0' && *p <= '9') {
      if (digits < 3) {
        frac = frac * 10 + (*p - '0');
        digits++;
      }
      p++;
    }
  }
  while (digits < 3) {
    frac *= 10;
    digits++;
  }
  q = whole * 1000 + frac;
  if (q > 1000)
    q = 1000;
  return q;
}
static void defense_accept_encoding(ngx_http_request_t *r,
                                    ngx_int_t q[HP_DEFENSE_METHODS]) {
  ngx_uint_t i;
  for (i = 0; i < HP_DEFENSE_METHODS; i++)
    q[i] = -1;
#if (NGX_HTTP_GZIP || NGX_HTTP_HEADERS)
  ngx_table_elt_t *ae = r->headers_in.accept_encoding;
  u_char *p, *end, *token, *token_end, *param, *param_end;
  ngx_int_t qv, wildcard = -1;
  if (!ae)
    return;
  p = ae->value.data;
  end = p + ae->value.len;
  while (p < end) {
    while (p < end && (*p == ',' || *p == ' ' || *p == '\t' || *p == '\r' ||
                       *p == '\n'))
      p++;
    if (p >= end)
      break;
    token = p;
    while (p < end && *p != ',' && *p != ';' && *p != ' ' && *p != '\t' &&
           *p != '\r' && *p != '\n')
      p++;
    token_end = p;
    qv = 1000;
    while (p < end) {
      while (p < end && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n'))
        p++;
      if (p >= end || *p == ',')
        break;
      if (*p != ';') {
        while (p < end && *p != ',' && *p != ';')
          p++;
        continue;
      }
      p++;
      while (p < end && (*p == ' ' || *p == '\t'))
        p++;
      param = p;
      while (p < end && *p != ',' && *p != ';')
        p++;
      param_end = p;
      while (param_end > param &&
             (param_end[-1] == ' ' || param_end[-1] == '\t' ||
              param_end[-1] == '\r' || param_end[-1] == '\n'))
        param_end--;
      if (param_end - param >= 2 && (param[0] == 'q' || param[0] == 'Q') &&
          param[1] == '=')
        qv = defense_qvalue(param + 2, param_end);
    }
    if (p < end && *p == ',')
      p++;
    for (i = 0; i < HP_DEFENSE_METHODS; i++)
      if ((size_t)(token_end - token) == hp_encoding_names[i].len &&
          !ngx_strncasecmp(token, hp_encoding_names[i].data,
                           token_end - token))
        q[i] = qv;
    if (token_end - token == 1 && *token == '*')
      wildcard = qv;
  }
  for (i = 0; i < HP_DEFENSE_METHODS; i++)
    if (q[i] < 0 && wildcard >= 0)
      q[i] = wildcard;
#else
  (void)r;
#endif
}
static hp_defense_payload *defense_select(ngx_http_request_t *r, cfg *mc) {
  static const ngx_uint_t order[HP_DEFENSE_METHODS] = {
      HP_DEFENSE_BR, HP_DEFENSE_ZSTD, HP_DEFENSE_GZIP};
  ngx_int_t q[HP_DEFENSE_METHODS], best = -1;
  ngx_int_t found = -1;
  ngx_uint_t i, method;
  defense_accept_encoding(r, q);
  for (i = 0; i < HP_DEFENSE_METHODS; i++) {
    method = order[i];
    if (mc->defense[method] && q[method] > 0 && q[method] > best) {
      best = q[method];
      found = (ngx_int_t)method;
    }
  }
  if (found >= 0)
    return mc->defense[found];
  if (mc->defense[HP_DEFENSE_GZIP])
    return mc->defense[HP_DEFENSE_GZIP];
  if (mc->defense[HP_DEFENSE_ZSTD])
    return mc->defense[HP_DEFENSE_ZSTD];
  return mc->defense[HP_DEFENSE_BR];
}
static ngx_int_t defense_chain(ngx_http_request_t *r, hp_defense_payload *p,
                               ngx_chain_t **head, ngx_chain_t **last) {
  u_char *unit, *group;
  size_t unit_len, group_len, groups, rem;
  if (p->method == HP_DEFENSE_BR) {
    if (!p->whole || !p->whole_len)
      return NGX_ERROR;
    return defense_buf(r, head, last, p->whole, p->whole_len, 1);
  }
  if (!p->start || !p->start_len || !p->ending || !p->ending_len)
    return NGX_ERROR;
  if (p->method == HP_DEFENSE_GZIP) {
    unit = hp_defense_unit;
    unit_len = hp_defense_unit_len;
    group = hp_defense_group;
    group_len = hp_defense_group_len;
    if (!unit || !group)
      return NGX_ERROR;
  } else if (p->method == HP_DEFENSE_ZSTD) {
    unit = hp_zstd_block;
    unit_len = sizeof(hp_zstd_block);
    group = hp_zstd_group;
    group_len = hp_zstd_group_len;
    if (!group)
      return NGX_ERROR;
  } else {
    return NGX_ERROR;
  }
  if (defense_buf(r, head, last, p->start, p->start_len, 0) != NGX_OK)
    return NGX_ERROR;
  groups = p->units / HP_DEFENSE_GROUP;
  rem = p->units % HP_DEFENSE_GROUP;
  for (size_t i = 0; i < groups; i++)
    if (defense_buf(r, head, last, group, group_len, 0) != NGX_OK)
      return NGX_ERROR;
  for (size_t i = 0; i < rem; i++)
    if (defense_buf(r, head, last, unit, unit_len, 0) != NGX_OK)
      return NGX_ERROR;
  return defense_buf(r, head, last, p->ending, p->ending_len, 1);
}
static ngx_int_t defense(ngx_http_request_t *r) {
  cfg *mc = ngx_http_get_module_main_conf(r, ngx_http_honeypot_module);
  hp_defense_payload *p = mc ? defense_select(r, mc) : NULL;
  ngx_chain_t *head = NULL, *last = NULL;
  ngx_chain_t *hcl = NULL;
  ngx_buf_t *raw = NULL;
  ngx_table_elt_t *h;
  ngx_int_t rc;
  ngx_uint_t direct = r->http_version == NGX_HTTP_VERSION_10 ||
                      r->http_version == NGX_HTTP_VERSION_11;
  if (!p || !p->total)
    return NGX_DECLINED;
  if (defense_chain(r, p, &head, &last) != NGX_OK)
    return NGX_DECLINED;
  if (direct) {
    if (defense_raw_header(r, p->total, &hp_encoding_names[p->method], &raw) !=
        NGX_OK)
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
  h->value = hp_encoding_names[p->method];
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
static int defense_exempt(ngx_http_request_t *r, int proxy) {
  if (proxy)
    return 1;
  if (realip_module && ngx_http_get_module_ctx(r, (*realip_module)))
    return 1;
  if (moenet_module &&
      ngx_http_get_module_ctx(r, (*moenet_module)) == moenet_module)
    return 1;
  return 0;
}
static ngx_int_t block_response(ngx_http_request_t *r, int proxy, cfg *c) {
  if (!defense_exempt(r, proxy) && c->response == 1) {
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
static int accepts_encoding(ngx_http_request_t *r, ngx_uint_t required);
static int is_upgrade_request(ngx_http_request_t *r);
static ngx_int_t encoding_error(ngx_http_request_t *r);
static ngx_int_t inspect(ngx_http_request_t *r, int late) {
  cfg *c = CONF(r);
  if (c->late != late || (!db && !c->require_encoding) ||
      r != r->main || r->internal)
    return NGX_DECLINED;
  origin *src = ngx_http_get_module_ctx(r, ngx_http_honeypot_module);
  struct sockaddr *sa = r->connection->sockaddr;
  ip k = address(sa);
  unsigned now = ngx_time(), f;
  int rule, proxy = 0;
  ngx_str_t v;
  ngx_addr_t parsed;
  if (!(k.a | k.b) && !c->require_encoding)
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
    if (src && (src->trusted || src->peer.a != k.a || src->peer.b != k.b))
      return NGX_DECLINED;
    if (src)
      k = src->peer;
    if (c->require_encoding &&
        !(realip_module && ngx_http_get_module_ctx(r, (*realip_module))) &&
        !(moenet_module &&
          ngx_http_get_module_ctx(r, (*moenet_module)) == moenet_module) &&
        !is_upgrade_request(r) && !accepts_encoding(r, c->require_encoding))
      return encoding_error(r);
  }
  if (!db || !(k.a | k.b) || paused(now))
    return NGX_DECLINED;
  f = lookup(db, k, now, 1);
  if (f == UINT32_MAX || f == WHITE)
    return NGX_DECLINED;
  if (f) {
    count_event(now, METRIC_REPEAT);
    return block_response(r, proxy, c);
  }
  if (!c->level)
    return NGX_DECLINED;
  rule = detect(c, src ? src->uri : r->uri, src ? src->args : r->args);
  if (!rule)
    return NGX_DECLINED;
  if (rule == -1)
    return decoy(r, c);
  ngx_log_error(NGX_LOG_NOTICE, r->connection->log, 0,
                "honeypot level=%ui rule=%d", c->level, rule);
  if (c->level == 1) {
    count_event(now, METRIC_OBSERVE);
    return NGX_DECLINED;
  }
  count_event(now, rule - 1);
  change(db, k, AUTO | (proxy ? 0 : HOST), c->duration ? now + c->duration : 0,
         now);
  return rule == 7 ? reject(r, proxy) : block_response(r, proxy, c);
}
static u_char *skip_ows(u_char *p, u_char *end) {
  while (p < end && (*p == ' ' || *p == '\t'))
    p++;
  return p;
}

static int is_upgrade_request(ngx_http_request_t *r) {
  ngx_table_elt_t *upgrade = r->headers_in.upgrade;
  if (!upgrade || !upgrade->hash || r->http_version != NGX_HTTP_VERSION_11)
    return 0;
  u_char *end = upgrade->value.data + upgrade->value.len;
  if (skip_ows(upgrade->value.data, end) == end)
    return 0;
  for (ngx_list_part_t *part = &r->headers_in.headers.part; part;
       part = part->next) {
    ngx_table_elt_t *h = part->elts;
    for (ngx_uint_t i = 0; i < part->nelts; i++) {
      if (!h[i].hash || h[i].key.len != sizeof("Connection") - 1 ||
          ngx_strncasecmp(h[i].key.data, (u_char *)"Connection", h[i].key.len))
        continue;
      u_char *p = h[i].value.data;
      end = p + h[i].value.len;
      while (p < end) {
        u_char *comma = ngx_strlchr(p, end, ',');
        u_char *last = comma ? comma : end;
        p = skip_ows(p, last);
        if (last - p >= 7 && !ngx_strncasecmp(p, (u_char *)"upgrade", 7) &&
            skip_ows(p + 7, last) == last)
          return 1;
        p = comma ? comma + 1 : end;
      }
    }
  }
  return 0;
}

/* Accept only a positive HTTP qvalue with at most three fractional digits. */
static int positive_weight(u_char *p, u_char *end) {
  if (p == end)
    return 1;
  if (*p++ != ';')
    return 0;
  p = skip_ows(p, end);
  if (end - p < 3 || ngx_tolower(p[0]) != 'q' || p[1] != '=' ||
      (p[2] != '0' && p[2] != '1'))
    return 0;
  int one = p[2] == '1', positive = one;
  p += 3;
  if (p < end && *p == '.') {
    p++;
    for (int i = 0; i < 3 && p < end && *p >= '0' && *p <= '9'; i++, p++) {
      if (*p != '0') {
        if (one)
          return 0;
        positive = 1;
      }
    }
  }
  return positive && skip_ows(p, end) == end;
}

/* Delimiters inside quoted media parameters belong to the parameter value. */
static u_char *media_delimiter(u_char *p, u_char *end) {
  int quoted = 0;
  for (; p < end; p++) {
    if (quoted && *p == '\\' && p + 1 < end)
      p++;
    else if (*p == '"')
      quoted = !quoted;
    else if (!quoted && (*p == ',' || *p == ';'))
      break;
  }
  return p;
}

static int accepts_sse(ngx_str_t value) {
  u_char *p = value.data, *end = p + value.len;
  const size_t len = sizeof("text/event-stream") - 1;
  while (p < end) {
    p = skip_ows(p, end);
    u_char *next = media_delimiter(p, end);
    int sse = (size_t)(next - p) >= len &&
              !ngx_strncasecmp(p, (u_char *)"text/event-stream", len) &&
              skip_ows(p + len, next) == next;
    while (next < end && *next == ';') {
      u_char *param = next;
      next = media_delimiter(param + 1, end);
      u_char *name = skip_ows(param + 1, next);
      if (sse && name < next && ngx_tolower(*name) == 'q' &&
          (name + 1 == next || name[1] == '=' || name[1] == ' ' ||
           name[1] == '\t'))
        sse = positive_weight(param, next);
    }
    if (sse)
      return 1;
    p = next < end ? next + 1 : end;
  }
  return 0;
}

static int accepts_encoding(ngx_http_request_t *r, ngx_uint_t required) {
  ngx_uint_t seen = 0, accepted = 0;
  for (ngx_list_part_t *part = &r->headers_in.headers.part; part;
       part = part->next) {
    ngx_table_elt_t *h = part->elts;
    for (ngx_uint_t i = 0; i < part->nelts; i++) {
      if (!h[i].hash)
        continue;
      if (h[i].key.len == sizeof("Accept") - 1 &&
          !ngx_strncasecmp(h[i].key.data, (u_char *)"Accept", h[i].key.len) &&
          accepts_sse(h[i].value))
        return 1;
      if (h[i].key.len != sizeof("Accept-Encoding") - 1 ||
          ngx_strncasecmp(h[i].key.data, (u_char *)"Accept-Encoding",
                          h[i].key.len))
        continue;
      u_char *p = h[i].value.data, *end = p + h[i].value.len;
      while (p < end) {
        u_char *last = ngx_strlchr(p, end, ',');
        if (!last)
          last = end;
        u_char *start = skip_ows(p, last), *q = start;
        while (q < last && *q != ';' && *q != ' ' && *q != '\t')
          q++;
        p = last < end ? last + 1 : end;
        size_t len = q - start;
        ngx_uint_t bit;
        if (len == 1 && *start == '*')
          bit = ACCEPT_ANY;
        else if (len == 2 && !ngx_strncasecmp(start, (u_char *)"br", 2))
          bit = ACCEPT_BR;
        else if (len == 4 && !ngx_strncasecmp(start, (u_char *)"gzip", 4))
          bit = ACCEPT_GZIP;
        else if (len == 4 && !ngx_strncasecmp(start, (u_char *)"zstd", 4))
          bit = ACCEPT_ZSTD;
        else
          continue;
        seen |= bit;
        if (positive_weight(skip_ows(q, last), last)) {
          if (bit & required)
            return 1;
          accepted |= bit;
        }
      }
    }
  }
  return (accepted & ACCEPT_ANY) && (required & ~seen);
}

enum { PAGE_BASIC = 508, PAGE_MODERN, PAGE_COUNT };
static ngx_http_output_body_filter_pt next_body;

static ngx_int_t prepare_pages(ngx_conf_t *cf, cfg *mc) {
  static const char layout[] =
    "<!doctype html><html lang=\"zh-CN\"><meta charset=\"utf-8\">"
    "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
    "<style>"
    ":root{color-scheme:light dark;--bg:#f0f5fa;--card:white;--fg:#132941;"
    "--muted:#476079;--accent:#075fb9;--tint:#e8f3ff;--line:#d5e2ee}"
    "@media(prefers-color-scheme:dark){:root{--bg:#0c1520;--card:#152233;"
    "--fg:#eef6ff;--muted:#b4c9dd;--accent:#8bc7ff;--tint:#203a54;"
    "--line:#31465c}}*{box-sizing:border-box}body{margin:0;min-height:100vh;"
    "display:grid;place-items:center;padding:20px;background:var(--bg);"
    "color:var(--fg);font:16px/1.75 system-ui,sans-serif}"
    "main{width:min(100%%,34rem);padding:clamp(22px,6vw,44px);"
    "background:var(--card);border:1px solid var(--line);border-radius:22px;"
    "box-shadow:0 18px 60px #10223a0d}header{display:flex;align-items:center;"
    "gap:14px;color:var(--accent);font:600 14px monospace}"
    "svg{background:var(--tint);border-radius:14px;padding:11px}"
    "h1{font-size:clamp(23px,5vw,30px);line-height:1.35;margin:24px 0 12px}"
    "p{color:var(--muted);margin:0 0 16px}strong{color:var(--fg)}"
    "a{display:inline-block;border-radius:10px;background:var(--accent);"
    "color:var(--card);padding:9px 22px;text-decoration:none;font-weight:600}"
    "h1 span,p span{display:block;font-size:16px;font-weight:400;margin-top:4px;"
    "color:var(--muted)}p{font-size:15px}strong{display:block;margin-top:6px}"
    "</style><title>%V · %V / %V</title><main><header><svg width=\"48\" height=\"48\" viewBox=\"0 0 24 24\""
    " fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.8\""
    " stroke-linecap=\"round\" stroke-linejoin=\"round\" aria-hidden=\"true\">"
    "<rect x=\"2\" y=\"3\" width=\"20\" height=\"18\" rx=\"3\"/>"
    "<path d=\"M2 8h20%V\"/></svg>HTTP %V</header>"
    "<h1>%V<span lang=\"en\">%V</span></h1>%V"
    "<a href=\"\">重试 / <span lang=\"en\">Retry</span></a></main></html>";
  static ngx_str_t notice = ngx_string("M12 11v3m0 3v.1");
  static ngx_str_t update = ngx_string("M12 18v-7m-3 3 3-3 3 3");
#define PAGE(n, zh, en) \
  {n, ngx_string(#n), ngx_string(zh), ngx_string(en), ngx_string("")}
#define UPGRADE(slot, formats) \
  {slot, ngx_string("406"), ngx_string("请更新浏览器"), \
   ngx_string("Please update your browser"), \
   ngx_string("<p>需支持以下任一压缩格式<span lang=\"en\">Support for one of " \
              "these formats is required</span><strong>" formats "</strong></p>")}
  static struct {
    ngx_uint_t slot;
    ngx_str_t code, zh, en, detail;
  } pages[] = {
      PAGE(400, "请求格式有误", "Bad request"),
      PAGE(401, "请先登录", "Authentication required"),
      PAGE(402, "需要付款", "Payment required"),
      PAGE(403, "无权访问此页面", "Access denied"),
      PAGE(404, "页面未找到", "Page not found"),
      PAGE(405, "不支持此请求方法", "Method not allowed"),
      PAGE(406, "无法提供所需的响应格式", "Requested format unavailable"),
      PAGE(407, "请先通过代理身份验证", "Proxy authentication required"),
      PAGE(408, "请求超时", "Request timed out"),
      PAGE(409, "请求与当前状态冲突", "Request conflict"),
      PAGE(410, "此资源已移除", "Resource no longer available"),
      PAGE(411, "请指定请求正文长度", "Content length required"),
      PAGE(412, "请求条件未满足", "Precondition failed"),
      PAGE(413, "请求正文过大", "Request body too large"),
      PAGE(414, "请求地址过长", "Request URI too long"),
      PAGE(415, "不支持此媒体类型", "Unsupported media type"),
      PAGE(416, "请求的范围超出限制", "Range not satisfiable"),
      PAGE(421, "请求发往了错误的服务器", "Misdirected request"),
      PAGE(429, "请求过于频繁", "Too many requests"),
      PAGE(500, "服务器内部错误", "Internal server error"),
      PAGE(501, "服务器不支持此功能", "Not implemented"),
      PAGE(502, "上游服务响应异常", "Bad gateway"),
      PAGE(503, "服务暂时不可用", "Service unavailable"),
      PAGE(504, "网关等待超时", "Gateway timeout"),
      PAGE(505, "不支持此 HTTP 版本", "HTTP version not supported"),
      PAGE(507, "服务器存储空间不足", "Insufficient storage"),
      UPGRADE(PAGE_BASIC, "gzip · Zstandard · Brotli"),
      UPGRADE(PAGE_MODERN, "Zstandard · Brotli")};
#undef UPGRADE
#undef PAGE
  mc->pages = ngx_pcalloc(cf->pool, PAGE_COUNT * sizeof(ngx_str_t));
  if (!mc->pages)
    return NGX_ERROR;
  for (size_t i = 0; i < sizeof(pages) / sizeof(pages[0]); i++) {
    ngx_str_t *out = &mc->pages[pages[i].slot];
    ngx_str_t *icon = pages[i].detail.len ? &update : &notice;
    size_t size = sizeof(layout) + icon->len + pages[i].detail.len +
                  2 * (pages[i].code.len + pages[i].zh.len + pages[i].en.len);
    out->data = ngx_pnalloc(cf->pool, size);
    if (!out->data)
      return NGX_ERROR;
    out->len = ngx_snprintf(out->data, size, layout, &pages[i].code,
                            &pages[i].zh, &pages[i].en, icon, &pages[i].code,
                            &pages[i].zh, &pages[i].en, &pages[i].detail) -
               out->data;
  }
  return NGX_OK;
}

static ngx_str_t *page_for(ngx_http_request_t *r, ngx_uint_t slot) {
  cfg *mc = ngx_http_get_module_main_conf(r, ngx_http_honeypot_module);
  return &mc->pages[slot];
}

static void empty_error(ngx_http_request_t *r) {
  r->headers_out.content_type.len = 0;
  r->headers_out.content_type_len = 0;
  r->headers_out.charset.len = 0;
  r->headers_out.content_length_n = 0;
  r->header_only = 1;
}

static ngx_int_t encoding_error(ngx_http_request_t *r) {
  ngx_table_elt_t *h = ngx_list_push(&r->headers_out.headers);
  if (!h)
    return NGX_HTTP_INTERNAL_SERVER_ERROR;
  ngx_memzero(h, sizeof(*h));
  h->hash = 1;
  ngx_str_set(&h->key, "Vary");
  ngx_str_set(&h->value, "Accept-Encoding");
  h = ngx_list_push(&r->headers_out.headers);
  if (!h)
    return NGX_HTTP_INTERNAL_SERVER_ERROR;
  ngx_memzero(h, sizeof(*h));
  h->hash = 1;
  ngx_str_set(&h->key, "Cache-Control");
  ngx_str_set(&h->value, "no-store");
  ngx_http_complex_value_t body;
  ngx_str_t type = ngx_string("text/html; charset=utf-8");
  ngx_memzero(&body, sizeof(body));
  cfg *c = CONF(r);
  if (c->error_pages) {
    body.value = *page_for(r, (c->require_encoding & ACCEPT_GZIP)
                                  ? PAGE_BASIC : PAGE_MODERN);
  } else {
    ngx_str_set(&body.value, "");
    ngx_str_null(&type);
  }
  ngx_int_t rc = ngx_http_send_response(r, 406, &type, &body);
  ngx_http_finalize_request(r, rc);
  return NGX_DONE;
}

static ngx_int_t handle_request(ngx_http_request_t *r, int late) {
  cfg *c = CONF(r);
  if (c->late != late || r != r->main || r->internal)
    return NGX_DECLINED;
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
      c->trusted || r->request_line.len || r->internal ||
      r->err_status != 400 || !r->request_start || !(b = r->header_in) ||
      paused(now))
    return NGX_OK;
  if (r->request_start < b->start || r->request_start >= b->last)
    return NGX_OK;
  end = ngx_strlchr(r->request_start, b->last, ' ');
  if (!end || end == r->request_start || end - r->request_start > 32)
    return NGX_OK;
  for (u_char *s = r->request_start; s < end; s++) {
    if (*s >= 0x21 && *s <= 0x7e && ngx_strchr("()<>@,;:[]{}=", *s)) {
      k = address(r->connection->sockaddr);
      if (k.a | k.b) {
        count_event(now, METRIC_PROTOCOL);
        change(db, k, AUTO | PROTO, c->duration ? now + c->duration : 0, now);
      }
      break;
    }
  }
  return NGX_OK;
}
/* The core special response sets err_status and an unqualified text/html
 * type. An error_page redirect can retain err_status on a custom response. */
static void select_error_page(ngx_http_request_t *r, cfg *c) {
  ngx_http_headers_out_t *h = &r->headers_out;
  ngx_http_core_loc_conf_t *clcf;
  ngx_str_t *page;
  if (r != r->main || r->err_status >= PAGE_BASIC || !r->expect_tested ||
      h->content_length_n <= 0 || h->content_length || h->content_encoding ||
      h->content_type.len != sizeof("text/html") - 1 ||
      ngx_memcmp(h->content_type.data, "text/html", sizeof("text/html") - 1))
    return;
  if (r->internal) {
    clcf = ngx_http_get_module_loc_conf(r, ngx_http_core_module);
    if (r->error_page || clcf->recursive_error_pages)
      return;
  }
  if (!c->error_pages) {
    empty_error(r);
    return;
  }
  page = page_for(r, r->err_status);
  if (!page->len)
    return;
  h->content_length_n = page->len;
  ngx_str_set(&h->charset, "utf-8");
  /* Address inspection is complete before the output filters run. */
  ngx_http_set_ctx(r, page, ngx_http_honeypot_module);
}

static ngx_int_t error_body(ngx_http_request_t *r, ngx_chain_t *in) {
  ngx_str_t *page;
  ngx_buf_t *b;
  ngx_chain_t out;
  if (r->err_status < 400 || r->err_status >= PAGE_BASIC || !in ||
      r != r->main)
    return next_body(r, in);
  page = page_for(r, r->err_status);
  if (ngx_http_get_module_ctx(r, ngx_http_honeypot_module) != page)
    return next_body(r, in);
  ngx_http_set_ctx(r, NULL, ngx_http_honeypot_module);
  b = ngx_calloc_buf(r->pool);
  if (!b)
    return NGX_ERROR;
  b->pos = page->data;
  b->last = b->pos + page->len;
  b->memory = 1;
  b->last_buf = 1;
  b->last_in_chain = 1;
  out.buf = b;
  out.next = NULL;
  for (; in; in = in->next)
    in->buf->pos = in->buf->last;
  return next_body(r, &out);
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
  if (r->err_status >= 400)
    select_error_page(r, c);
  return next_header(r);
}
static ngx_int_t init(ngx_conf_t *cf) {
  ngx_http_core_main_conf_t *m =
      ngx_http_conf_get_module_main_conf(cf, ngx_http_core_module);
  cfg *mc = ngx_http_conf_get_module_main_conf(cf, ngx_http_honeypot_module);
  ngx_http_core_srv_conf_t **servers = m->servers.elts;
  ngx_http_handler_pt *h;
  ngx_module_t **module;
  ngx_uint_t i;
  for (i = 0; i < HP_H3_FILTERS; i++)
    hp_h3_filter_ctx[i] = -1;
  realip_module = NULL;
  moenet_module = NULL;
  for (module = cf->cycle->modules; *module; module++) {
    if ((*module)->type != NGX_HTTP_MODULE || (*module)->name == NULL)
      continue;
    if (ngx_strcmp((*module)->name, "ngx_http_realip_module") == 0)
      realip_module = *module;
    if (ngx_strcmp((*module)->name, "ngx_http_moenet_module") == 0)
      moenet_module = *module;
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
  for (i = 0; i < m->servers.nelts; i++) {
    cfg *c = servers[i]->ctx->srv_conf[ngx_http_honeypot_module.ctx_index];
    if (!c->error_pages)
      continue;
    if (prepare_pages(cf, mc) != NGX_OK)
      return NGX_ERROR;
    next_body = ngx_http_top_body_filter;
    ngx_http_top_body_filter = error_body;
    break;
  }
  next_header = ngx_http_top_header_filter;
  ngx_http_top_header_filter = filter;
  return NGX_OK;
}
static ngx_int_t worker(ngx_cycle_t *cycle) {
  cfg *c = ngx_http_cycle_get_module_main_conf(cycle, ngx_http_honeypot_module);
  if (!c)
    return NGX_OK;
  if (c->pause_path.len) {
    int fd = open((char *)c->pause_path.data, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    struct stat st;
    void *p = MAP_FAILED;
    if (fd >= 0) {
      if (!fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_size == 4)
        p = mmap(NULL, 4, PROT_READ, MAP_SHARED, fd, 0);
      close(fd);
    }
    if (p == MAP_FAILED) {
      ngx_log_error(NGX_LOG_ALERT, cycle->log, 0,
                    "honeypot pause file unavailable: %V", &c->pause_path);
    } else {
      pause_until = p;
    }
  }
  if (c->metrics_path.len) {
    metrics = open_metrics((char *)c->metrics_path.data);
    if (!metrics)
      ngx_log_error(NGX_LOG_ALERT, cycle->log, 0,
                    "honeypot metrics unavailable: %V", &c->metrics_path);
  }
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
