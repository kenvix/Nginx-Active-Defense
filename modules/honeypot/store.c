#include "table.h"
#include <arpa/inet.h>
#include <fcntl.h>
#include <signal.h>
#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
static volatile sig_atomic_t stopping;
static void stop_service(int signo) {
  (void)signo;
  stopping = 1;
}
int stopped(void) { return stopping; }
int backup_db(const char *file, const char *dest) {
  sqlite3 *source = NULL, *target = NULL;
  sqlite3_backup *backup = NULL;
  int result = 1;
  if (sqlite3_open_v2(file, &source, SQLITE_OPEN_READONLY, NULL) != SQLITE_OK)
    goto finish;
  int fd = open(dest, O_CREAT | O_EXCL | O_WRONLY, 0600);
  if (fd < 0)
    goto finish;
  close(fd);
  if (sqlite3_open_v2(dest, &target, SQLITE_OPEN_READWRITE, NULL) != SQLITE_OK)
    goto finish;
  backup = sqlite3_backup_init(target, "main", source, "main");
  if (backup) {
    int rc;
    do {
      rc = sqlite3_backup_step(backup, 512);
    } while (rc == SQLITE_OK);
    int done = sqlite3_backup_finish(backup);
    if (rc == SQLITE_DONE && done == SQLITE_OK)
      result = 0;
  }
finish:
  sqlite3_close(source);
  sqlite3_close(target);
  return result;
}
static sqlite3 *db;
static sqlite3_stmt *insert_ban, *remove_ban;
static table *t;
int report_ip(const unsigned char *bytes) {
  ip key;
  unsigned now = (unsigned)time(NULL);
  memcpy(&key, bytes, sizeof(key));
  return change(t, key, AUTO, now + 3600, now);
}
static unsigned saved;
static int pending = 1;
int storage_ready(void) { return !pending; }
static void printip(ip k, char *s) {
  if (IN6_IS_ADDR_V4MAPPED((struct in6_addr *)&k))
    inet_ntop(AF_INET, (char *)&k + 12, s, 46);
  else
    inet_ntop(AF_INET6, &k, s, 46);
}
int start(const char *file, const char *path, unsigned cap, int create) {
  sqlite3_stmt *st = NULL;
  unsigned now = time(NULL);
  t = attach_table(path, cap);
  if (!t)
    return 1;
  if (sqlite3_open_v2(file, &db,
                      SQLITE_OPEN_READWRITE | (create ? SQLITE_OPEN_CREATE : 0),
                      NULL))
    return 2;
  int lock_fd = open(file, O_RDONLY | O_NOFOLLOW);
  if (lock_fd < 0 || flock(lock_fd, LOCK_EX | LOCK_NB))
    return 9;
  signal(SIGTERM, stop_service);
  signal(SIGINT, stop_service);
  if (sqlite3_exec(db, "PRAGMA journal_mode=WAL;PRAGMA synchronous=FULL;", NULL,
                   NULL, NULL))
    return 3;
  if (create &&
      sqlite3_exec(
          db,
          "CREATE TABLE IF NOT EXISTS bans(slot INTEGER PRIMARY KEY,addr "
          "BLOB,flags INTEGER,expires INTEGER,touched INTEGER)",
          NULL, NULL, NULL))
    return 4;
  if (sqlite3_prepare_v2(
          db, "SELECT addr,flags,expires,touched FROM bans ORDER BY touched",
          -1, &st, NULL))
    return 5;
  if (!t->changes) {
    int rc;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
      ip k;
      unsigned f = sqlite3_column_int(st, 1), exp = sqlite3_column_int64(st, 2);
      if (sqlite3_column_bytes(st, 0) != 16)
        return 6;
      if (exp && exp <= now)
        continue;
      memcpy(&k, sqlite3_column_blob(st, 0), 16);
      if (change(t, k, f, exp, sqlite3_column_int64(st, 3)))
        return 7;
    }
    if (rc != SQLITE_DONE)
      return 8;
  }
  sqlite3_finalize(st);
  return 0;
}
int sync_db(void) {
  unsigned seq = t->seq, n = t->changes, now = time(NULL);
  sqlite3_stmt *st = NULL, *insert = NULL, *remove = NULL;
  if (!pending && n == saved)
    return 0;
  if (seq & 1) {
    prepare(t, now);
    return 0;
  }
  if (sqlite3_exec(db, "BEGIN IMMEDIATE", NULL, NULL, NULL))
    return -1;
  if (pending && sqlite3_exec(db, "DELETE FROM bans", NULL, NULL, NULL))
    goto fail;
  if ((!insert_ban &&
       sqlite3_prepare_v2(db, "INSERT OR REPLACE INTO bans VALUES(?,?,?,?,?)",
                          -1, &insert_ban, NULL)) ||
      (!remove_ban &&
       sqlite3_prepare_v2(db, "DELETE FROM bans WHERE slot=?", -1,
                          &remove_ban, NULL)))
    goto fail;
  insert = insert_ban;
  remove = remove_ban;
  for (unsigned b = 0; b <= (t->cap + 4096) / 32; b++) {
    /* An unchanged word needs no read-modify-write cache-line transfer.
     * A concurrent update also increments changes and is saved next time. */
    if (!pending && !atomic_load_explicit(&t->dirty[b], memory_order_relaxed))
      continue;
    unsigned mask = atomic_exchange(&t->dirty[b], 0);
    if (pending)
      mask = ~0U;
    while (mask) {
      unsigned i = b * 32 + __builtin_ctz(mask);
      mask &= mask - 1;
      if (!i || i > t->cap + 4096)
        continue;
      row_snapshot row;
      if (!snapshot_row(t, i, &row))
        goto fail;
      unsigned f = row.flags, e = row.until, ts = row.touched;
      ip k = row.key;
      if (e && e <= now)
        f = 0;
      if (!f && pending)
        continue;
      st = f ? insert : remove;
      sqlite3_reset(st);
      sqlite3_bind_int(st, 1, i);
      if (f) {
        sqlite3_bind_blob(st, 2, &k, 16, SQLITE_TRANSIENT);
        sqlite3_bind_int(st, 3, f);
        sqlite3_bind_int64(st, 4, e);
        sqlite3_bind_int64(st, 5, ts);
      }
      if (sqlite3_step(st) != SQLITE_DONE)
        goto fail;
      st = NULL;
    }
  }
  sqlite3_reset(insert);
  sqlite3_reset(remove);
  if (sqlite3_exec(db, "COMMIT", NULL, NULL, NULL))
    goto fail;
  pending = 0;
  saved = n;
  prepare(t, now);
  return 0;
fail:
  sqlite3_finalize(insert_ban);
  sqlite3_finalize(remove_ban);
  insert_ban = remove_ban = NULL;
  sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
  pending = 1;
  return -1;
}
static void format_time_utc(unsigned stamp, char out[20]) {
  time_t seconds = stamp;
  struct tm utc;
  if (!gmtime_r(&seconds, &utc) ||
      !strftime(out, 20, "%Y-%m-%d %H:%M:%S", &utc))
    strcpy(out, "-");
}

static void show_status(table *x, unsigned now) {
  unsigned manual = 0, white = 0;
  for (unsigned i = x->cap + 1; i <= x->cap + 4096; i++) {
    unsigned flags = x->rows[i].flags, until = x->rows[i].until;
    if (until && until <= now)
      continue;
    manual += !!(flags & MANUAL);
    white += !!(flags & WHITE);
  }
  unsigned used = x->used;
  printf("自动封禁占用  %10u / %u  (%.4f%%)\n"
         "手动封禁      %10u\n"
         "白名单        %10u\n"
         "变更次数      %10u\n",
         used, x->cap, 100.0 * used / x->cap, manual, white, x->changes);
}

static void show_list(table *x, unsigned now, int raw) {
  unsigned count = 0;
  int width = 15;
  if (!raw) {
    for (unsigned i = 1; i <= x->cap + 4096; i++) {
      item *r = x->rows + i;
      if (!r->flags || (r->until && r->until <= now))
        continue;
      char addr[46];
      printip((ip){r->a, r->b}, addr);
      int len = (int)strlen(addr);
      if (len > width)
        width = len;
      if (width >= 39)
        break;
    }
    printf("时间均为 UTC  ·  可同步表示该记录符合宿主机防火墙的同步条件\n"
           "IP 地址%*s  类型      可同步    到期时间             最近活动\n",
           width - 7, "");
  }
  for (unsigned i = 1; i <= x->cap + 4096; i++) {
    item *r = x->rows + i;
    unsigned flags = r->flags;
    if (!flags)
      continue;
    unsigned until = r->until, touched = r->time;
    if (until && until <= now)
      continue;
    char addr[46], expires[20], activity[20];
    printip((ip){r->a, r->b}, addr);
    if (raw) {
      printf("%s flags=%u expires=%u touched=%u\n", addr, flags, until, touched);
      continue;
    }
    const char *type = flags & WHITE ? "白名单  " :
                       flags & MANUAL ? "手动封禁" :
                       flags & PROTO ? "协议封禁" : "自动封禁";
    if (until)
      format_time_utc(until, expires);
    format_time_utc(touched, activity);
    printf("%-*s  %s  %s        %s  %s\n", width, addr, type,
           flags & HOST ? "是" : "否", until ? expires : "永久               ",
           activity);
    count++;
  }
  if (!raw)
    printf("共 %u 条有效记录\n", count);
}

int control(const char *path, const char *command, const char *value,
            unsigned seconds) {
  if (!strcmp(command, "pause") || !strcmp(command, "resume") ||
      !strcmp(command, "pause-status")) {
    const char *file = getenv("HP_PAUSE_FILE");
    int write_mode = strcmp(command, "pause-status") != 0;
    int fd = file ? open(file, O_NOFOLLOW | O_NONBLOCK |
                         (write_mode ? O_RDWR : O_RDONLY)) : -1;
    struct stat st;
    if (fd < 0 || fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_size != 4) {
      if (fd >= 0)
        close(fd);
      fprintf(stderr, "请设置 HP_PAUSE_FILE 指向 Nginx 的暂停文件\n");
      return 2;
    }
    _Atomic uint32_t *deadline = mmap(NULL, 4, PROT_READ |
        (write_mode ? PROT_WRITE : 0), MAP_SHARED, fd, 0);
    close(fd);
    if (deadline == MAP_FAILED)
      return 2;
    if (write_mode)
      *deadline = !strcmp(command, "resume") ? 0 : time(NULL) + atoi(value);
    printf("pause_until=%u\n", (unsigned)*deadline);
    munmap(deadline, 4);
    return 0;
  }
  table *x = attach_table(path, 0);
  ip k = {0, 0};
  unsigned now = time(NULL), f = 0;
  if (!x)
    return 2;
  if (!strcmp(command, "status")) {
    if (!strcmp(value, "--raw"))
      printf("automatic=%u capacity=%u changes=%u\n", x->used, x->cap,
             x->changes);
    else
      show_status(x, now);
    return 0;
  }
  if (!strcmp(command, "unban-all")) {
    printf("removed=%u\n", unban_all(x));
    return 0;
  }
  if (!strcmp(command, "list")) {
    show_list(x, now, !strcmp(value, "--raw"));
    return 0;
  }
  if (inet_pton(AF_INET, value, (char *)&k + 12) == 1) {
    ((char *)&k)[10] = ((char *)&k)[11] = -1;
  } else if (inet_pton(AF_INET6, value, &k) != 1)
    return 3;
  if (!strcmp(command, "check")) {
    printf("%u\n", lookup(x, k, now, 0));
    return 0;
  }
  if (!strcmp(command, "ban"))
    f = MANUAL;
  else if (!strcmp(command, "allow"))
    f = WHITE;
  else if (strcmp(command, "unban"))
    return 4;
  if (seconds > UINT32_MAX - now)
    return 5;
  return change(x, k, f, seconds ? seconds + now : 0, now);
}
