#include "table.h"
#include <arpa/inet.h>
#include <fcntl.h>
#include <signal.h>
#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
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
static table *t;
static unsigned saved;
static int pending = 1;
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
  if (sqlite3_prepare_v2(db, "INSERT OR REPLACE INTO bans VALUES(?,?,?,?,?)",
                         -1, &insert, NULL) ||
      sqlite3_prepare_v2(db, "DELETE FROM bans WHERE slot=?", -1, &remove,
                         NULL))
    goto fail;
  for (unsigned b = 0; b <= (t->cap + 4096) / 32; b++) {
    unsigned mask = atomic_exchange(&t->dirty[b], 0);
    if (pending)
      mask = ~0U;
    while (mask) {
      unsigned i = b * 32 + __builtin_ctz(mask);
      mask &= mask - 1;
      if (!i || i > t->cap + 4096)
        continue;
      item *r = t->rows + i;
      unsigned f, e, ts;
      ip k;
      do {
        seq = t->seq;
        f = r->flags;
        e = r->until;
        ts = r->time;
        k = (ip){r->a, r->b};
        if (seq & 1) {
          prepare(t, now);
          seq = 1;
        }
      } while ((seq & 1) || seq != t->seq);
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
  if (sqlite3_exec(db, "COMMIT", NULL, NULL, NULL))
    goto fail;
  sqlite3_finalize(insert);
  sqlite3_finalize(remove);
  pending = 0;
  saved = n;
  prepare(t, now);
  return 0;
fail:
  sqlite3_finalize(insert);
  sqlite3_finalize(remove);
  sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
  pending = 1;
  return -1;
}
int control(const char *path, const char *command, const char *value,
            unsigned seconds) {
  table *x = attach_table(path, 0);
  ip k = {0, 0};
  unsigned now = time(NULL), f = 0;
  if (!x)
    return 2;
  if (!strcmp(command, "status")) {
    printf("automatic=%u capacity=%u changes=%u\n", x->used, x->cap,
           x->changes);
    return 0;
  }
  if (!strcmp(command, "unban-all")) {
    printf("removed=%u\n", unban_all(x));
    return 0;
  }
  if (!strcmp(command, "list")) {
    for (unsigned i = 1; i <= x->cap + 4096; i++) {
      item *r = x->rows + i;
      if (!r->flags || (r->until && r->until <= now))
        continue;
      char s[46];
      printip((ip){r->a, r->b}, s);
      printf("%s flags=%u expires=%u touched=%u\n", s, r->flags, r->until,
             r->time);
    }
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
