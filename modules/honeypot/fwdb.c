#include <sqlite3.h>
#include <stddef.h>
#include <stdint.h>
static sqlite3 *db;
static int version;
int read_bans(const char *name, int force, void *ctx,
              void (*emit)(void *, const unsigned char *, uint64_t)) {
  sqlite3_stmt *s = NULL;
  int rc;
  if (!db && sqlite3_open_v2(name, &db, SQLITE_OPEN_READONLY, NULL))
    return -1;
  if (sqlite3_prepare_v2(db, "PRAGMA data_version", -1, &s, NULL))
    return -1;
  if (sqlite3_step(s) != SQLITE_ROW) {
    sqlite3_finalize(s);
    return -1;
  }
  int next = sqlite3_column_int(s, 0);
  sqlite3_finalize(s);
  if (!force && next == version)
    return 0;
  if (sqlite3_prepare_v2(db,
                         "SELECT addr,expires FROM bans WHERE flags IN (9,25)",
                         -1, &s, NULL))
    return -1;
  while ((rc = sqlite3_step(s)) == SQLITE_ROW) {
    if (sqlite3_column_bytes(s, 0) != 16) {
      sqlite3_finalize(s);
      return -1;
    }
    emit(ctx, sqlite3_column_blob(s, 0), sqlite3_column_int64(s, 1));
  }
  sqlite3_finalize(s);
  if (rc != SQLITE_DONE)
    return -1;
  version = next;
  return 1;
}
