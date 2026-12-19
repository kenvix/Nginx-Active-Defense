#include "table.h"
#include <sqlite3.h>
#include <stdatomic.h>
#include <string.h>
#include <unistd.h>

static _Atomic int fail_commit;
static _Atomic unsigned failed_commits;

int __real_sqlite3_exec(sqlite3 *, const char *, int (*)(void *, int, char **, char **),
                       void *, char **);

int __wrap_sqlite3_exec(sqlite3 *db, const char *sql,
                        int (*callback)(void *, int, char **, char **),
                        void *context, char **error) {
  if (sql && !strcmp(sql, "COMMIT") && atomic_exchange(&fail_commit, 0)) {
    atomic_fetch_add(&failed_commits, 1);
    return SQLITE_BUSY;
  }
  return __real_sqlite3_exec(db, sql, callback, context, error);
}

void test_fail_commit(void) { atomic_store(&fail_commit, 1); }
unsigned test_failed_commits(void) { return atomic_load(&failed_commits); }
unsigned test_sequence(table *t) { return atomic_load(&t->seq); }

void test_abandon_lock(table *t) {
  if (pthread_mutex_lock(&t->lock))
    _exit(2);
  atomic_fetch_or(&t->seq, 1U);
  _exit(0);
}
