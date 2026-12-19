#include "table.h"
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#define MAGIC 0x48504f540006ULL
uint32_t hp_pause_get(_Atomic uint32_t *deadline) {
  return atomic_load_explicit(deadline, memory_order_relaxed);
}
void hp_pause_set(_Atomic uint32_t *deadline, uint32_t value) {
  atomic_store_explicit(deadline, value, memory_order_relaxed);
}
typedef struct {
  unsigned slot, time, pos, order;
} rank_t;
static rank_t *ranks(table *t) { return (rank_t *)(t->rows + t->cap + 4097); }
static size_t bytes(unsigned cap) {
  return sizeof(table) + (cap + 4097ULL) * sizeof(item) +
         (cap + 1ULL) * 2 * sizeof(rank_t);
}
static int before(rank_t *q, unsigned a, unsigned b) {
  return q[a].time < q[b].time ||
         (q[a].time == q[b].time && (int32_t)(q[a].order - q[b].order) < 0);
}
static void fix(rank_t *q, unsigned len, unsigned n) {
  while (n && n <= len) {
    unsigned j = n;
    if (n > 1 && before(q, n, n / 2))
      j = n / 2;
    else {
      if (2 * n <= len && before(q, 2 * n, j))
        j = 2 * n;
      if (2 * n + 1 <= len && before(q, 2 * n + 1, j))
        j = 2 * n + 1;
    }
    if (j == n)
      break;
    unsigned s = q[n].slot, v = q[n].time, o = q[n].order;
    q[n].order = q[j].order;
    q[j].order = o;
    q[n].slot = q[j].slot;
    q[n].time = q[j].time;
    q[j].slot = s;
    q[j].time = v;
    q[s].pos = j;
    q[q[n].slot].pos = n;
    n = j;
  }
}
static void enqueue(table *t, unsigned slot) {
  rank_t *q = ranks(t);
  unsigned n = ++t->heap_len;
  q[n].slot = slot;
  q[n].time = t->rows[slot].time;
  q[slot].pos = n;
  q[n].order = ++t->serial;
  fix(q, t->heap_len, n);
  if (t->rows[slot].until) {
    q += t->cap + 1;
    n = ++t->expiry_len;
    q[n].slot = slot;
    q[n].time = t->rows[slot].until;
    q[n].order = t->serial;
    q[slot].pos = n;
    fix(q, t->expiry_len, n);
  }
}
static void dequeue(table *t, unsigned slot) {
  rank_t *q = ranks(t);
  unsigned n = q[slot].pos, m = t->heap_len--;
  q[n].slot = q[m].slot;
  q[n].time = q[m].time;
  q[q[n].slot].pos = n;
  q[n].order = q[m].order;
  fix(q, t->heap_len, n);
  if (t->rows[slot].until) {
    q += t->cap + 1;
    n = q[slot].pos;
    m = t->expiry_len--;
    q[n].slot = q[m].slot;
    q[n].time = q[m].time;
    q[n].order = q[m].order;
    q[q[n].slot].pos = n;
    fix(q, t->expiry_len, n);
  }
}
static unsigned bucket(ip k) {
  uint64_t v = k.a ^ (k.b * 0x9e3779b97f4a7c15ULL);
  v ^= v >> 32;
  v *= 0xd6e8feb86659fd93ULL;
  return (v ^ (v >> 32)) & (BUCKETS - 1);
}
table *attach_table(const char *path, unsigned cap) {
  int fd = open(path, O_RDWR | O_NOFOLLOW | (cap ? O_CREAT : 0), 0660);
  struct stat st;
  table *t = NULL;
  size_t size;
  if (fd < 0)
    return NULL;
  if (cap > 2000000)
    goto out;
  if (flock(fd, LOCK_EX) || fstat(fd, &st) || !S_ISREG(st.st_mode))
    goto out;
  if (!st.st_size && cap) {
    st.st_size = bytes(cap);
    if (posix_fallocate(fd, 0, st.st_size))
      goto out;
  }
  size = st.st_size;
  if (size < sizeof(table))
    goto out;
  t = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  if (t == MAP_FAILED) {
    t = NULL;
    goto out;
  }
  if (!t->magic && cap && size == bytes(cap)) {
    pthread_mutexattr_t m;
    pthread_mutexattr_init(&m);
    pthread_mutexattr_setpshared(&m, PTHREAD_PROCESS_SHARED);
    pthread_mutexattr_setrobust(&m, PTHREAD_MUTEX_ROBUST);
    pthread_mutex_init(&t->lock, &m);
    pthread_mutexattr_destroy(&m);
    t->cap = cap;
    t->magic = MAGIC;
  }
  if (t->magic != MAGIC || size != bytes(t->cap) || (cap && cap != t->cap)) {
    munmap(t, size);
    t = NULL;
  }
out:
  flock(fd, LOCK_UN);
  close(fd);
  return t;
}
static void mark(table *t, unsigned i) {
  atomic_fetch_or(&t->dirty[(i / 32) % 65536], 1U << (i % 32));
  atomic_fetch_add(&t->changes, 1);
}
static void lock_table(table *t);
static void copy_row(item *r, row_snapshot *out) {
  out->key = (ip){r->a, r->b};
  out->flags = r->flags;
  out->until = r->until;
  out->touched = r->time;
}
int snapshot_row(table *t, unsigned i, row_snapshot *out) {
  if (!i || i > t->cap + 4096)
    return 0;
  for (int attempt = 0; attempt < 8; attempt++) {
    unsigned seq = t->seq;
    if (seq & 1)
      continue;
    copy_row(t->rows + i, out);
    if (seq == t->seq)
      return 1;
  }
  lock_table(t);
  copy_row(t->rows + i, out);
  pthread_mutex_unlock(&t->lock);
  return 1;
}
static unsigned find_ip(table *t, ip k) {
  unsigned i = t->heads[bucket(k)], left = t->cap + 4096;
  while (i && left--) {
    item *r = t->rows + i;
    if (r->a == k.a && r->b == k.b)
      return i;
    i = r->next;
  }
  return 0;
}
unsigned lookup(table *t, ip k, unsigned now, int touch) {
  unsigned s, i, f, last;
  item *r;
  for (int n = 0; n < 8; n++) {
    s = t->seq;
    if (s & 1)
      continue;
    i = find_ip(t, k);
    r = t->rows + i;
    f = r->flags;
    if (r->until && r->until <= now)
      f = 0;
    last = r->time;
    if (t->seq != s)
      continue;
    if (touch && (f & AUTO) && !(f & PROTO) && now >= last + 60 &&
        atomic_compare_exchange_strong(&r->time, &last, now))
      mark(t, i);
    return f;
  }
  lock_table(t);
  i = find_ip(t, k);
  r = t->rows + i;
  f = (r->until && r->until <= now) ? 0 : r->flags;
  pthread_mutex_unlock(&t->lock);
  return f;
}
static void lock_table(table *t) {
  int rc = pthread_mutex_lock(&t->lock);
  if (rc == EOWNERDEAD) {
    t->seq |= 1U;
    for (unsigned b = 0; b < BUCKETS; b++)
      t->heads[b] = 0;
    t->used = 0;
    t->heap_len = 0;
    t->expiry_len = 0;
    for (unsigned i = 1; i <= t->cap + 4096; i++) {
      item *r = t->rows + i;
      if (!r->flags)
        continue;
      unsigned b = bucket((ip){r->a, r->b});
      r->next = t->heads[b];
      t->heads[b] = i;
      if (i <= t->cap) {
        t->used++;
        enqueue(t, i);
      }
    }
    t->seq &= ~1U;
    pthread_mutex_consistent(&t->lock);
  } else if (rc)
    abort();
}
static void drop(table *t, unsigned i) {
  item *r = t->rows + i;
  _Atomic unsigned *p = &t->heads[bucket((ip){r->a, r->b})];
  while (*p && *p != i)
    p = &t->rows[*p].next;
  if (*p)
    *p = r->next;
  r->flags = 0;
  mark(t, i);
  if (i <= t->cap) {
    dequeue(t, i);
    t->used--;
    t->free_head = i - 1;
  }
}
unsigned unban_all(table *t) {
  unsigned removed = 0, end = t->cap + 4097;
  /* Bound writer lock time even when the automatic table is full. */
  for (unsigned first = 1; first < end; first += 256) {
    lock_table(t);
    unsigned before = removed;
    for (unsigned i = first; i < first + 256 && i < end; i++) {
      unsigned flags = t->rows[i].flags;
      if (!(flags & (AUTO | MANUAL)) || (flags & WHITE))
        continue;
      if (removed == before)
        t->seq++;
      drop(t, i);
      removed++;
    }
    if (removed != before)
      t->seq++;
    pthread_mutex_unlock(&t->lock);
  }
  return removed;
}
static unsigned oldest(table *t, unsigned now) {
  rank_t *q = ranks(t);
  rank_t *expires = q + t->cap + 1;
  if (t->expiry_len && expires[1].time <= now)
    return expires[1].slot;
  for (unsigned j = 0; j < 32; j++) {
    unsigned i = q[1].slot;
    item *r = t->rows + i;
    if ((r->until && r->until <= now) || r->time == q[1].time)
      return i;
    q[1].time = r->time;
    fix(q, t->heap_len, 1);
  }
  return q[1].slot;
}
void prepare(table *t, unsigned now) {
  if ((t->seq & 1) || t->used >= t->cap) {
    lock_table(t);
    if (t->heap_len)
      oldest(t, now);
    pthread_mutex_unlock(&t->lock);
  }
}
int change(table *t, ip k, unsigned f, unsigned until, unsigned now) {
  unsigned i, b, prev;
  int result = 0;
  lock_table(t);
  i = find_ip(t, k);
  prev = t->rows[i].flags;
  if ((f & AUTO) && (prev & WHITE) &&
      (!t->rows[i].until || t->rows[i].until > now))
    goto done;
  if ((f & AUTO) && prev && (!t->rows[i].until || t->rows[i].until > now)) {
    if (!(prev & PROTO) || !(f & PROTO))
      goto done;
    if ((prev & HOST) || now <= t->rows[i].time + 600)
      f |= HOST;
    until = t->rows[i].until;
  }
  if ((f & AUTO) && i > t->cap) {
    t->seq++;
    drop(t, i);
    t->seq++;
    i = 0;
  }
  if (!f && !i)
    goto done;
  if (f && !(f & AUTO) && i <= t->cap) {
    unsigned j = t->cap + 1;
    while (j <= t->cap + 4096 && t->rows[j].flags)
      j++;
    if (j > t->cap + 4096) {
      result = -1;
      goto done;
    }
    t->seq++;
    if (i)
      drop(t, i);
    i = j;
  } else {
    if (!i && t->used == t->cap) {
      i = oldest(t, now);
    }
    t->seq++;
    if (i)
      drop(t, i);
    if (f && (f & AUTO) && !i) {
      do {
        i = t->free_head % t->cap + 1;
        t->free_head = i;
      } while (t->rows[i].flags);
    }
  }
  if (f) {
    item *r = t->rows + i;
    b = bucket(k);
    r->a = k.a;
    r->b = k.b;
    r->time = now;
    r->until = until;
    r->next = t->heads[b];
    r->flags = f;
    t->heads[b] = i;
    mark(t, i);
    if (i <= t->cap) {
      t->used++;
      enqueue(t, i);
    }
  }
  t->seq++;
done:
  pthread_mutex_unlock(&t->lock);
  return result;
}
