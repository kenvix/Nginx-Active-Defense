#pragma once
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
typedef struct {
  uint64_t a, b;
} ip;
typedef struct {
  ip key;
  unsigned flags, until, touched;
} row_snapshot;
typedef struct {
  _Atomic uint64_t a, b;
  _Atomic unsigned time, until, flags, next;
} item;
enum { AUTO = 1, MANUAL = 2, WHITE = 4, HOST = 8, PROTO = 16 };
#define BUCKETS 1048576
typedef struct {
  uint64_t magic;
  pthread_mutex_t lock;
  _Atomic unsigned seq;
  unsigned cap, free_head, heap_len, expiry_len, serial;
  _Atomic unsigned used, candidate;
  _Atomic unsigned dirty[65536], changes;
  _Atomic unsigned heads[BUCKETS];
  item rows[];
} table;
table *attach_table(const char *, unsigned);
unsigned lookup(table *, ip, unsigned, int);
int change(table *, ip, unsigned, unsigned, unsigned);
void prepare(table *, unsigned);
unsigned unban_all(table *);
int snapshot_row(table *, unsigned, row_snapshot *);
