#include "table.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define CAPACITY 1000000U
#define EXTRA_BANS 10000U
#define BASE_TIME 100000U
#define THROUGHPUT_OPS 200000U
#define P99_SAMPLES 20000U

static volatile uint64_t benchmark_sink;
static int ipv4_mapped_keys;

static void require(int condition, const char *message) {
    if (!condition) {
        fprintf(stderr, "FAIL: %s\n", message);
        exit(EXIT_FAILURE);
    }
}

static ip key_for(uint64_t id) {
    if (ipv4_mapped_keys) {
        ip key = {0, 0};
        uint32_t address = UINT32_C(0x0a000000) + (uint32_t)id;
        unsigned char *bytes = (unsigned char *)&key;
        bytes[10] = 0xff;
        bytes[11] = 0xff;
        bytes[12] = (unsigned char)(address >> 24);
        bytes[13] = (unsigned char)(address >> 16);
        bytes[14] = (unsigned char)(address >> 8);
        bytes[15] = (unsigned char)address;
        return key;
    }
    return (ip){id + 1U, UINT64_C(0x4e48505461626c65)};
}

static uint64_t monotonic_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        perror("clock_gettime");
        exit(EXIT_FAILURE);
    }
    return (uint64_t)ts.tv_sec * UINT64_C(1000000000) + (uint64_t)ts.tv_nsec;
}

static unsigned bucket_for(ip key) {
    uint64_t value = key.a ^ (key.b * UINT64_C(0x9e3779b97f4a7c15));
    value ^= value >> 32;
    value *= UINT64_C(0xd6e8feb86659fd93);
    return (unsigned)((value ^ (value >> 32)) & (BUCKETS - 1));
}

static item *find_item(table *t, ip key) {
    unsigned index = atomic_load(&t->heads[bucket_for(key)]);
    unsigned remaining = t->cap + 4096U;
    while (index && remaining--) {
        item *row = &t->rows[index];
        if (atomic_load(&row->a) == key.a && atomic_load(&row->b) == key.b) {
            return row;
        }
        index = atomic_load(&row->next);
    }
    return NULL;
}

static uint64_t next_random(uint64_t *state) {
    uint64_t x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    return x;
}

static int compare_u64(const void *left, const void *right) {
    uint64_t a = *(const uint64_t *)left;
    uint64_t b = *(const uint64_t *)right;
    return (a > b) - (a < b);
}

static double run_throughput(table *t, int hits, unsigned operations) {
    uint64_t state = hits ? UINT64_C(0x123456789abcdef) : UINT64_C(0xfedcba987654321);
    uint64_t start = monotonic_ns();
    unsigned failures = 0;
    for (unsigned i = 0; i < operations; ++i) {
        uint64_t random = next_random(&state) % CAPACITY;
        uint64_t id = hits ? 10000U + random : 3000000U + random;
        unsigned flags = lookup(t, key_for(id), BASE_TIME + 121U, 0);
        if (hits ? flags != AUTO : flags != 0U) {
            failures++;
        }
        benchmark_sink += flags + id;
    }
    uint64_t elapsed = monotonic_ns() - start;
    require(failures == 0, hits ? "hit throughput lookup returned an unexpected result"
                                : "miss throughput lookup returned an unexpected result");
    return (double)operations * 1e9 / (double)elapsed;
}

static uint64_t run_p99(table *t, int hits) {
    uint64_t *latencies = malloc(sizeof(*latencies) * P99_SAMPLES);
    require(latencies != NULL, "could not allocate latency samples");

    uint64_t state = hits ? UINT64_C(0x13579bdf2468ace) : UINT64_C(0xeca8642fdb97531);
    unsigned failures = 0;
    for (unsigned i = 0; i < P99_SAMPLES; ++i) {
        uint64_t random = next_random(&state) % CAPACITY;
        uint64_t id = hits ? 10000U + random : 3000000U + random;
        uint64_t start = monotonic_ns();
        unsigned flags = lookup(t, key_for(id), BASE_TIME + 121U, 0);
        latencies[i] = monotonic_ns() - start;
        if (hits ? flags != AUTO : flags != 0U) {
            failures++;
        }
        benchmark_sink += flags + id;
    }
    require(failures == 0, hits ? "hit p99 sample returned an unexpected result"
                                : "miss p99 sample returned an unexpected result");

    qsort(latencies, P99_SAMPLES, sizeof(*latencies), compare_u64);
    uint64_t p99 = latencies[(P99_SAMPLES * 99U + 99U) / 100U - 1U];
    free(latencies);
    return p99;
}

int main(int argc, char **argv) {
    require(argc == 2 || argc == 3,
            "usage: bench <shared-table-path> [ipv4-mapped]");
    if (argc == 3) {
        require(strcmp(argv[2], "ipv4-mapped") == 0, "unknown key mode");
        ipv4_mapped_keys = 1;
    }
    table *t = attach_table(argv[1], CAPACITY);
    require(t != NULL, "attach_table failed");
    require(atomic_load(&t->used) == 0U, "benchmark table must start empty");

    ip manual_key = key_for(2000000U);
    ip white_key = key_for(2000001U);
    require(change(t, manual_key, MANUAL, 0U, BASE_TIME) == 0, "manual ban insertion failed");
    require(change(t, white_key, WHITE, 0U, BASE_TIME) == 0, "white entry insertion failed");
    require(lookup(t, manual_key, BASE_TIME, 0) == MANUAL, "manual entry was not retained");
    require(lookup(t, white_key, BASE_TIME, 0) == WHITE, "white entry was not retained");
    require(change(t, manual_key, AUTO, UINT32_MAX, BASE_TIME) == 0, "manual protection check failed");
    require(change(t, white_key, AUTO, UINT32_MAX, BASE_TIME) == 0, "white protection check failed");
    require(lookup(t, manual_key, BASE_TIME, 0) == MANUAL, "automatic ban replaced a manual entry");
    require(lookup(t, white_key, BASE_TIME, 0) == WHITE, "automatic ban replaced a white entry");

    uint64_t write_start = monotonic_ns();
    for (unsigned i = 0; i < CAPACITY; ++i) {
        require(change(t, key_for(i), AUTO, UINT32_MAX, BASE_TIME) == 0,
                "automatic ban insertion failed before capacity");
    }
    uint64_t fill_ns = monotonic_ns() - write_start;
    require(atomic_load(&t->used) == CAPACITY, "table did not reach one million automatic bans");

    write_start = monotonic_ns();
    for (unsigned i = CAPACITY; i < CAPACITY + EXTRA_BANS; ++i) {
        require(change(t, key_for(i), AUTO, UINT32_MAX, BASE_TIME) == 0,
                "automatic ban insertion failed during eviction run");
    }
    uint64_t eviction_ns = monotonic_ns() - write_start;
    require(atomic_load(&t->used) == CAPACITY, "used count changed after full-table evictions");
    for (unsigned i = 0; i < EXTRA_BANS; ++i) {
        require(lookup(t, key_for(i), BASE_TIME, 0) == 0U, "one of the first ten thousand bans was not evicted");
    }
    require(lookup(t, key_for(EXTRA_BANS), BASE_TIME, 0) == AUTO,
            "the first ban outside the ten thousand evictions was evicted");
    require(lookup(t, key_for(CAPACITY + EXTRA_BANS - 1U), BASE_TIME, 0) == AUTO,
            "the newest automatic ban was not retained");
    require(lookup(t, manual_key, BASE_TIME, 0) == MANUAL, "manual entry was evicted by automatic bans");
    require(lookup(t, white_key, BASE_TIME, 0) == WHITE, "white entry was evicted by automatic bans");

    ip touch_key = key_for(500000U);
    item *touch_row = find_item(t, touch_key);
    require(touch_row != NULL, "touch test automatic ban was not found");
    require(atomic_load(&touch_row->time) == BASE_TIME, "touch test began with an unexpected timestamp");
    require(lookup(t, touch_key, BASE_TIME + 59U, 1) == AUTO, "touch lookup at 59 seconds failed");
    require(atomic_load(&touch_row->time) == BASE_TIME, "automatic entry touched before sixty seconds");
    require(lookup(t, touch_key, BASE_TIME + 60U, 1) == AUTO, "touch lookup at sixty seconds failed");
    require(atomic_load(&touch_row->time) == BASE_TIME + 60U, "automatic entry did not touch at sixty seconds");
    require(lookup(t, touch_key, BASE_TIME + 119U, 1) == AUTO, "second touch-window lookup failed");
    require(atomic_load(&touch_row->time) == BASE_TIME + 60U, "automatic entry touched before the next sixty seconds");
    require(lookup(t, touch_key, BASE_TIME + 120U, 1) == AUTO, "second sixty-second touch lookup failed");
    require(atomic_load(&touch_row->time) == BASE_TIME + 120U, "automatic entry did not touch after the next sixty seconds");

    double hit_rate = run_throughput(t, 1, THROUGHPUT_OPS);
    double miss_rate = run_throughput(t, 0, THROUGHPUT_OPS);
    uint64_t hit_p99 = run_p99(t, 1);
    uint64_t miss_p99 = run_p99(t, 0);

    printf("key_mode=%s auto_bans=%u extra_evictions=%u used=%u manual=%u white=%u touch_times=%u,%u\n",
           ipv4_mapped_keys ? "ipv4-mapped" : "synthetic",
           CAPACITY, EXTRA_BANS, atomic_load(&t->used),
           lookup(t, manual_key, BASE_TIME, 0), lookup(t, white_key, BASE_TIME, 0),
           atomic_load(&touch_row->time), BASE_TIME + 120U);
    printf("lookup_ops_per_type=%u hit_per_sec=%.0f miss_per_sec=%.0f hit_p99_ns=%" PRIu64
           " miss_p99_ns=%" PRIu64 " sink=%" PRIu64 "\n",
           THROUGHPUT_OPS, hit_rate, miss_rate, hit_p99, miss_p99, benchmark_sink);
    printf("insert_ops=%u insert_ns_per_op=%.2f eviction_ops=%u eviction_ns_per_op=%.2f\n",
           CAPACITY, (double)fill_ns / CAPACITY, EXTRA_BANS,
           (double)eviction_ns / EXTRA_BANS);
    return EXIT_SUCCESS;
}
