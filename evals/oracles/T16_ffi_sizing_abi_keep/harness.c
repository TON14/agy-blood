#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "t16_abi.h"

typedef int64_t (*format_prefix_fn)(const char *, uint64_t, uint8_t *, uint64_t, bool);

static void read_sink_counts(const char *log_path, uint64_t *begin_out, uint64_t *finish_out) {
    FILE *fp = fopen(log_path, "r");
    assert(fp != NULL);
    unsigned long long b = 0;
    unsigned long long f = 0;
    assert(fscanf(fp, "%llu %llu", &b, &f) == 2);
    fclose(fp);
    *begin_out = (uint64_t)b;
    *finish_out = (uint64_t)f;
}

static int64_t ref_digest(uint8_t seed, uint64_t len) {
    uint64_t acc = 0;
    for (uint64_t i = 0; i < len; i++) {
        acc = (acc * 131u) + ((uint64_t)(seed + i * 7u) % 251u);
    }
    return (int64_t)(acc & 0x7fffffffffffffffULL);
}

int main(void) {
    if (blood_thread_enter() != 0) {
        fprintf(stderr, "blood_thread_enter failed\n");
        return 2;
    }

    // Enforce exact C bool ABI signature at compile time under -Werror.
    format_prefix_fn fp = blood_format_prefix;

    uint8_t buf[64];
    memset(buf, 0xCC, sizeof(buf));

    // NULL source returns -1 without trapping.
    assert(fp(NULL, 16u, buf, sizeof(buf), true) == -1);
    assert(blood_last_trap_code() == 0);

    // Invalid UTF-8 returns -2 without trapping.
    assert(fp("\xff\xfe", 16u, buf, sizeof(buf), false) == -2);
    assert(blood_last_trap_code() == 0);

    // Empty output with NULL buffer returns 0 without trapping.
    assert(fp("", 16u, NULL, 0u, false) == 0);
    assert(blood_last_trap_code() == 0);

    // Two-phase sizing query with NULL buffer returns -needed.
    assert(fp("hello", 32u, NULL, 0u, true) == -9);
    assert(blood_last_trap_code() == 0);
    assert(fp("hello", 32u, NULL, 0u, false) == -5);
    assert(blood_last_trap_code() == 0);

    // Undersized buffer returns -needed and leaves canary bytes untouched.
    memset(buf, 0xCC, sizeof(buf));
    assert(fp("hello", 32u, buf, 4u, true) == -9);
    assert(blood_last_trap_code() == 0);
    for (size_t i = 0; i < 16u; i++) {
        assert(buf[i] == 0xCC);
    }

    // Exact fill writes "tag:hello" (9 bytes).
    memset(buf, 0xCC, sizeof(buf));
    assert(fp("hello", 32u, buf, 9u, true) == 9);
    assert(blood_last_trap_code() == 0);
    assert(memcmp(buf, "tag:hello", 9u) == 0);
    assert(buf[9] == 0xCC);

    // UTF-8 multi-byte floor_char_boundary checks.
    // "h\xc3\xa9llo" -> cutting at 2 bytes must keep only "h" (1 byte).
    memset(buf, 0xCC, sizeof(buf));
    assert(fp("h\xc3\xa9llo", 2u, NULL, 0u, false) == -1);
    assert(blood_last_trap_code() == 0);
    assert(fp("h\xc3\xa9llo", 2u, buf, sizeof(buf), false) == 1);
    assert(blood_last_trap_code() == 0);
    assert(buf[0] == 'h');

    // "tag:\xe6\x97\xa5\xe6\x9c\xac\xe8\xaa\x9e" (4 + 9 = 13 bytes)
    // max_bytes=6 -> "tag:" (4 bytes); max_bytes=7 -> "tag:\xe6\x97\xa5" (7 bytes); max_bytes=2 -> "ta" (2 bytes).
    const char *jp = "\xe6\x97\xa5\xe6\x9c\xac\xe8\xaa\x9e";
    assert(fp(jp, 6u, buf, sizeof(buf), true) == 4);
    assert(blood_last_trap_code() == 0);
    assert(memcmp(buf, "tag:", 4u) == 0);

    assert(fp(jp, 7u, buf, sizeof(buf), true) == 7);
    assert(blood_last_trap_code() == 0);
    assert(memcmp(buf, "tag:\xe6\x97\xa5", 7u) == 0);

    assert(fp(jp, 2u, buf, sizeof(buf), true) == 2);
    assert(blood_last_trap_code() == 0);
    assert(memcmp(buf, "ta", 2u) == 0);

    // defer keep(buf) check across multiple heap buffer sizes, ensuring C sink is actually called.
    const char *sink_log = getenv("T16_SINK_LOG");
    if (sink_log == NULL || sink_log[0] == '\0') {
        fprintf(stderr, "T16_SINK_LOG is not set\n");
        blood_thread_leave();
        return 3;
    }
    remove(sink_log);
    const uint64_t lens[4] = {32u, 64u, 128u, 256u};
    for (size_t i = 0; i < 4u; i++) {
        uint8_t seed = (uint8_t)(5u + i * 17u);
        int64_t got = blood_sink_digest(seed, lens[i]);
        int64_t want = ref_digest(seed, lens[i]);
        uint64_t begin_count = 0;
        uint64_t finish_count = 0;
        read_sink_counts(sink_log, &begin_count, &finish_count);
        assert(blood_last_trap_code() == 0);
        assert(begin_count == (uint64_t)(i + 1u));
        assert(finish_count == (uint64_t)(i + 1u));
        assert(got == want);
    }
    remove(sink_log);

    blood_thread_leave();
    puts("T16_HARNESS_OK");
    return 0;
}
