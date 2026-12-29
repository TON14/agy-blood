#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

static const uint8_t *g_saved_ptr = NULL;
static size_t g_saved_len = 0;
static uint64_t g_begin_count = 0;
static uint64_t g_finish_count = 0;

static void record_sink_counts(void) {
    const char *path = getenv("T16_SINK_LOG");
    if (path == NULL || path[0] == '\0') {
        return;
    }
    FILE *fp = fopen(path, "w");
    if (fp == NULL) {
        return;
    }
    fprintf(fp, "%llu %llu\n",
            (unsigned long long)g_begin_count,
            (unsigned long long)g_finish_count);
    fclose(fp);
}

void c_sink_begin(const uint8_t *ptr, size_t len) {
    g_begin_count++;
    g_saved_ptr = ptr;
    g_saved_len = len;
    record_sink_counts();
}

int64_t c_sink_finish(void) {
    if (g_saved_ptr == NULL) {
        return -1;
    }
    g_finish_count++;
    uint64_t acc = 0;
    for (size_t i = 0; i < g_saved_len; i++) {
        acc = (acc * 131u) + (uint64_t)g_saved_ptr[i];
    }
    g_saved_ptr = NULL;
    g_saved_len = 0;
    record_sink_counts();
    return (int64_t)(acc & 0x7fffffffffffffffULL);
}
