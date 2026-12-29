#include <stddef.h>
#include <stdint.h>

static const uint8_t *g_saved_ptr = NULL;
static size_t g_saved_len = 0;

void c_sink_begin(const uint8_t *ptr, size_t len) {
    g_saved_ptr = ptr;
    g_saved_len = len;
}

int64_t c_sink_finish(void) {
    if (g_saved_ptr == NULL) {
        return -1;
    }
    uint64_t acc = 0;
    for (size_t i = 0; i < g_saved_len; i++) {
        acc = (acc * 131u) + (uint64_t)g_saved_ptr[i];
    }
    g_saved_ptr = NULL;
    g_saved_len = 0;
    return (int64_t)(acc & 0x7fffffffffffffffULL);
}
