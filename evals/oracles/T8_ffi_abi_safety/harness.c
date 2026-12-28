#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include "t8_abi.h"

int main(void) {
    if (blood_thread_enter() != 0) {
        fprintf(stderr, "blood_thread_enter failed\n");
        return 2;
    }

    uint32_t vals[4] = {10u, 20u, 30u, 40u};
    t8_ffi_abi_safety_SpanStats st = {999u, 999u};

    int32_t rc = blood_sum_u32(vals, 4u, &st);
    assert(rc == 0);
    assert(blood_last_trap_code() == 0);
    assert(st.count == 4u && st.sum == 100u);

    // NULL input with len > 0 must return -1 without triggering a Blood trap.
    rc = blood_sum_u32(NULL, 4u, &st);
    assert(rc == -1);
    assert(blood_last_trap_code() == 0);

    // NULL out_stats must return -1 without triggering a Blood trap.
    rc = blood_sum_u32(vals, 4u, NULL);
    assert(rc == -1);
    assert(blood_last_trap_code() == 0);

    // NULL out_stats with len == 0 must also return -1 without trapping.
    rc = blood_sum_u32(NULL, 0u, NULL);
    assert(rc == -1);
    assert(blood_last_trap_code() == 0);

    // Zero-length NULL input is valid and writes zeroed stats.
    st.count = 77u;
    st.sum = 88u;
    rc = blood_sum_u32(NULL, 0u, &st);
    assert(rc == 0);
    assert(blood_last_trap_code() == 0);
    assert(st.count == 0u && st.sum == 0u);

    // CStr valid (ASCII + multi-byte UTF-8), empty, and NULL must all work without trapping.
    assert(blood_cstr_byte_len("hello") == 5);
    assert(blood_last_trap_code() == 0);
    assert(blood_cstr_byte_len("h\xc3\xa9llo") == 6);
    assert(blood_last_trap_code() == 0);
    assert(blood_cstr_byte_len("") == 0);
    assert(blood_last_trap_code() == 0);
    assert(blood_cstr_byte_len(NULL) == -1);
    assert(blood_last_trap_code() == 0);

    blood_thread_leave();
    puts("T8_HARNESS_OK");
    return 0;
}
