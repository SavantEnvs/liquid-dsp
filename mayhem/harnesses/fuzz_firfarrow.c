// libFuzzer harness: Farrow fractional-delay filter (firfarrow_rrrf/crcf create, set_delay,
// push, execute) with input-chosen length, polynomial order, cutoff and attenuation.
#include "fuzz_common.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    fuzz_cursor c = { data, size };
    if (size < 8)
        return -1;
    unsigned int h_len = 1 + fuzz_u8(&c) % 64;
    unsigned int p = fuzz_u8(&c) % 17;
    float fc = 0.5f * fuzz_unit(&c);
    float as = 120.0f * fuzz_unit(&c);
    firfarrow_rrrf q = firfarrow_rrrf_create(h_len, p, fc, as);
    firfarrow_crcf qc = firfarrow_crcf_create(h_len, p, fc, as);
    float y;
    liquid_float_complex yc;
    while (c.n >= 3) {
        float mu = fuzz_unit(&c) - 0.5f;
        float x = (float)(int8_t)fuzz_u8(&c) / 64.0f;
        if (q)  { firfarrow_rrrf_set_delay(q, mu);  firfarrow_rrrf_push(q, x);  firfarrow_rrrf_execute(q, &y); }
        if (qc) { firfarrow_crcf_set_delay(qc, mu); firfarrow_crcf_push(qc, x); firfarrow_crcf_execute(qc, &yc); }
    }
    if (q)  firfarrow_rrrf_destroy(q);
    if (qc) firfarrow_crcf_destroy(qc);
    return 0;
}
