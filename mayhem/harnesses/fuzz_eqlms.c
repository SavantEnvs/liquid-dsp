// libFuzzer harness: LMS equalizer (eqlms_cccf / eqlms_rrrf) driven by an operation stream:
// create (default or input coefficients), recreate, set_bw, push, step, step_blind, execute,
// copy_coefficients. Samples come from the input (received signal).
#include "fuzz_common.h"

static float rd(fuzz_cursor *c) { return ((float)fuzz_u16(c) - 32768.0f) / 8192.0f; }

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    fuzz_cursor c = { data, size };
    if (size < 2)
        return -1;
    unsigned int n = 1 + fuzz_u8(&c) % 32;
    unsigned int init = fuzz_u8(&c) % 2;
    liquid_float_complex hc[32];
    float hr[32];
    for (unsigned int i = 0; i < n; i++) { hr[i] = rd(&c); hc[i] = hr[i] + _Complex_I * rd(&c); }
    eqlms_cccf qc = eqlms_cccf_create(init ? hc : NULL, n);
    eqlms_rrrf qr = eqlms_rrrf_create(init ? hr : NULL, n);
    if (!qc || !qr) {
        if (qc) eqlms_cccf_destroy(qc);
        if (qr) eqlms_rrrf_destroy(qr);
        return 0;
    }
    liquid_float_complex w[32], yc, xc;
    float wr[32], yr, xr;
    while (c.n > 0) {
        switch (fuzz_u8(&c) % 8) {
        case 0: {
            unsigned int m = 1 + fuzz_u8(&c) % 32;
            int use = fuzz_u8(&c) & 1;
            for (unsigned int i = 0; i < m; i++) { hr[i] = rd(&c); hc[i] = hr[i]; }
            eqlms_cccf nc = eqlms_cccf_recreate(qc, use ? hc : NULL, m);
            eqlms_rrrf nr = eqlms_rrrf_recreate(qr, use ? hr : NULL, m);
            if (!nc || !nr) {
                if (nc) eqlms_cccf_destroy(nc);
                if (nr) eqlms_rrrf_destroy(nr);
                return 0;
            }
            qc = nc; qr = nr;
            break; }
        case 1: { float bw = fuzz_unit(&c); eqlms_cccf_set_bw(qc, bw); eqlms_rrrf_set_bw(qr, bw); break; }
        case 2: case 3:
            xr = rd(&c); xc = xr + _Complex_I * rd(&c);
            eqlms_cccf_push(qc, xc); eqlms_rrrf_push(qr, xr);
            break;
        case 4:
            eqlms_cccf_execute(qc, &yc); eqlms_rrrf_execute(qr, &yr);
            xr = rd(&c); xc = xr + _Complex_I * rd(&c);
            eqlms_cccf_step(qc, xc, yc); eqlms_rrrf_step(qr, xr, yr);
            break;
        case 5:
            eqlms_cccf_execute(qc, &yc); eqlms_rrrf_execute(qr, &yr);
            eqlms_cccf_step_blind(qc, yc); eqlms_rrrf_step_blind(qr, yr);
            break;
        case 6:
            eqlms_cccf_copy_coefficients(qc, w); eqlms_rrrf_copy_coefficients(qr, wr);
            break;
        default:
            eqlms_cccf_execute(qc, &yc); eqlms_rrrf_execute(qr, &yr);
            break;
        }
    }
    eqlms_cccf_destroy(qc);
    eqlms_rrrf_destroy(qr);
    return 0;
}
