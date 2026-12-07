// libFuzzer harness: ofdmframesync with an input-chosen OFDM configuration (M, cp, taper,
// subcarrier allocation) over received baseband samples.
// Input: M byte, cp byte, taper byte, alloc-mode byte, [M subcarrier types], then samples.
#include "fuzz_common.h"

static int ofdm_cb(liquid_float_complex *y, unsigned char *p, unsigned int M, void *ud)
{
    (void)ud;
    volatile float acc = 0;
    for (unsigned int i = 0; i < M; i++)
        if (p[i] == OFDMFRAME_SCTYPE_DATA)
            acc += crealf(y[i]);
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    fuzz_cursor c = { data, size };
    if (size < 4)
        return -1;
    unsigned int M = 2 * (4 + fuzz_u8(&c) % 125);          // even, 8..256
    unsigned int cp = fuzz_u8(&c) % (M / 2 + 1);
    unsigned int taper = cp ? fuzz_u8(&c) % (cp + 1) : (fuzz_u8(&c), 0);
    unsigned int mode = fuzz_u8(&c) % 2;
    unsigned char *p = NULL;
    if (mode) {
        p = (unsigned char *)malloc(M);
        if (!fuzz_take(&c, p, M)) { free(p); return -1; }
        for (unsigned int i = 0; i < M; i++)
            p[i] %= 3;   // NULL, PILOT, DATA
    }
    unsigned int n;
    liquid_float_complex *x = fuzz_samples(c.p, c.n, &n);
    if (!x) { free(p); return -1; }
    ofdmframesync q = ofdmframesync_create(M, cp, taper, p, ofdm_cb, NULL);
    if (q) {
        ofdmframesync_execute(q, x, n);
        ofdmframesync_destroy(q);
    }
    free(x); free(p);
    return 0;
}
