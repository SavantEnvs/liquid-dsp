// libFuzzer harness: framesync64_execute over received baseband samples (untrusted over-the-air data).
#include "fuzz_common.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    unsigned int n;
    liquid_float_complex *x = fuzz_samples(data, size, &n);
    if (!x)
        return -1;
    framesync64 q = framesync64_create(fuzz_framesync_cb, NULL);
    if (q) {
        framesync64_execute(q, x, n);
        framesync64_destroy(q);
    }
    free(x);
    return 0;
}
