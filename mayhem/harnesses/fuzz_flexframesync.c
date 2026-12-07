// libFuzzer harness: flexframesync_execute over received baseband samples (untrusted over-the-air data).
#include "fuzz_common.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    unsigned int n;
    liquid_float_complex *x = fuzz_samples(data, size, &n);
    if (!x)
        return -1;
    flexframesync q = flexframesync_create(fuzz_framesync_cb, NULL);
    if (q) {
        flexframesync_execute(q, x, n);
        flexframesync_destroy(q);
    }
    free(x);
    return 0;
}
