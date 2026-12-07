// libFuzzer harness: fskframesync_execute_block over received baseband samples.
#include "fuzz_common.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    unsigned int n;
    liquid_float_complex *x = fuzz_samples(data, size, &n);
    if (!x)
        return -1;
    fskframesync q = fskframesync_create(fuzz_framesync_cb, NULL);
    if (q) {
        fskframesync_execute_block(q, x, n);
        fskframesync_destroy(q);
    }
    free(x);
    return 0;
}
