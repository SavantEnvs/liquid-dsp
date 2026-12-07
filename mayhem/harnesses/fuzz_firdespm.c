// libFuzzer harness: Parks-McClellan FIR design (firdespm_run, firdespm_lowpass) with
// input-chosen length, bands, desired response, weights and weighting types.
#include "fuzz_common.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    fuzz_cursor c = { data, size };
    if (size < 4)
        return -1;
    unsigned int h_len = 1 + fuzz_u8(&c) % 200;
    unsigned int num_bands = 1 + fuzz_u8(&c) % 4;
    liquid_firdespm_btype btype = (liquid_firdespm_btype)(fuzz_u8(&c) % 3);
    unsigned int mode = fuzz_u8(&c) % 2;
    float *h = (float *)malloc(h_len * sizeof(float));
    if (mode) {
        float fc = 0.5f * fuzz_unit(&c);
        float as = 1.0f + 120.0f * fuzz_unit(&c);
        float mu = fuzz_unit(&c) - 0.5f;
        firdespm_lowpass(h_len, fc, as, mu, h);
        free(h);
        return 0;
    }
    float bands[8], des[4], w[4];
    liquid_firdespm_wtype wtype[4];
    // band edges: non-decreasing in [0, 0.5]
    float edge = 0.0f;
    for (unsigned int i = 0; i < 2 * num_bands; i++) {
        edge += (0.5f - edge) * fuzz_unit(&c);
        bands[i] = edge;
    }
    for (unsigned int i = 0; i < num_bands; i++) {
        des[i] = 2.0f * fuzz_unit(&c);
        w[i] = 0.01f + 100.0f * fuzz_unit(&c);
        wtype[i] = (liquid_firdespm_wtype)(fuzz_u8(&c) % 3);
    }
    firdespm_run(h_len, num_bands, bands, des, w, wtype, btype, h);
    free(h);
    return 0;
}
