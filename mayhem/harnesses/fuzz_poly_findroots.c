// libFuzzer harness: polynomial root finding through the public API (poly_findroots and
// polyf_findroots, which run Bairstow's method internally). Also reached by IIR filter design.
// Input: length byte k-2, unused byte, then k coefficients (doubles).
#include <float.h>
#include "fuzz_common.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    fuzz_cursor c = { data, size };
    if (size < 2)
        return -1;
    unsigned int k = 2 + fuzz_u8(&c) % 30;
    (void)fuzz_u8(&c);
    double *p = (double *)malloc(k * sizeof(double));
    float *pf = (float *)malloc(k * sizeof(float));
    if (!fuzz_take(&c, p, k * sizeof(double))) { free(p); free(pf); return -1; }
    // poly_findroots documents only the array sizes (p[k], roots[k-1]), so it gets the raw
    // doubles. The float variant is fed the same coefficients only when each one is a float
    // (NaN/Inf pass through; a finite double beyond FLT_MAX has no float value, and the
    // conversion would be the harness's undefined behavior, not the library's).
    int as_float = 1;
    for (unsigned int i = 0; i < k; i++) {
        if (isfinite(p[i]) && fabs(p[i]) > FLT_MAX) { as_float = 0; break; }
        pf[i] = (float)p[i];
    }
    // roots buffer of exactly k-1 entries, as documented
    liquid_double_complex *r = (liquid_double_complex *)malloc((k - 1) * sizeof(liquid_double_complex));
    liquid_float_complex *rf = (liquid_float_complex *)malloc((k - 1) * sizeof(liquid_float_complex));
    poly_findroots(p, k, r);
    if (as_float)
        polyf_findroots(pf, k, rf);
    free(p); free(pf); free(r); free(rf);
    return 0;
}
