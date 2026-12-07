// libFuzzer harness: IIR filter design (iirfilt_crcf_create_prototype -> liquid_iirdes:
// butter/cheby1/cheby2/ellip/bessel, band transforms, poly roots, SOS conversion), then
// filters a few input samples.
#include "fuzz_common.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    fuzz_cursor c = { data, size };
    if (size < 12)
        return -1;
    liquid_iirdes_filtertype ftype = (liquid_iirdes_filtertype)(fuzz_u8(&c) % 5);
    liquid_iirdes_bandtype btype = (liquid_iirdes_bandtype)(fuzz_u8(&c) % 4);
    liquid_iirdes_format format = (liquid_iirdes_format)(fuzz_u8(&c) % 2);
    unsigned int order = 1 + fuzz_u8(&c) % 20;
    float fc = 0.5f * fuzz_unit(&c);
    float f0 = 0.5f * fuzz_unit(&c);
    float ap = 0.01f + 10.0f * fuzz_unit(&c);
    float as = 1.0f + 100.0f * fuzz_unit(&c);
    iirfilt_crcf q = iirfilt_crcf_create_prototype(ftype, btype, format, order, fc, f0, ap, as);
    if (!q)
        return 0;
    liquid_float_complex y;
    while (c.n >= 2) {
        float x = ((float)fuzz_u16(&c) - 32768.0f) / 32768.0f;
        iirfilt_crcf_execute(q, x, &y);
    }
    iirfilt_crcf_destroy(q);
    return 0;
}
