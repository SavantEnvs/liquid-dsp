// libFuzzer harness: hard and soft demodulation for every linear modem scheme (including an
// arbitrary constellation built from the input) on received symbols.
// Input: scheme byte, then symbols as float I/Q pairs.
#include "fuzz_common.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 1)
        return -1;
    modulation_scheme ms = (modulation_scheme)(1 + data[0] % (LIQUID_MODEM_NUM_SCHEMES - 1));
    unsigned int n;
    liquid_float_complex *x = fuzz_samples(data + 1, size - 1, &n);
    if (!x)
        return -1;
    modemcf q;
    if (ms == LIQUID_MODEM_ARB) {
        // arbitrary constellation: 2^k points taken from the start of the samples
        unsigned int k = 1;
        while ((1u << (k + 1)) <= n && k < 8) k++;
        if ((1u << k) > n) { free(x); return -1; }
        q = modemcf_create_arbitrary(x, 1u << k);
    } else {
        q = modemcf_create(ms);
    }
    if (q) {
        unsigned int bps = modemcf_get_bps(q);
        unsigned char *soft = (unsigned char *)malloc(bps ? bps : 1);
        unsigned int s;
        for (unsigned int i = 0; i < n; i++) {
            modemcf_demodulate(q, x[i], &s);
            modemcf_demodulate_soft(q, x[i], &s, soft);
        }
        free(soft);
        modemcf_destroy(q);
    }
    free(x);
    return 0;
}
