// libFuzzer harness: fec_decode / fec_decode_soft for every FEC scheme on arbitrary received blocks.
// Input: scheme byte, 2 length bytes, then the encoded block (zero-padded to the encoded length).
#include "fuzz_common.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    fuzz_cursor c = { data, size };
    if (size < 3)
        return -1;
    fec_scheme scheme = (fec_scheme)(1 + fuzz_u8(&c) % (LIQUID_FEC_NUM_SCHEMES - 1));
    unsigned int dec_len = 1 + fuzz_u16(&c) % 2048;
    fec q = fec_create(scheme, NULL);
    if (!q)
        return 0;
    unsigned int enc_len = fec_get_enc_msg_length(scheme, dec_len);
    unsigned char *enc = (unsigned char *)calloc(enc_len ? enc_len : 1, 1);
    unsigned char *soft = (unsigned char *)calloc(enc_len ? (size_t)enc_len * 8 : 1, 1);
    unsigned char *dec = (unsigned char *)malloc(dec_len);
    memcpy(enc, c.p, c.n < enc_len ? c.n : enc_len);
    memcpy(soft, c.p, c.n < (size_t)enc_len * 8 ? c.n : (size_t)enc_len * 8);
    fec_decode(q, dec_len, enc, dec);
    fec_decode_soft(q, dec_len, soft, dec);
    free(enc); free(soft); free(dec);
    fec_destroy(q);
    return 0;
}
