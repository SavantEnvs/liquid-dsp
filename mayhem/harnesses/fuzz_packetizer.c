// libFuzzer harness: packetizer_decode / packetizer_decode_soft over a received encoded packet.
// Input: 5 config bytes (msg_len, crc, fec0, fec1), then the encoded packet bytes
// (short input is zero-padded to the encoded length the packetizer expects).
#include "fuzz_common.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    fuzz_cursor c = { data, size };
    if (size < 5)
        return -1;
    unsigned int msg_len = 1 + fuzz_u16(&c) % 1024;
    int crc  = 1 + fuzz_u8(&c) % (LIQUID_CRC_NUM_SCHEMES - 1);   // skip LIQUID_CRC_UNKNOWN
    int fec0 = 1 + fuzz_u8(&c) % (LIQUID_FEC_NUM_SCHEMES - 1);   // skip LIQUID_FEC_UNKNOWN
    int fec1 = 1 + fuzz_u8(&c) % (LIQUID_FEC_NUM_SCHEMES - 1);
    // Convolutional/Reed-Solomon schemes exist only when liquid is built with libfec
    // (liquid.h: "unsupported mode (e.g. LIQUID_FEC_CONV_V27 with 'libfec' not installed)");
    // fec_create() returns NULL for them in this build, so they are not valid configurations here.
    fec f0 = fec_create(fec0, NULL), f1 = fec_create(fec1, NULL);
    int ok = f0 && f1;
    if (f0) fec_destroy(f0);
    if (f1) fec_destroy(f1);
    if (!ok)
        return -1;
    packetizer p = packetizer_create(msg_len, crc, fec0, fec1);
    if (!p)
        return 0;
    unsigned int enc_len = packetizer_get_enc_msg_len(p);
    unsigned char *pkt = (unsigned char *)calloc(enc_len, 1);
    unsigned char *soft = (unsigned char *)calloc((size_t)enc_len * 8, 1);
    unsigned char *msg = (unsigned char *)malloc(msg_len);
    memcpy(pkt, c.p, c.n < enc_len ? c.n : enc_len);
    // soft bits: one byte per encoded bit
    memcpy(soft, c.p, c.n < (size_t)enc_len * 8 ? c.n : (size_t)enc_len * 8);
    packetizer_decode(p, pkt, msg);
    packetizer_decode_soft(p, soft, msg);
    free(pkt); free(soft); free(msg);
    packetizer_destroy(p);
    return 0;
}
