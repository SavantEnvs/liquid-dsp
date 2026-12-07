// Seed-corpus generator for the liquid-dsp fuzz targets (not built by build.sh; run once to
// (re)create the committed mayhem/<target>/testsuite/ seeds). Each seed is a valid transmission
// produced by liquid's own generator for the matching receiver.
//   cc -Iinclude -Ibuild/mayhem-tests mayhem/tools/gen_seeds.c build/mayhem-tests/libliquid.a -lm -o gen
//   ./gen <outdir>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include "liquid.h"

static const char *out;
static void put(const char *target, const char *name, const void *pre, size_t pre_len,
                const void *buf, size_t len)
{
    char path[512];
    snprintf(path, sizeof path, "%s/%s", out, target); mkdir(path, 0755);
    snprintf(path, sizeof path, "%s/%s/testsuite", out, target); mkdir(path, 0755);
    snprintf(path, sizeof path, "%s/%s/testsuite/%s", out, target, name);
    FILE *f = fopen(path, "wb");
    if (pre_len) fwrite(pre, 1, pre_len, f);
    fwrite(buf, 1, len, f);
    fclose(f);
}

#define PAD 64
static unsigned char hdr[16], pay[256];

int main(int argc, char **argv)
{
    out = argc > 1 ? argv[1] : "seeds";
    mkdir(out, 0755);
    for (int i = 0; i < 16; i++) hdr[i] = i;
    for (int i = 0; i < 256; i++) pay[i] = (unsigned char)(i * 7 + 3);
    liquid_float_complex *buf = calloc(1 << 17, sizeof(liquid_float_complex));
    unsigned int n;

    { // flexframesync
        flexframegen q = flexframegen_create(NULL);
        flexframegen_assemble(q, hdr, pay, 64);
        n = PAD;
        while (!flexframegen_write_samples(q, buf + n, 2)) n += 2;
        n += 2 + PAD;
        put("flexframesync", "frame64", NULL, 0, buf, n * sizeof *buf);
        flexframegen_destroy(q);
    }
    { // framesync64
        memset(buf, 0, (1 << 17) * sizeof *buf);
        framegen64 q = framegen64_create();
        framegen64_execute(q, hdr, pay, buf + PAD);
        put("framesync64", "frame", NULL, 0, buf, (LIQUID_FRAME64_LEN + 2 * PAD) * sizeof *buf);
        framegen64_destroy(q);
    }
    { // gmskframesync
        memset(buf, 0, (1 << 17) * sizeof *buf);
        gmskframegen q = gmskframegen_create();
        gmskframegen_assemble(q, hdr, pay, 32, LIQUID_CRC_32, LIQUID_FEC_NONE, LIQUID_FEC_NONE);
        n = gmskframegen_getframelen(q);
        gmskframegen_write(q, buf + PAD, n);
        put("gmskframesync", "frame", NULL, 0, buf, (n + 2 * PAD) * sizeof *buf);
        gmskframegen_destroy(q);
    }
    { // fskframesync
        memset(buf, 0, (1 << 17) * sizeof *buf);
        fskframegen q = fskframegen_create();
        fskframegen_assemble(q, hdr, pay, 32);
        n = fskframegen_getframelen(q);
        fskframegen_write_samples(q, buf + PAD, n);
        put("fskframesync", "frame", NULL, 0, buf, (n + 2 * PAD) * sizeof *buf);
        fskframegen_destroy(q);
    }
    { // dsssframesync
        memset(buf, 0, (1 << 17) * sizeof *buf);
        dsssframegen q = dsssframegen_create(NULL);
        dsssframegen_assemble(q, hdr, pay, 16);
        n = PAD;
        while (!dsssframegen_write_samples(q, buf + n, 2) && n < 60000) n += 2;
        n += 2 + PAD;
        put("dsssframesync", "frame", NULL, 0, buf, n * sizeof *buf);
        dsssframegen_destroy(q);
    }
    { // dsssframe64sync
        memset(buf, 0, (1 << 17) * sizeof *buf);
        dsssframe64gen q = dsssframe64gen_create();
        n = dsssframe64gen_get_frame_len(q);
        dsssframe64gen_execute(q, hdr, pay, buf + PAD);
        put("dsssframe64sync", "frame", NULL, 0, buf, (n + 2 * PAD) * sizeof *buf);
        dsssframe64gen_destroy(q);
    }
    { // ofdmflexframesync + ofdmframesync (M=64, cp=16, taper=4, default allocation)
        memset(buf, 0, (1 << 17) * sizeof *buf);
        ofdmflexframegen q = ofdmflexframegen_create(64, 16, 4, NULL, NULL);
        ofdmflexframegen_assemble(q, hdr, pay, 64);
        n = PAD;
        while (!ofdmflexframegen_write(q, buf + n, 80)) n += 80;
        n += 80 + PAD;
        put("ofdmflexframesync", "frame", NULL, 0, buf, n * sizeof *buf);
        unsigned char cfg[4] = { 64 / 2 - 4, 16, 4, 0 };
        put("ofdmframesync", "frame", cfg, 4, buf, n * sizeof *buf);
        ofdmflexframegen_destroy(q);
    }
    { // bpacketsync
        bpacketgen q = bpacketgen_create(0, 64, LIQUID_CRC_32, LIQUID_FEC_HAMMING74, LIQUID_FEC_NONE);
        unsigned int len = bpacketgen_get_packet_len(q);
        unsigned char *pkt = calloc(len + 32, 1);
        bpacketgen_encode(q, pay, pkt + 16);
        put("bpacketsync", "packet", NULL, 0, pkt, len + 32);
        free(pkt);
        bpacketgen_destroy(q);
    }
    { // packetizer: cfg = msg_len-1 (LE16), crc-1, fec0-1, fec1-1
        int fecs[][2] = { { LIQUID_FEC_HAMMING74, LIQUID_FEC_NONE }, { LIQUID_FEC_GOLAY2412, LIQUID_FEC_REP3 },
                          { LIQUID_FEC_SECDED7264, LIQUID_FEC_HAMMING128 } };
        for (int i = 0; i < 3; i++) {
            packetizer p = packetizer_create(64, LIQUID_CRC_32, fecs[i][0], fecs[i][1]);
            unsigned int len = packetizer_get_enc_msg_len(p);
            unsigned char *pkt = malloc(len);
            packetizer_encode(p, pay, pkt);
            unsigned char cfg[5] = { 63, 0, LIQUID_CRC_32 - 1, fecs[i][0] - 1, fecs[i][1] - 1 };
            char name[32]; snprintf(name, sizeof name, "pkt%d", i);
            put("packetizer", name, cfg, 5, pkt, len);
            free(pkt);
            packetizer_destroy(p);
        }
    }
    { // fec_decode: cfg = scheme-1, (dec_len-1) LE16
        int schemes[] = { LIQUID_FEC_REP3, LIQUID_FEC_HAMMING74, LIQUID_FEC_HAMMING128,
                          LIQUID_FEC_GOLAY2412, LIQUID_FEC_SECDED2216, LIQUID_FEC_SECDED7264 };
        for (int i = 0; i < 6; i++) {
            fec q = fec_create(schemes[i], NULL);
            unsigned int len = fec_get_enc_msg_length(schemes[i], 32);
            unsigned char *enc = malloc(len);
            fec_encode(q, 32, pay, enc);
            unsigned char cfg[3] = { schemes[i] - 1, 31, 0 };
            char name[32]; snprintf(name, sizeof name, "fec%d", schemes[i]);
            put("fec_decode", name, cfg, 3, enc, len);
            free(enc);
            fec_destroy(q);
        }
    }
    { // modem: scheme byte (scheme-1), symbols
        int ms[] = { LIQUID_MODEM_QPSK, LIQUID_MODEM_QAM16, LIQUID_MODEM_APSK32, LIQUID_MODEM_ARB16OPT };
        for (int i = 0; i < 4; i++) {
            modemcf q = modemcf_create(ms[i]);
            for (unsigned int s = 0; s < 64; s++) modemcf_modulate(q, s % (1u << modemcf_get_bps(q)), &buf[s]);
            unsigned char cfg = ms[i] - 1;
            char name[32]; snprintf(name, sizeof name, "mod%d", ms[i]);
            put("modem", name, &cfg, 1, buf, 64 * sizeof *buf);
            modemcf_destroy(q);
        }
    }
    { // poly_findroots: k-2, unused, k doubles
        double p[5] = { 6, -5, 1, 0, 0 };          // (x-2)(x-3)
        unsigned char cfg[2] = { 1, 0 };
        put("poly_findroots", "quad", cfg, 2, p, 3 * sizeof(double));
        double p2[5] = { -24, 50, -35, 10, 1 };
        cfg[0] = 3;
        put("poly_findroots", "quartic", cfg, 2, p2, 5 * sizeof(double));
    }
    { // parameter-driven targets: deterministic pseudo-random seeds
        const char *targets[] = { "firdespm", "firfarrow", "eqlms", "iirdes" };
        srand(1);
        for (int t = 0; t < 4; t++)
            for (int i = 0; i < 4; i++) {
                unsigned char b[256];
                for (int j = 0; j < 256; j++) b[j] = (unsigned char)(rand() >> 7);
                char name[32]; snprintf(name, sizeof name, "rand%d", i);
                put(targets[t], name, NULL, 0, b, 64 + 64 * i);
            }
    }
    free(buf);
    return 0;
}
