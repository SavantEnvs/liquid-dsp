// Shared helpers for the liquid-dsp fuzz harnesses.
#ifndef LIQUID_FUZZ_COMMON_H
#define LIQUID_FUZZ_COMMON_H
#include <complex.h>
#include <math.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "liquid.h"

// Cap on samples per input so a single exec stays bounded.
#define FUZZ_MAX_SAMPLES (1u << 17)

// Received baseband: the input bytes reinterpreted as interleaved float I/Q pairs
// (liquid_float_complex, 8 bytes each), as a radio front end would deliver them.
// liquid.h sets no finite-sample requirement on any receiver/demodulator, so every bit
// pattern (NaN/Inf included) is passed through; only the size is bounded.
static inline liquid_float_complex *fuzz_samples(const uint8_t *data, size_t size, unsigned int *n)
{
    size_t num = size / sizeof(liquid_float_complex);
    if (num == 0 || num > FUZZ_MAX_SAMPLES)
        return NULL;
    liquid_float_complex *x = (liquid_float_complex *)malloc(num * sizeof(liquid_float_complex));
    if (!x)
        return NULL;
    memcpy(x, data, num * sizeof(liquid_float_complex));
    *n = (unsigned int)num;
    return x;
}

// Counts frames delivered to the application; touches every payload byte so a bad
// length/pointer handed to the callback is caught by ASan.
static unsigned int fuzz_frames;
static int fuzz_framesync_cb(unsigned char *header, int header_valid, unsigned char *payload,
                             unsigned int payload_len, int payload_valid, framesyncstats_s stats,
                             void *userdata)
{
    (void)header; (void)header_valid; (void)payload_valid; (void)stats; (void)userdata;
    volatile unsigned char acc = 0;
    for (unsigned int i = 0; payload && i < payload_len; i++)
        acc ^= payload[i];
    fuzz_frames++;
    return 0;
}

// Reads a little-endian scalar from the input cursor; returns 0 when exhausted.
typedef struct { const uint8_t *p; size_t n; } fuzz_cursor;
static inline uint32_t fuzz_u8(fuzz_cursor *c) { if (!c->n) return 0; c->n--; return *c->p++; }
static inline uint32_t fuzz_u16(fuzz_cursor *c) { uint32_t a = fuzz_u8(c); return a | (fuzz_u8(c) << 8); }
// float in [0,1)
static inline float fuzz_unit(fuzz_cursor *c) { return (float)fuzz_u16(c) / 65536.0f; }
static inline int fuzz_take(fuzz_cursor *c, void *dst, size_t len)
{
    if (c->n < len) return 0;
    memcpy(dst, c->p, len); c->p += len; c->n -= len; return 1;
}
#endif
