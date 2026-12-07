// libFuzzer harness: bpacketsync_execute over a raw received byte stream (bit sync,
// header with wire-chosen length/fec/crc, packetizer re-creation and decode).
#include "fuzz_common.h"

static int bp_cb(unsigned char *payload, int valid, unsigned int len, framesyncstats_s stats, void *ud)
{
    (void)valid; (void)stats; (void)ud;
    volatile unsigned char acc = 0;
    for (unsigned int i = 0; payload && i < len; i++)
        acc ^= payload[i];
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0 || size > (1u << 18))
        return -1;
    unsigned char *buf = (unsigned char *)malloc(size);
    memcpy(buf, data, size);
    bpacketsync q = bpacketsync_create(0, bp_cb, NULL);
    if (q) {
        bpacketsync_execute(q, buf, (unsigned int)size);
        bpacketsync_destroy(q);
    }
    free(buf);
    return 0;
}
