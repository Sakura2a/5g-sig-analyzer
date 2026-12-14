#include "frag_cache.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void test_out_of_order_reassembly(void)
{
    frag_cache_t fc;
    assert(frag_cache_init(&fc, 15U, 64U) == FRAG_PENDING);

    uint8_t p1[16], p2[16], p3[10];
    memset(p1, 0x11, sizeof(p1));
    memset(p2, 0x22, sizeof(p2));
    memset(p3, 0x33, sizeof(p3));

    pcap_frame_info_t f1 = {0}, f2 = {0}, f3 = {0}, out = {0};
    f1.src_ip = 0x0100000aU; f1.dst_ip = 0x0200000aU; f1.ip_id = 0x1234U; f1.ip_proto = 132U;
    f1.ts_sec = 1000U; f1.ip_mf = true;  f1.ip_frag_offset = 0U;  f1.sctp_buf = p1; f1.sctp_len = 16U;

    f2 = f1; f2.ip_mf = true;  f2.ip_frag_offset = 16U; f2.sctp_buf = p2; f2.sctp_len = 16U;
    f3 = f1; f3.ip_mf = false; f3.ip_frag_offset = 32U; f3.sctp_buf = p3; f3.sctp_len = 10U;

    uint8_t *buf = NULL;
    /* Out-of-order: last piece (f3) -> middle (f2) -> first (f1) */
    assert(frag_cache_push(&fc, &f3, &out, &buf) == FRAG_PENDING && buf == NULL);
    assert(frag_cache_push(&fc, &f2, &out, &buf) == FRAG_PENDING && buf == NULL);
    assert(frag_cache_push(&fc, &f1, &out, &buf) == FRAG_COMPLETE && buf != NULL);

    assert(out.sctp_len == 42U && !out.ip_mf && out.ip_frag_offset == 0U);
    assert(out.sctp_buf[0] == 0x11U && out.sctp_buf[16] == 0x22U && out.sctp_buf[41] == 0x33U);
    free(buf);

    const frag_stats_t *st = frag_cache_stats(&fc);
    assert(st->frag_in_pkts == 3U && st->frag_reassembled == 3U);
    assert(st->frag_unreassembled == 0U && st->reassembled_datagrams == 1U);

    frag_cache_free(&fc);
    printf("[PASS] test_out_of_order_reassembly\n");
}

static void test_timeout_expiry_and_overflow(void)
{
    frag_cache_t fc;
    assert(frag_cache_init(&fc, 10U, 16U) == FRAG_PENDING);

    uint8_t p[16] = {0xAA};
    pcap_frame_info_t f1 = {0}, f2 = {0}, out = {0};
    uint8_t *buf = NULL;

    /* Incomplete fragment at t=100 */
    f1.src_ip = 0x01010101U; f1.dst_ip = 0x02020202U; f1.ip_id = 1U; f1.ip_proto = 132U;
    f1.ts_sec = 100U; f1.ip_mf = true; f1.ip_frag_offset = 0U; f1.sctp_buf = p; f1.sctp_len = 16U;
    assert(frag_cache_push(&fc, &f1, &out, &buf) == FRAG_PENDING);

    /* Another fragment at t=120 (> 10s timeout) triggers expiry of ip_id=1 */
    f2 = f1; f2.ip_id = 2U; f2.ts_sec = 120U;
    assert(frag_cache_push(&fc, &f2, &out, &buf) == FRAG_PENDING);

    /* Oversized offset + len > 65535 rejected cleanly */
    pcap_frame_info_t f_bad = f2;
    f_bad.ip_frag_offset = 65528U;
    f_bad.sctp_len = 16U;
    assert(frag_cache_push(&fc, &f_bad, &out, &buf) == FRAG_ERR_OVERFLOW);

    frag_cache_flush(&fc);
    const frag_stats_t *st = frag_cache_stats(&fc);
    assert(st->frag_reassembled == 0U && st->frag_unreassembled == 3U);
    assert(st->expired_sessions == 2U);

    frag_cache_free(&fc);
    printf("[PASS] test_timeout_expiry_and_overflow\n");
}

int main(void)
{
    test_out_of_order_reassembly();
    test_timeout_expiry_and_overflow();
    printf("All Batch 6 (frag_cache) tests PASSED!\n");
    return 0;
}
