#include "sctp_parser.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void put_be16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8U);
    p[1] = (uint8_t)(v & 0xffU);
}

static void put_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)((v >> 24U) & 0xffU);
    p[1] = (uint8_t)((v >> 16U) & 0xffU);
    p[2] = (uint8_t)((v >> 8U) & 0xffU);
    p[3] = (uint8_t)(v & 0xffU);
}

static void write_sctp_hdr(uint8_t *buf, uint16_t sport, uint16_t dport, uint32_t vtag)
{
    put_be16(buf + 0, sport);
    put_be16(buf + 2, dport);
    put_be32(buf + 4, vtag);
    put_be32(buf + 8, 0x12345678U);
}

static size_t append_init_chunk(uint8_t *buf, size_t off, uint8_t type,
                                uint32_t init_tag, uint16_t os, uint16_t mis)
{
    buf[off + 0] = type;
    buf[off + 1] = 0;
    put_be16(buf + off + 2, 20U);
    put_be32(buf + off + 4, init_tag);
    put_be32(buf + off + 8, 106496U);
    put_be16(buf + off + 12, os);
    put_be16(buf + off + 14, mis);
    put_be32(buf + off + 16, 1U);
    return off + 20U;
}

static size_t append_data_chunk(uint8_t *buf, size_t off, uint32_t tsn,
                                uint16_t sid, uint16_t ssn, uint32_t ppid,
                                const uint8_t *payload, size_t plen, bool pad_end)
{
    uint16_t clen = (uint16_t)(16U + plen);
    buf[off + 0] = SCTP_CHUNK_DATA;
    buf[off + 1] = 0x03U; /* B=1, E=1 */
    put_be16(buf + off + 2, clen);
    put_be32(buf + off + 4, tsn);
    put_be16(buf + off + 8, sid);
    put_be16(buf + off + 10, ssn);
    put_be32(buf + off + 12, ppid);
    if (plen > 0U) {
        memcpy(buf + off + 16, payload, plen);
    }
    size_t padded = ((size_t)clen + 3U) & ~3U;
    if (pad_end && padded > clen) {
        memset(buf + off + clen, 0, padded - clen);
        return off + padded;
    }
    return off + clen;
}

static size_t append_sack_chunk(uint8_t *buf, size_t off, uint32_t cum_tsn)
{
    buf[off + 0] = SCTP_CHUNK_SACK;
    buf[off + 1] = 0;
    put_be16(buf + off + 2, 16U);
    put_be32(buf + off + 4, cum_tsn);
    put_be32(buf + off + 8, 65536U);
    put_be16(buf + off + 12, 0U);
    put_be16(buf + off + 14, 0U);
    return off + 16U;
}

static void test_init_ack_bidir_dedup_and_os_mis(void)
{
    sctp_assoc_table_t tbl;
    assert(sctp_table_init(&tbl, 64) == SCTP_OK);

    uint8_t pkt_init[64];
    write_sctp_hdr(pkt_init, 49152U, 38412U, 0U);
    size_t len1 = append_init_chunk(pkt_init, 12, SCTP_CHUNK_INIT, 0x11112222U, 10U, 16U);

    pcap_frame_info_t f1;
    memset(&f1, 0, sizeof(f1));
    f1.src_ip = 0x0100000aU; /* 10.0.0.1 */
    f1.dst_ip = 0x0200000aU; /* 10.0.0.2 */
    f1.sctp_buf = pkt_init;
    f1.sctp_len = len1;

    sctp_packet_info_t info;
    sctp_assoc_t *a1 = NULL;
    assert(sctp_parse(&f1, &tbl, &info, &a1) == SCTP_OK);
    assert(a1 != NULL && tbl.count == 1);
    assert(a1->state == SCTP_STATE_INIT_SEEN);
    assert(a1->init_vtag == 0x11112222U);

    /* Reverse direction INIT-ACK: must deduplicate into the SAME association */
    uint8_t pkt_ack[64];
    write_sctp_hdr(pkt_ack, 38412U, 49152U, 0x11112222U);
    size_t len2 = append_init_chunk(pkt_ack, 12, SCTP_CHUNK_INIT_ACK, 0x33334444U, 20U, 8U);

    pcap_frame_info_t f2;
    memset(&f2, 0, sizeof(f2));
    f2.src_ip = 0x0200000aU; /* 10.0.0.2 */
    f2.dst_ip = 0x0100000aU; /* 10.0.0.1 */
    f2.sctp_buf = pkt_ack;
    f2.sctp_len = len2;

    sctp_assoc_t *a2 = NULL;
    assert(sctp_parse(&f2, &tbl, &info, &a2) == SCTP_OK);
    assert(a2 == a1 && tbl.count == 1);
    assert(a2->pkt_count == 2);
    assert(a2->state == SCTP_STATE_ESTABLISHED);
    assert(a2->ack_vtag == 0x33334444U);
    /* Negotiated OS = min(init_os=10, ack_mis=8) = 8; MIS = min(init_mis=16, ack_os=20) = 16 */
    assert(a2->negotiated_os == 8U);
    assert(a2->negotiated_mis == 16U);

    /* Verify sctp_assoc_find works in both directions */
    assert(sctp_assoc_find(&tbl, 0x0100000aU, 0x0200000aU, 49152U, 38412U) == a1);
    assert(sctp_assoc_find(&tbl, 0x0200000aU, 0x0100000aU, 38412U, 49152U) == a1);

    /* Out-of-order capture: INIT-ACK arrives before INIT */
    uint8_t ooo_ack[64], ooo_init[64];
    write_sctp_hdr(ooo_ack, 38412U, 51000U, 0xAAAA0001U);
    size_t olen1 = append_init_chunk(ooo_ack, 12, SCTP_CHUNK_INIT_ACK, 0xBBBB0002U, 24U, 6U);
    write_sctp_hdr(ooo_init, 51000U, 38412U, 0U);
    size_t olen2 = append_init_chunk(ooo_init, 12, SCTP_CHUNK_INIT, 0xAAAA0001U, 12U, 30U);

    pcap_frame_info_t fo1 = {0}, fo2 = {0};
    fo1.src_ip = 0x0400000aU; fo1.dst_ip = 0x0300000aU; fo1.sctp_buf = ooo_ack; fo1.sctp_len = olen1;
    fo2.src_ip = 0x0300000aU; fo2.dst_ip = 0x0400000aU; fo2.sctp_buf = ooo_init; fo2.sctp_len = olen2;

    sctp_assoc_t *ao = NULL;
    assert(sctp_parse(&fo1, &tbl, &info, &ao) == SCTP_OK);
    assert(sctp_parse(&fo2, &tbl, &info, &ao) == SCTP_OK);
    assert(ao->state == SCTP_STATE_ESTABLISHED);
    /* min(init_os=12, ack_mis=6) = 6; min(init_mis=30, ack_os=24) = 24 */
    assert(ao->negotiated_os == 6U && ao->negotiated_mis == 24U);

    /* Multi-homing merge: secondary MME IP (10.0.0.227) sharing same VTag + port pair merges into same assoc */
    uint8_t mh_pkt[64];
    write_sctp_hdr(mh_pkt, 38412U, 49152U, 0x11112222U); /* Same VTag as a1 */
    mh_pkt[12] = SCTP_CHUNK_HEARTBEAT;
    mh_pkt[13] = 0;
    put_be16(mh_pkt + 14, 4U);
    pcap_frame_info_t f_mh = {0};
    f_mh.src_ip = 0xe300000aU; /* 10.0.0.227 (secondary IP) */
    f_mh.dst_ip = 0x0100000aU; /* 10.0.0.1 */
    f_mh.sctp_buf = mh_pkt;
    f_mh.sctp_len = 16;
    sctp_assoc_t *a_mh = NULL;
    assert(sctp_parse(&f_mh, &tbl, &info, &a_mh) == SCTP_OK);
    assert(a_mh == a1 && tbl.count == 2U && a1->pkt_count == 3U);

    sctp_table_free(&tbl);
    printf("[PASS] test_init_ack_bidir_dedup_and_os_mis\n");
}

static void test_data_sack_ppid_and_abort(void)
{
    sctp_assoc_table_t tbl;
    assert(sctp_table_init(&tbl, 32) == SCTP_OK);

    /* Multi-chunk packet: SACK + DATA(S1AP, 5B unaligned->padded) + DATA(NGAP, 3B) + DATA(other PPID) */
    uint8_t pkt[256];
    write_sctp_hdr(pkt, 36412U, 50000U, 0x55556666U);
    size_t off = 12;
    off = append_sack_chunk(pkt, off, 100U);
    const uint8_t s1ap_bytes[5] = {0x00, 0x11, 0x00, 0x01, 0xAA};
    off = append_data_chunk(pkt, off, 101U, 0U, 1U, SCTP_PPID_S1AP, s1ap_bytes, sizeof(s1ap_bytes), true);
    const uint8_t ngap_bytes[3] = {0x00, 0x15, 0xBB};
    off = append_data_chunk(pkt, off, 102U, 1U, 2U, SCTP_PPID_NGAP, ngap_bytes, sizeof(ngap_bytes), true);
    const uint8_t other_bytes[4] = {1, 2, 3, 4};
    off = append_data_chunk(pkt, off, 103U, 2U, 3U, 99U, other_bytes, sizeof(other_bytes), false);

    pcap_frame_info_t f;
    memset(&f, 0, sizeof(f));
    f.src_ip = 0x01010101U;
    f.dst_ip = 0x02020202U;
    f.sctp_buf = pkt;
    f.sctp_len = off;

    sctp_packet_info_t info;
    sctp_assoc_t *a = NULL;
    assert(sctp_parse(&f, &tbl, &info, &a) == SCTP_OK);
    assert(info.total_chunks == 4);
    assert(info.data_chunk_num == 3);
    assert(info.data_chunks[0].ulp_proto == SCTP_ULP_S1AP && info.data_chunks[0].ulp_len == 5);
    assert(info.data_chunks[0].ulp_payload[4] == 0xAAU);
    assert(info.data_chunks[1].ulp_proto == SCTP_ULP_NGAP && info.data_chunks[1].ulp_len == 3);
    assert(info.data_chunks[2].ulp_proto == SCTP_ULP_OTHER && info.data_chunks[2].ppid == 99U);
    assert(a->sack_chunks == 1 && a->data_chunks == 3);

    /* ABORT + unknown chunk type (0x0E) + HEARTBEAT + ERROR */
    uint8_t pkt_ctrl[64];
    write_sctp_hdr(pkt_ctrl, 50000U, 36412U, 0x55556666U);
    off = 12;
    /* Unknown chunk type 14 (len=4) -> must skip cleanly */
    pkt_ctrl[off] = 14; pkt_ctrl[off + 1] = 0; put_be16(pkt_ctrl + off + 2, 4U); off += 4;
    /* HEARTBEAT (len=4) */
    pkt_ctrl[off] = SCTP_CHUNK_HEARTBEAT; pkt_ctrl[off + 1] = 0; put_be16(pkt_ctrl + off + 2, 4U); off += 4;
    /* ERROR (len=4) */
    pkt_ctrl[off] = SCTP_CHUNK_ERROR; pkt_ctrl[off + 1] = 0; put_be16(pkt_ctrl + off + 2, 4U); off += 4;
    /* ABORT (len=4) */
    pkt_ctrl[off] = SCTP_CHUNK_ABORT; pkt_ctrl[off + 1] = 0; put_be16(pkt_ctrl + off + 2, 4U); off += 4;

    f.sctp_buf = pkt_ctrl;
    f.sctp_len = off;
    assert(sctp_parse(&f, &tbl, &info, &a) == SCTP_OK);
    assert(a->state == SCTP_STATE_ABORTED);
    assert(a->heartbeat_chunks == 1 && a->error_chunks == 1 && a->abort_chunks == 1);

    /* Normal SHUTDOWN (8B) */
    uint8_t pkt_sd[32] = {0};
    write_sctp_hdr(pkt_sd, 50000U, 36412U, 0x55556666U);
    pkt_sd[12] = SCTP_CHUNK_SHUTDOWN;
    put_be16(pkt_sd + 14, 8U);
    put_be32(pkt_sd + 16, 103U);
    f.sctp_buf = pkt_sd;
    f.sctp_len = 20;
    assert(sctp_parse(&f, &tbl, &info, &a) == SCTP_OK);
    assert(a->state == SCTP_STATE_CLOSED && a->shutdown_chunks == 1);

    /* 17 DATA chunks in one packet -> sets data_truncated = true */
    uint8_t pkt_many[512];
    write_sctp_hdr(pkt_many, 36412U, 50000U, 0x55556666U);
    off = 12;
    const uint8_t one_byte[1] = {0x42};
    for (uint32_t i = 0; i < 17U; i++) {
        off = append_data_chunk(pkt_many, off, 200U + i, 0U, (uint16_t)i,
                                SCTP_PPID_S1AP, one_byte, 1U, true);
    }
    f.sctp_buf = pkt_many;
    f.sctp_len = off;
    assert(sctp_parse(&f, &tbl, &info, &a) == SCTP_OK);
    assert(info.data_chunk_num == SCTP_MAX_CHUNKS_PER_PKT && info.data_truncated == true);

    sctp_table_free(&tbl);
    printf("[PASS] test_data_sack_ppid_and_abort\n");
}

static void test_malformed_chunks_and_truncation(void)
{
    sctp_assoc_table_t tbl;
    assert(sctp_table_init(&tbl, 16) == SCTP_OK);

    pcap_frame_info_t f;
    sctp_packet_info_t info;
    memset(&f, 0, sizeof(f));
    f.src_ip = 0x0a000001U;
    f.dst_ip = 0x0a000002U;

    /* 1. Truncated common header (< 12B) */
    uint8_t buf[64] = {0};
    f.sctp_buf = buf;
    f.sctp_len = 10;
    assert(sctp_parse(&f, &tbl, &info, NULL) == SCTP_ERR_TRUNCATED);

    /* 2. Zero-length chunk bomb (len=0) */
    write_sctp_hdr(buf, 1000, 38412, 1);
    buf[12] = SCTP_CHUNK_DATA;
    put_be16(buf + 14, 0U);
    f.sctp_len = 20;
    assert(sctp_parse(&f, &tbl, &info, NULL) == SCTP_ERR_BAD_CHUNK_LEN);

    /* 3. Chunk length < 4 (len=2) */
    put_be16(buf + 14, 2U);
    assert(sctp_parse(&f, &tbl, &info, NULL) == SCTP_ERR_BAD_CHUNK_LEN);

    /* 4. Chunk length exceeds remaining packet bytes */
    put_be16(buf + 14, 100U);
    assert(sctp_parse(&f, &tbl, &info, NULL) == SCTP_ERR_BAD_CHUNK_LEN);

    /* 5. DATA chunk shorter than 16B */
    buf[12] = SCTP_CHUNK_DATA;
    put_be16(buf + 14, 12U);
    f.sctp_len = 24;
    assert(sctp_parse(&f, &tbl, &info, NULL) == SCTP_ERR_BAD_CHUNK_LEN);

    /* 6. INIT chunk shorter than 20B */
    buf[12] = SCTP_CHUNK_INIT;
    put_be16(buf + 14, 16U);
    f.sctp_len = 28;
    assert(sctp_parse(&f, &tbl, &info, NULL) == SCTP_ERR_BAD_CHUNK_LEN);

    /* 7. 12B empty SCTP packet (0 chunks) */
    f.sctp_len = SCTP_COMMON_HDR_LEN;
    assert(sctp_parse(&f, &tbl, &info, NULL) == SCTP_ERR_TRUNCATED);

    /* 8. Truncated SACK (< 16B) and truncated SHUTDOWN (< 8B) */
    buf[12] = SCTP_CHUNK_SACK;
    put_be16(buf + 14, 12U);
    f.sctp_len = 24;
    assert(sctp_parse(&f, &tbl, &info, NULL) == SCTP_ERR_BAD_CHUNK_LEN);

    buf[12] = SCTP_CHUNK_SHUTDOWN;
    put_be16(buf + 14, 4U);
    f.sctp_len = 16;
    assert(sctp_parse(&f, &tbl, &info, NULL) == SCTP_ERR_BAD_CHUNK_LEN);

    /* Ensure malformed packets never polluted association table */
    assert(tbl.count == 0);

    /* 10. Non-S1AP/NGAP port (e.g. X2AP 36422) & non-S1AP/NGAP PPID (99) filtered before assoc creation */
    uint8_t x2_pkt[64] = {0};
    write_sctp_hdr(x2_pkt, 36422U, 36422U, 0x1122U);
    size_t x2_len = append_init_chunk(x2_pkt, 12, SCTP_CHUNK_INIT, 0x99U, 10U, 10U);
    f.sctp_buf = x2_pkt;
    f.sctp_len = x2_len;
    assert(sctp_parse(&f, &tbl, &info, NULL) == SCTP_ERR_FILTERED);
    assert(tbl.count == 0 && tbl.other_sctp_pkts == 1U);

    uint8_t other_ppid_pkt[64] = {0};
    write_sctp_hdr(other_ppid_pkt, 50000U, 36412U, 0x1122U);
    const uint8_t dummy[4] = {1, 2, 3, 4};
    size_t op_len = append_data_chunk(other_ppid_pkt, 12, 1U, 0U, 0U, 99U, dummy, 4U, false);
    f.sctp_buf = other_ppid_pkt;
    f.sctp_len = op_len;
    assert(sctp_parse(&f, &tbl, &info, NULL) == SCTP_ERR_FILTERED);
    assert(tbl.count == 0 && tbl.other_sctp_pkts == 2U);

    sctp_table_free(&tbl);

    /* 9. Small-capacity table full -> SCTP_ERR_TABLE_FULL & *out_assoc == NULL */
    sctp_assoc_table_t small_tbl;
    assert(sctp_table_init(&small_tbl, 2) == SCTP_OK);
    sctp_assoc_t *a = (sctp_assoc_t *)0x1;
    assert(sctp_assoc_add(&small_tbl, 1, 2, 100, 38412, &a) == SCTP_OK && a != NULL);
    assert(sctp_assoc_add(&small_tbl, 1, 3, 101, 38412, &a) == SCTP_OK && a != NULL);
    assert(sctp_assoc_add(&small_tbl, 1, 4, 102, 38412, &a) == SCTP_ERR_TABLE_FULL && a == NULL);
    sctp_table_free(&small_tbl);

    printf("[PASS] test_malformed_chunks_and_truncation\n");
}

int main(void)
{
    test_init_ack_bidir_dedup_and_os_mis();
    test_data_sack_ppid_and_abort();
    test_malformed_chunks_and_truncation();
    printf("All Batch 2 (sctp_parser) tests PASSED!\n");
    return 0;
}
