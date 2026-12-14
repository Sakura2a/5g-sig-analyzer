#include "pcap_reader.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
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

static void put_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xffU);
    p[1] = (uint8_t)((v >> 8U) & 0xffU);
    p[2] = (uint8_t)((v >> 16U) & 0xffU);
    p[3] = (uint8_t)((v >> 24U) & 0xffU);
}

static void put_le16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v & 0xffU);
    p[1] = (uint8_t)((v >> 8U) & 0xffU);
}

static size_t build_eth_vlan_ipv4_sctp(uint8_t *buf,
                                       size_t buf_cap,
                                       bool with_qinq,
                                       uint16_t outer_vid,
                                       uint16_t inner_vid,
                                       uint8_t ip_ihl_words,
                                       uint16_t flags_frag,
                                       uint8_t proto,
                                       size_t payload_len)
{
    size_t l2_len = 14U + (with_qinq ? 8U : 0U);
    size_t ip_hdr_len = (size_t)ip_ihl_words * 4U;
    size_t total = l2_len + ip_hdr_len + payload_len;
    assert(total <= buf_cap);
    memset(buf, 0, total);

    size_t off = 12U; /* dst/src MAC */
    if (with_qinq) {
        put_be16(buf + off, 0x88a8U);
        off += 2;
        put_be16(buf + off, outer_vid);
        off += 2;
        put_be16(buf + off, 0x8100U);
        off += 2;
        put_be16(buf + off, inner_vid);
        off += 2;
    }
    put_be16(buf + off, 0x0800U);
    off += 2;

    uint8_t *ip = buf + off;
    ip[0] = (uint8_t)((4U << 4U) | (ip_ihl_words & 0x0fU));
    put_be16(ip + 2, (uint16_t)(ip_hdr_len + payload_len));
    put_be16(ip + 6, flags_frag);
    ip[8] = 64;
    ip[9] = proto;
    ip[12] = 10; ip[13] = 0; ip[14] = 0; ip[15] = 1;
    ip[16] = 10; ip[17] = 0; ip[18] = 0; ip[19] = 2;

    for (size_t i = 0; i < payload_len; i++) {
        ip[ip_hdr_len + i] = (uint8_t)(0xA0U + (i & 0x0fU));
    }
    return total;
}

static size_t build_sll_ipv4_sctp(uint8_t *buf, size_t buf_cap, size_t payload_len)
{
    size_t total = 16U + 20U + payload_len;
    assert(total <= buf_cap);
    memset(buf, 0, total);
    put_be16(buf + 14, 0x0800U);

    uint8_t *ip = buf + 16;
    ip[0] = 0x45U;
    put_be16(ip + 2, (uint16_t)(20U + payload_len));
    ip[8] = 64;
    ip[9] = IPPROTO_SCTP_NUM;
    ip[12] = 192; ip[13] = 168; ip[14] = 1; ip[15] = 10;
    ip[16] = 192; ip[17] = 168; ip[18] = 1; ip[19] = 20;
    for (size_t i = 0; i < payload_len; i++) {
        ip[20 + i] = (uint8_t)(0xB0U + (i & 0x0fU));
    }
    return total;
}

static void write_pcap_hdr(FILE *fp, uint32_t magic, uint32_t dlt, bool big_endian)
{
    uint8_t hdr[24] = {0};
    if (big_endian) {
        put_be32(hdr + 0, magic);
        put_be16(hdr + 4, 2);
        put_be16(hdr + 6, 4);
        put_be32(hdr + 16, 65535);
        put_be32(hdr + 20, dlt);
    } else {
        put_le32(hdr + 0, magic);
        put_le16(hdr + 4, 2);
        put_le16(hdr + 6, 4);
        put_le32(hdr + 16, 65535);
        put_le32(hdr + 20, dlt);
    }
    assert(fwrite(hdr, 1, sizeof(hdr), fp) == sizeof(hdr));
}

static void write_pcap_pkt(FILE *fp, uint32_t sec, uint32_t usec,
                           const uint8_t *data, size_t len, bool big_endian)
{
    uint8_t rec[16] = {0};
    if (big_endian) {
        put_be32(rec + 0, sec);
        put_be32(rec + 4, usec);
        put_be32(rec + 8, (uint32_t)len);
        put_be32(rec + 12, (uint32_t)len);
    } else {
        put_le32(rec + 0, sec);
        put_le32(rec + 4, usec);
        put_le32(rec + 8, (uint32_t)len);
        put_le32(rec + 12, (uint32_t)len);
    }
    assert(fwrite(rec, 1, sizeof(rec), fp) == sizeof(rec));
    if (len > 0U) {
        assert(fwrite(data, 1, len, fp) == len);
    }
}

static void test_normal_qinq_frag_and_delta_time(void)
{
    const char *path = "test_batch1_normal.pcap";
    FILE *fp = fopen(path, "wb");
    assert(fp != NULL);
    write_pcap_hdr(fp, 0xa1b2c3d4U, PCAP_DLT_EN10MB, false);

    uint8_t f1[256], f2[256], f3[256], f4[256];
    size_t l1 = build_eth_vlan_ipv4_sctp(f1, sizeof(f1), true, 100, 200, 6, 0x0000U, IPPROTO_SCTP_NUM, 20);
    size_t l2 = build_eth_vlan_ipv4_sctp(f2, sizeof(f2), false, 0, 0, 5, 0x2000U, IPPROTO_SCTP_NUM, 16); /* MF=1, off=0 */
    size_t l3 = build_eth_vlan_ipv4_sctp(f3, sizeof(f3), false, 0, 0, 5, 0x0010U, IPPROTO_SCTP_NUM, 16); /* MF=0, off=128B */
    size_t l4 = build_eth_vlan_ipv4_sctp(f4, sizeof(f4), false, 0, 0, 5, 0x0000U, 17 /* UDP */, 12);

    write_pcap_pkt(fp, 1700000000U, 100000U, f1, l1, false);
    write_pcap_pkt(fp, 1700000000U, 105500U, f2, l2, false);
    write_pcap_pkt(fp, 1700000000U, 102000U, f3, l3, false); /* Backward timestamp: -3.5 ms */
    write_pcap_pkt(fp, 1700000001U, 102000U, f4, l4, false);
    fclose(fp);

    pcap_reader_t *r = NULL;
    assert(pcap_open(path, &r) == PCAP_OK);

    pcap_frame_info_t info;
    assert(pcap_next_frame(r, &info) == PCAP_OK);
    assert(info.frame_no == 1 && info.delta_ns == 0);
    assert(info.vlan_outer_id == 100 && info.vlan_inner_id == 200);
    assert(info.sctp_len == 20 && info.sctp_buf[0] == 0xA0U);

    assert(pcap_next_frame(r, &info) == PCAP_ERR_IP_FRAGMENT);
    assert(info.frame_no == 2 && info.delta_ns == 5500000LL);
    assert(info.ip_mf == true && info.ip_frag_offset == 0U);

    assert(pcap_next_frame(r, &info) == PCAP_ERR_IP_FRAGMENT);
    assert(info.frame_no == 3 && info.delta_ns == -3500000LL);
    assert(info.ip_mf == false && info.ip_frag_offset == 128U);

    assert(pcap_next_frame(r, &info) == PCAP_ERR_NON_IPV4_SCTP);
    assert(info.frame_no == 4 && info.delta_ns == 1000000000LL);

    assert(pcap_next_frame(r, &info) == PCAP_ERR_EOF);

    const pcap_stats_t *st = pcap_get_stats(r);
    assert(st->total_pkts == 4 && st->total_bytes == l1 + l2 + l3 + l4);
    assert(st->sctp_pkts == 1 && st->frag_pkts == 2 && st->malformed_pkts == 0);

    /* Seek to frame 1 must NOT pollute stats */
    assert(pcap_read_frame_at(r, 1, &info) == PCAP_OK);
    assert(info.frame_no == 1 && info.vlan_outer_id == 100);
    assert(st->total_pkts == 4 && st->sctp_pkts == 1);

    pcap_close(r);
    remove(path);
    printf("[PASS] test_normal_qinq_frag_and_delta_time\n");
}

static void test_endian_nanosec_and_linux_sll(void)
{
    uint8_t sll[128];
    size_t slen = build_sll_ipv4_sctp(sll, sizeof(sll), 16);

    /* 1. Big-endian (swapped) microsecond magic 0xd4c3b2a1 + DLT_LINUX_SLL */
    const char *p_be = "test_batch1_be.pcap";
    FILE *fp = fopen(p_be, "wb");
    assert(fp != NULL);
    write_pcap_hdr(fp, 0xa1b2c3d4U, PCAP_DLT_LINUX_SLL, true);
    write_pcap_pkt(fp, 1700000000U, 250U, sll, slen, true);
    fclose(fp);

    pcap_reader_t *r = NULL;
    pcap_frame_info_t info;
    assert(pcap_open(p_be, &r) == PCAP_OK);
    assert(pcap_next_frame(r, &info) == PCAP_OK);
    assert(info.is_nanosec == false && info.sctp_len == 16 && info.sctp_buf[0] == 0xB0U);
    pcap_close(r);
    remove(p_be);

    /* 2. Native nanosecond magic 0xa1b23c4d */
    const char *p_ns = "test_batch1_ns.pcap";
    fp = fopen(p_ns, "wb");
    assert(fp != NULL);
    write_pcap_hdr(fp, 0xa1b23c4dU, PCAP_DLT_LINUX_SLL, false);
    write_pcap_pkt(fp, 1700000000U, 100U, sll, slen, false);
    write_pcap_pkt(fp, 1700000000U, 350U, sll, slen, false);
    fclose(fp);

    assert(pcap_open(p_ns, &r) == PCAP_OK);
    assert(pcap_next_frame(r, &info) == PCAP_OK);
    assert(info.is_nanosec == true);
    assert(pcap_next_frame(r, &info) == PCAP_OK);
    assert(info.delta_ns == 250LL);
    pcap_close(r);
    remove(p_ns);

    /* 3. Swapped nanosecond magic 0x4d3cb2a1 */
    const char *p_ns_be = "test_batch1_ns_be.pcap";
    fp = fopen(p_ns_be, "wb");
    assert(fp != NULL);
    write_pcap_hdr(fp, 0xa1b23c4dU, PCAP_DLT_LINUX_SLL, true);
    write_pcap_pkt(fp, 1700000000U, 500U, sll, slen, true);
    fclose(fp);

    assert(pcap_open(p_ns_be, &r) == PCAP_OK);
    assert(pcap_next_frame(r, &info) == PCAP_OK);
    assert(info.is_nanosec == true && info.sctp_len == 16);
    pcap_close(r);
    remove(p_ns_be);

    printf("[PASS] test_endian_nanosec_and_linux_sll\n");
}

static void test_file_errors_and_malformed_bounds(void)
{
    pcap_reader_t *r = NULL;
    pcap_frame_info_t info;

    /* 1. Bad magic */
    const char *p_bad = "test_batch1_bad.pcap";
    FILE *fp = fopen(p_bad, "wb");
    assert(fp != NULL);
    write_pcap_hdr(fp, 0xdeadbeefU, PCAP_DLT_EN10MB, false);
    fclose(fp);
    assert(pcap_open(p_bad, &r) == PCAP_ERR_BAD_MAGIC && r == NULL);

    /* 2. Truncated 24B global header (only 10 bytes) */
    fp = fopen(p_bad, "wb");
    assert(fp != NULL);
    uint8_t tiny[10] = {0};
    assert(fwrite(tiny, 1, sizeof(tiny), fp) == sizeof(tiny));
    fclose(fp);
    assert(pcap_open(p_bad, &r) == PCAP_ERR_TRUNCATED && r == NULL);

    /* 3. Truncated 16B packet header (8 bytes trailing) */
    fp = fopen(p_bad, "wb");
    assert(fp != NULL);
    write_pcap_hdr(fp, 0xa1b2c3d4U, PCAP_DLT_EN10MB, false);
    assert(fwrite(tiny, 1, 8, fp) == 8);
    fclose(fp);
    assert(pcap_open(p_bad, &r) == PCAP_OK);
    assert(pcap_next_frame(r, &info) == PCAP_ERR_TRUNCATED);
    assert(pcap_get_stats(r)->malformed_pkts == 1 && pcap_get_stats(r)->total_bytes == 0);
    pcap_close(r);

    /* 4. Oversized incl_len (> PCAP_MAX_SNAP_LEN) must not pollute total_bytes */
    fp = fopen(p_bad, "wb");
    assert(fp != NULL);
    write_pcap_hdr(fp, 0xa1b2c3d4U, PCAP_DLT_EN10MB, false);
    uint8_t bad_rec[16] = {0};
    put_le32(bad_rec + 8, 0x00100000U); /* 1MB > 65535 */
    put_le32(bad_rec + 12, 0x00100000U);
    assert(fwrite(bad_rec, 1, sizeof(bad_rec), fp) == sizeof(bad_rec));
    fclose(fp);
    assert(pcap_open(p_bad, &r) == PCAP_OK);
    assert(pcap_next_frame(r, &info) == PCAP_ERR_TRUNCATED);
    assert(pcap_get_stats(r)->total_bytes == 0 && pcap_get_stats(r)->malformed_pkts == 1);
    pcap_close(r);
    remove(p_bad);

    /* 5. Raw L2 malformed bounds */
    uint8_t bad[256];
    memset(bad, 0, sizeof(bad));
    assert(pcap_parse_raw_l2(bad, 10, PCAP_DLT_EN10MB, 1, &info) == PCAP_ERR_TRUNCATED);

    size_t len = build_eth_vlan_ipv4_sctp(bad, sizeof(bad), false, 0, 0, 5, 0, IPPROTO_SCTP_NUM, 12);
    put_be16(bad + 14 + 2, 1500U);
    assert(pcap_parse_raw_l2(bad, len, PCAP_DLT_EN10MB, 2, &info) == PCAP_ERR_TRUNCATED);

    len = build_eth_vlan_ipv4_sctp(bad, sizeof(bad), false, 0, 0, 5, 0, IPPROTO_SCTP_NUM, 8);
    bad[14] = 0x4fU;
    assert(pcap_parse_raw_l2(bad, len, PCAP_DLT_EN10MB, 3, &info) == PCAP_ERR_TRUNCATED);

    memset(bad, 0, sizeof(bad));
    put_be16(bad + 12, 0x88a8U);
    assert(pcap_parse_raw_l2(bad, 16, PCAP_DLT_EN10MB, 4, &info) == PCAP_ERR_TRUNCATED);

    /* 6. Zero-length SCTP payload (ip_total_len == ip_hdr_len) */
    len = build_eth_vlan_ipv4_sctp(bad, sizeof(bad), false, 0, 0, 5, 0, IPPROTO_SCTP_NUM, 0);
    assert(pcap_parse_raw_l2(bad, len, PCAP_DLT_EN10MB, 5, &info) == PCAP_ERR_TRUNCATED);
    assert(info.sctp_buf == NULL && info.sctp_len == 0);

    printf("[PASS] test_file_errors_and_malformed_bounds\n");
}

int main(void)
{
    test_normal_qinq_frag_and_delta_time();
    test_endian_nanosec_and_linux_sll();
    test_file_errors_and_malformed_bounds();
    printf("All Batch 1 (pcap_reader) review-fixed tests PASSED!\n");
    return 0;
}
