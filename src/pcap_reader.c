#include "pcap_reader.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PCAP_MAGIC_USEC_NATIVE  0xa1b2c3d4U
#define PCAP_MAGIC_USEC_SWAPPED 0xd4c3b2a1U
#define PCAP_MAGIC_NSEC_NATIVE  0xa1b23c4dU
#define PCAP_MAGIC_NSEC_SWAPPED 0x4d3cb2a1U
#define PCAPNG_MAGIC_SHB        0x0a0d0d0aU
#define PCAPNG_BT_IDB           0x00000001U
#define PCAPNG_BT_EPB           0x00000006U
#define PCAPNG_BYTE_ORDER_MAGIC 0x1a2b3c4dU
#define PCAPNG_BYTE_ORDER_SWAP  0x4d3c2b1aU
#define PCAPNG_MAX_BLOCK_LEN    (16U * 1024U * 1024U)

#define ETH_HDR_LEN             14U
#define SLL_HDR_LEN             16U
#define VLAN_TAG_LEN            4U
#define IPV4_MIN_HDR_LEN        20U

#define ETHERTYPE_IPV4          0x0800U
#define ETHERTYPE_VLAN_8021Q    0x8100U
#define ETHERTYPE_VLAN_QINQ     0x88a8U

struct pcap_reader {
    FILE        *fp;
    bool         is_pcapng;
    bool         swapped;
    bool         nanosec;
    bool         fatal_desync;
    uint32_t     dlt_type;
    uint32_t     snaplen;
    uint32_t     cur_frame_no;
    bool         has_prev_ts;
    uint64_t     prev_ts_ns;
    pcap_stats_t stats;
    uint8_t     *frame_buf;
    size_t       frame_buf_cap;
};

static uint16_t bswap16(uint16_t v)
{
    return (uint16_t)((v << 8U) | (v >> 8U));
}

static uint32_t bswap32(uint32_t v)
{
    return ((v & 0x000000ffU) << 24U) |
           ((v & 0x0000ff00U) << 8U)  |
           ((v & 0x00ff0000U) >> 8U)  |
           ((v & 0xff000000U) >> 24U);
}

static uint16_t read_be16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8U) | (uint16_t)p[1]);
}

static uint32_t read_u32_raw(const uint8_t *p, bool swap)
{
    uint32_t v = 0;
    memcpy(&v, p, sizeof(v));
    return swap ? bswap32(v) : v;
}

static uint16_t read_u16_raw(const uint8_t *p, bool swap)
{
    uint16_t v = 0;
    memcpy(&v, p, sizeof(v));
    return swap ? bswap16(v) : v;
}

static uint64_t calc_ts_ns(uint32_t sec, uint32_t subsec, bool nanosec)
{
    uint64_t ns = (uint64_t)sec * 1000000000ULL;
    ns += nanosec ? (uint64_t)subsec : ((uint64_t)subsec * 1000ULL);
    return ns;
}

pcap_err_t pcap_open(const char *filepath, pcap_reader_t **out_reader)
{
    if (!filepath || !out_reader) {
        return PCAP_ERR_INVALID_ARG;
    }
    *out_reader = NULL;

    FILE *fp = fopen(filepath, "rb");
    if (!fp) {
        return PCAP_ERR_IO;
    }

    uint8_t hdr_raw[PCAP_GLOBAL_HDR_LEN];
    if (fread(hdr_raw, 1, PCAP_GLOBAL_HDR_LEN, fp) != PCAP_GLOBAL_HDR_LEN) {
        fclose(fp);
        return PCAP_ERR_TRUNCATED;
    }

    uint32_t magic = 0;
    memcpy(&magic, hdr_raw, sizeof(magic));

    if (magic == PCAPNG_MAGIC_SHB) {
        uint32_t bom = 0;
        memcpy(&bom, hdr_raw + 8, sizeof(bom));
        bool ng_swapped = false;
        if (bom == PCAPNG_BYTE_ORDER_MAGIC) {
            ng_swapped = false;
        } else if (bom == PCAPNG_BYTE_ORDER_SWAP) {
            ng_swapped = true;
        } else {
            fclose(fp);
            return PCAP_ERR_BAD_MAGIC;
        }
        uint32_t shb_len = read_u32_raw(hdr_raw + 4, ng_swapped);
        if (shb_len < 28U || (shb_len & 3U) != 0U || shb_len > PCAPNG_MAX_BLOCK_LEN ||
            fseek(fp, (long)shb_len, SEEK_SET) != 0) {
            fclose(fp);
            return PCAP_ERR_TRUNCATED;
        }
        pcap_reader_t *r = calloc(1, sizeof(*r));
        if (!r) {
            fclose(fp);
            return PCAP_ERR_NO_MEMORY;
        }
        r->frame_buf = malloc(PCAP_MAX_SNAP_LEN);
        if (!r->frame_buf) {
            free(r);
            fclose(fp);
            return PCAP_ERR_NO_MEMORY;
        }
        r->fp = fp;
        r->is_pcapng = true;
        r->swapped = ng_swapped;
        r->dlt_type = PCAP_DLT_EN10MB;
        r->snaplen = PCAP_MAX_SNAP_LEN;
        r->frame_buf_cap = PCAP_MAX_SNAP_LEN;
        *out_reader = r;
        return PCAP_OK;
    }

    bool swapped = false;
    bool nanosec = false;
    if (magic == PCAP_MAGIC_USEC_NATIVE) {
        swapped = false;
        nanosec = false;
    } else if (magic == PCAP_MAGIC_USEC_SWAPPED) {
        swapped = true;
        nanosec = false;
    } else if (magic == PCAP_MAGIC_NSEC_NATIVE) {
        swapped = false;
        nanosec = true;
    } else if (magic == PCAP_MAGIC_NSEC_SWAPPED) {
        swapped = true;
        nanosec = true;
    } else {
        fclose(fp);
        return PCAP_ERR_BAD_MAGIC;
    }

    uint16_t ver_major = read_u16_raw(hdr_raw + 4, swapped);
    (void)ver_major;
    uint32_t snaplen = read_u32_raw(hdr_raw + 16, swapped);
    uint32_t network = read_u32_raw(hdr_raw + 20, swapped);

    if (network != PCAP_DLT_EN10MB && network != PCAP_DLT_LINUX_SLL) {
        fclose(fp);
        return PCAP_ERR_UNSUPPORTED_DLT;
    }

    size_t buf_cap = (snaplen > 0U && snaplen <= PCAP_MAX_SNAP_LEN)
                         ? (size_t)snaplen
                         : (size_t)PCAP_MAX_SNAP_LEN;

    pcap_reader_t *r = calloc(1, sizeof(*r));
    if (!r) {
        fclose(fp);
        return PCAP_ERR_NO_MEMORY;
    }

    r->frame_buf = malloc(buf_cap);
    if (!r->frame_buf) {
        free(r);
        fclose(fp);
        return PCAP_ERR_NO_MEMORY;
    }

    r->fp = fp;
    r->swapped = swapped;
    r->nanosec = nanosec;
    r->dlt_type = network;
    r->snaplen = (uint32_t)buf_cap;
    r->frame_buf_cap = buf_cap;

    *out_reader = r;
    return PCAP_OK;
}

static pcap_err_t parse_raw_l2_inplace(const uint8_t *raw_l2_buf,
                                       size_t raw_len,
                                       uint32_t dlt_type,
                                       uint32_t frame_no,
                                       pcap_frame_info_t *out_frame)
{
    out_frame->frame_no = frame_no;
    out_frame->vlan_outer_id = 0;
    out_frame->vlan_inner_id = 0;
    out_frame->src_ip = 0;
    out_frame->dst_ip = 0;
    out_frame->ip_proto = 0;
    out_frame->ip_mf = false;
    out_frame->ip_frag_offset = 0;
    out_frame->sctp_buf = NULL;
    out_frame->sctp_len = 0;

    size_t offset = 0;
    uint16_t ethertype = 0;

    if (dlt_type == PCAP_DLT_EN10MB) {
        if (raw_len < ETH_HDR_LEN) {
            return PCAP_ERR_TRUNCATED;
        }
        ethertype = read_be16(raw_l2_buf + 12);
        offset = ETH_HDR_LEN;
    } else if (dlt_type == PCAP_DLT_LINUX_SLL) {
        if (raw_len < SLL_HDR_LEN) {
            return PCAP_ERR_TRUNCATED;
        }
        ethertype = read_be16(raw_l2_buf + 14);
        offset = SLL_HDR_LEN;
    } else {
        return PCAP_ERR_UNSUPPORTED_DLT;
    }

    /* Strip up to 2 VLAN tags (802.1Q / QinQ) */
    for (int vlan_depth = 0; vlan_depth < 2; vlan_depth++) {
        if (ethertype != ETHERTYPE_VLAN_8021Q && ethertype != ETHERTYPE_VLAN_QINQ) {
            break;
        }
        if (raw_len - offset < VLAN_TAG_LEN) {
            return PCAP_ERR_TRUNCATED;
        }
        uint16_t tci = read_be16(raw_l2_buf + offset);
        uint16_t vid = (uint16_t)(tci & 0x0fffU);
        if (vlan_depth == 0) {
            out_frame->vlan_outer_id = vid;
        } else {
            out_frame->vlan_inner_id = vid;
        }
        ethertype = read_be16(raw_l2_buf + offset + 2);
        offset += VLAN_TAG_LEN;
    }

    if (ethertype != ETHERTYPE_IPV4) {
        return PCAP_ERR_NON_IPV4_SCTP;
    }

    size_t rem_len = raw_len - offset;
    if (rem_len < IPV4_MIN_HDR_LEN) {
        return PCAP_ERR_TRUNCATED;
    }

    const uint8_t *ip = raw_l2_buf + offset;
    uint8_t ver = (uint8_t)(ip[0] >> 4U);
    uint8_t ihl = (uint8_t)(ip[0] & 0x0fU);
    size_t ip_hdr_len = (size_t)ihl * 4U;

    if (ver != 4U || ihl < 5U || ip_hdr_len > rem_len) {
        return PCAP_ERR_TRUNCATED;
    }

    uint16_t ip_total_len = read_be16(ip + 2);
    if (ip_total_len < ip_hdr_len || ip_total_len > rem_len) {
        return PCAP_ERR_TRUNCATED;
    }

    uint16_t ip_id = read_be16(ip + 4);
    uint16_t flags_frag = read_be16(ip + 6);
    bool mf = (flags_frag & 0x2000U) != 0U;
    uint16_t frag_off_bytes = (uint16_t)((flags_frag & 0x1fffU) * 8U);

    out_frame->ip_id = ip_id;
    out_frame->ip_proto = ip[9];
    memcpy(&out_frame->src_ip, ip + 12, sizeof(out_frame->src_ip));
    memcpy(&out_frame->dst_ip, ip + 16, sizeof(out_frame->dst_ip));
    out_frame->ip_mf = mf;
    out_frame->ip_frag_offset = frag_off_bytes;

    if (mf || frag_off_bytes > 0U) {
        if (ip_total_len > ip_hdr_len) {
            out_frame->sctp_buf = ip + ip_hdr_len;
            out_frame->sctp_len = (size_t)ip_total_len - ip_hdr_len;
        }
        return PCAP_ERR_IP_FRAGMENT;
    }

    if (out_frame->ip_proto != IPPROTO_SCTP_NUM) {
        size_t l4_len = (size_t)ip_total_len - ip_hdr_len;
        const uint8_t *l4_ptr = ip + ip_hdr_len;
        if (out_frame->ip_proto == 17U && l4_len >= 16U) {
            uint16_t sp = read_be16(l4_ptr);
            uint16_t dp = read_be16(l4_ptr + 2);
            if ((sp == 2152U || dp == 2152U) && ((l4_ptr[8] >> 5U) & 0x07U) == 1U) {
                out_frame->is_gtpu = true;
                out_frame->udp_src_port = sp;
                out_frame->udp_dst_port = dp;
                out_frame->gtp_teid = ((uint32_t)l4_ptr[12] << 24U) |
                                      ((uint32_t)l4_ptr[13] << 16U) |
                                      ((uint32_t)l4_ptr[14] << 8U) |
                                      (uint32_t)l4_ptr[15];
            }
        }
        return PCAP_ERR_NON_IPV4_SCTP;
    }

    if (ip_total_len == ip_hdr_len) {
        out_frame->sctp_buf = NULL;
        out_frame->sctp_len = 0;
        return PCAP_ERR_TRUNCATED;
    }

    out_frame->sctp_buf = ip + ip_hdr_len;
    out_frame->sctp_len = (size_t)ip_total_len - ip_hdr_len;
    return PCAP_OK;
}

pcap_err_t pcap_parse_raw_l2(const uint8_t *raw_l2_buf,
                             size_t raw_len,
                             uint32_t dlt_type,
                             uint32_t frame_no,
                             pcap_frame_info_t *out_frame)
{
    if (!raw_l2_buf || !out_frame) {
        return PCAP_ERR_INVALID_ARG;
    }
    memset(out_frame, 0, sizeof(*out_frame));
    return parse_raw_l2_inplace(raw_l2_buf, raw_len, dlt_type, frame_no, out_frame);
}

static pcap_err_t pcapng_next_frame(pcap_reader_t *reader, pcap_frame_info_t *out_frame)
{
    uint8_t bhdr[8];
    while (true) {
        size_t nread = fread(bhdr, 1, 8U, reader->fp);
        if (nread == 0U) {
            return PCAP_ERR_EOF;
        }
        if (nread < 8U) {
            reader->stats.malformed_pkts++;
            reader->fatal_desync = true;
            return PCAP_ERR_TRUNCATED;
        }
        uint32_t btype = read_u32_raw(bhdr + 0, reader->swapped);
        uint32_t blen  = read_u32_raw(bhdr + 4, reader->swapped);
        if (blen < 12U || (blen & 3U) != 0U || blen > PCAPNG_MAX_BLOCK_LEN) {
            reader->stats.malformed_pkts++;
            reader->fatal_desync = true;
            return PCAP_ERR_TRUNCATED;
        }
        long body_len = (long)(blen - 8U);

        if (btype == PCAPNG_BT_IDB && blen >= 20U) {
            uint8_t idb[8];
            if (fread(idb, 1, 8U, reader->fp) != 8U) {
                reader->fatal_desync = true;
                return PCAP_ERR_TRUNCATED;
            }
            reader->dlt_type = read_u16_raw(idb, reader->swapped);
            if (fseek(reader->fp, body_len - 8L, SEEK_CUR) != 0) {
                reader->fatal_desync = true;
                return PCAP_ERR_IO;
            }
            continue;
        }

        if (btype != PCAPNG_BT_EPB || blen < 32U) {
            if (fseek(reader->fp, body_len, SEEK_CUR) != 0) {
                reader->fatal_desync = true;
                return PCAP_ERR_EOF;
            }
            continue;
        }

        uint8_t epb[20];
        if (fread(epb, 1, 20U, reader->fp) != 20U) {
            reader->stats.malformed_pkts++;
            reader->fatal_desync = true;
            return PCAP_ERR_TRUNCATED;
        }
        uint32_t ts_hi    = read_u32_raw(epb + 4, reader->swapped);
        uint32_t ts_lo    = read_u32_raw(epb + 8, reader->swapped);
        uint32_t incl_len = read_u32_raw(epb + 12, reader->swapped);
        uint32_t orig_len = read_u32_raw(epb + 16, reader->swapped);

        uint64_t ts_us = (((uint64_t)ts_hi) << 32U) | (uint64_t)ts_lo;
        uint32_t ts_sec = (uint32_t)(ts_us / 1000000ULL);
        uint32_t ts_usec = (uint32_t)(ts_us % 1000000ULL);

        reader->cur_frame_no++;
        reader->stats.total_pkts++;

        uint64_t cur_ns = calc_ts_ns(ts_sec, ts_usec, false);
        int64_t delta_ns = 0;
        if (reader->has_prev_ts) {
            delta_ns = (cur_ns >= reader->prev_ts_ns)
                           ? (int64_t)(cur_ns - reader->prev_ts_ns)
                           : -(int64_t)(reader->prev_ts_ns - cur_ns);
        }
        reader->prev_ts_ns = cur_ns;
        reader->has_prev_ts = true;

        out_frame->frame_no = reader->cur_frame_no;
        out_frame->ts_sec = ts_sec;
        out_frame->ts_usec = ts_usec;
        out_frame->delta_ns = delta_ns;
        out_frame->incl_len = incl_len;
        out_frame->orig_len = orig_len;

        long rem_block = body_len - 20L;
        if (incl_len > PCAP_MAX_SNAP_LEN || (long)incl_len > rem_block) {
            reader->stats.malformed_pkts++;
            if (fseek(reader->fp, rem_block, SEEK_CUR) != 0) {
                reader->fatal_desync = true;
            }
            return PCAP_ERR_TRUNCATED;
        }
        if (incl_len > 0U && fread(reader->frame_buf, 1, incl_len, reader->fp) != incl_len) {
            reader->stats.malformed_pkts++;
            reader->fatal_desync = true;
            return PCAP_ERR_TRUNCATED;
        }
        if (rem_block > (long)incl_len &&
            fseek(reader->fp, rem_block - (long)incl_len, SEEK_CUR) != 0) {
            reader->fatal_desync = true;
            return PCAP_ERR_IO;
        }
        reader->stats.total_bytes += incl_len;

        pcap_err_t rc = parse_raw_l2_inplace(reader->frame_buf, incl_len,
                                             reader->dlt_type, reader->cur_frame_no, out_frame);
        if (rc == PCAP_OK) {
            reader->stats.sctp_pkts++;
        } else if (rc == PCAP_ERR_IP_FRAGMENT) {
            reader->stats.frag_pkts++;
        } else if (rc == PCAP_ERR_TRUNCATED) {
            reader->stats.malformed_pkts++;
        }
        return rc;
    }
}

pcap_err_t pcap_next_frame(pcap_reader_t *reader, pcap_frame_info_t *out_frame)
{
    if (!reader || !out_frame) {
        return PCAP_ERR_INVALID_ARG;
    }
    if (reader->fatal_desync) {
        return PCAP_ERR_IO;
    }

    memset(out_frame, 0, sizeof(*out_frame));

    if (reader->is_pcapng) {
        return pcapng_next_frame(reader, out_frame);
    }

    uint8_t rec_raw[PCAP_RECORD_HDR_LEN];
    size_t nread = fread(rec_raw, 1, PCAP_RECORD_HDR_LEN, reader->fp);
    if (nread == 0U) {
        return PCAP_ERR_EOF;
    }
    if (nread < PCAP_RECORD_HDR_LEN) {
        reader->stats.malformed_pkts++;
        reader->fatal_desync = true;
        return PCAP_ERR_TRUNCATED;
    }

    uint32_t ts_sec   = read_u32_raw(rec_raw + 0,  reader->swapped);
    uint32_t ts_usec  = read_u32_raw(rec_raw + 4,  reader->swapped);
    uint32_t incl_len = read_u32_raw(rec_raw + 8,  reader->swapped);
    uint32_t orig_len = read_u32_raw(rec_raw + 12, reader->swapped);

    reader->cur_frame_no++;
    reader->stats.total_pkts++;

    uint64_t cur_ns = calc_ts_ns(ts_sec, ts_usec, reader->nanosec);
    int64_t delta_ns = 0;
    if (reader->has_prev_ts) {
        delta_ns = (cur_ns >= reader->prev_ts_ns)
                       ? (int64_t)(cur_ns - reader->prev_ts_ns)
                       : -(int64_t)(reader->prev_ts_ns - cur_ns);
    }
    reader->prev_ts_ns = cur_ns;
    reader->has_prev_ts = true;

    out_frame->frame_no   = reader->cur_frame_no;
    out_frame->ts_sec     = ts_sec;
    out_frame->ts_usec    = ts_usec;
    out_frame->is_nanosec = reader->nanosec;
    out_frame->delta_ns   = delta_ns;
    out_frame->incl_len   = incl_len;
    out_frame->orig_len   = orig_len;

    if (incl_len > PCAP_MAX_SNAP_LEN) {
        reader->stats.malformed_pkts++;
        if (fseek(reader->fp, (long)incl_len, SEEK_CUR) != 0) {
            reader->fatal_desync = true;
        }
        return PCAP_ERR_TRUNCATED;
    }

    if (incl_len > reader->frame_buf_cap) {
        uint8_t *new_buf = realloc(reader->frame_buf, incl_len);
        if (!new_buf) {
            reader->stats.malformed_pkts++;
            reader->fatal_desync = true;
            return PCAP_ERR_NO_MEMORY;
        }
        reader->frame_buf = new_buf;
        reader->frame_buf_cap = incl_len;
    }

    if (incl_len > 0U && fread(reader->frame_buf, 1, incl_len, reader->fp) != incl_len) {
        reader->stats.malformed_pkts++;
        reader->fatal_desync = true;
        return PCAP_ERR_TRUNCATED;
    }

    reader->stats.total_bytes += incl_len;

    pcap_err_t rc = parse_raw_l2_inplace(reader->frame_buf,
                                         incl_len,
                                         reader->dlt_type,
                                         reader->cur_frame_no,
                                         out_frame);
    if (rc == PCAP_OK) {
        reader->stats.sctp_pkts++;
    } else if (rc == PCAP_ERR_IP_FRAGMENT) {
        reader->stats.frag_pkts++;
    } else if (rc == PCAP_ERR_TRUNCATED) {
        reader->stats.malformed_pkts++;
    }
    return rc;
}

pcap_err_t pcap_read_frame_at(pcap_reader_t *reader,
                              uint32_t target_frame_no,
                              pcap_frame_info_t *out_frame)
{
    if (!reader || !out_frame || target_frame_no == 0U) {
        return PCAP_ERR_INVALID_ARG;
    }

    pcap_stats_t saved_stats = reader->stats;

    if (fseek(reader->fp, (long)PCAP_GLOBAL_HDR_LEN, SEEK_SET) != 0) {
        return PCAP_ERR_IO;
    }
    reader->cur_frame_no = 0;
    reader->has_prev_ts = false;
    reader->prev_ts_ns = 0;
    reader->fatal_desync = false;

    pcap_err_t rc = PCAP_ERR_EOF;
    while (true) {
        rc = pcap_next_frame(reader, out_frame);
        if (rc == PCAP_ERR_EOF || reader->cur_frame_no == target_frame_no) {
            break;
        }
        if (reader->fatal_desync || rc == PCAP_ERR_IO || rc == PCAP_ERR_NO_MEMORY) {
            break;
        }
    }

    reader->stats = saved_stats;
    return rc;
}

const pcap_stats_t *pcap_get_stats(const pcap_reader_t *reader)
{
    return reader ? &reader->stats : NULL;
}

void pcap_close(pcap_reader_t *reader)
{
    if (!reader) {
        return;
    }
    if (reader->fp) {
        fclose(reader->fp);
    }
    free(reader->frame_buf);
    free(reader);
}
