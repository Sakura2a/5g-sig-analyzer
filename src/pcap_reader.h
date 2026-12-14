#ifndef SIG_PCAP_READER_H
#define SIG_PCAP_READER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PCAP_GLOBAL_HDR_LEN   24U
#define PCAP_RECORD_HDR_LEN   16U
#define PCAP_MAX_SNAP_LEN     65535U
#define PCAP_DLT_EN10MB       1U
#define PCAP_DLT_LINUX_SLL    113U
#define IPPROTO_SCTP_NUM      132U

typedef enum {
    PCAP_OK                  =  0,
    PCAP_ERR_EOF             =  1,
    PCAP_ERR_INVALID_ARG     = -1,
    PCAP_ERR_IO              = -2,
    PCAP_ERR_BAD_MAGIC       = -3,
    PCAP_ERR_UNSUPPORTED_DLT = -4,
    PCAP_ERR_TRUNCATED       = -5,
    PCAP_ERR_NON_IPV4_SCTP   = -6,
    PCAP_ERR_IP_FRAGMENT     = -7,
    PCAP_ERR_NO_MEMORY       = -8
} pcap_err_t;

typedef struct {
    uint64_t total_pkts;
    uint64_t total_bytes;
    uint64_t sctp_pkts;
    uint64_t frag_pkts;
    uint64_t malformed_pkts;
} pcap_stats_t;

typedef struct pcap_reader pcap_reader_t;

typedef struct {
    uint32_t       frame_no;
    uint32_t       ts_sec;
    uint32_t       ts_usec;
    bool           is_nanosec;
    int64_t        delta_ns;
    uint32_t       incl_len;
    uint32_t       orig_len;
    uint16_t       vlan_outer_id;
    uint16_t       vlan_inner_id;
    uint32_t       src_ip;         /* Network byte order */
    uint32_t       dst_ip;         /* Network byte order */
    uint16_t       ip_id;          /* IPv4 Identification (host order) */
    uint8_t        ip_proto;
    bool           ip_mf;          /* IPv4 More Fragments flag */
    uint16_t       ip_frag_offset; /* IPv4 Fragment Offset in bytes */
    const uint8_t *sctp_buf;       /* Zero-copy slice into reader buffer */
    size_t         sctp_len;
    bool           is_gtpu;        /* UDP 2152 GTPv1-U packet */
    uint16_t       udp_src_port;
    uint16_t       udp_dst_port;
    uint32_t       gtp_teid;
} pcap_frame_info_t;

pcap_err_t pcap_open(const char *filepath, pcap_reader_t **out_reader);

pcap_err_t pcap_next_frame(pcap_reader_t *reader, pcap_frame_info_t *out_frame);

pcap_err_t pcap_read_frame_at(pcap_reader_t *reader,
                              uint32_t target_frame_no,
                              pcap_frame_info_t *out_frame);

pcap_err_t pcap_parse_raw_l2(const uint8_t *raw_l2_buf,
                             size_t raw_len,
                             uint32_t dlt_type,
                             uint32_t frame_no,
                             pcap_frame_info_t *out_frame);

const pcap_stats_t *pcap_get_stats(const pcap_reader_t *reader);

void pcap_close(pcap_reader_t *reader);

#ifdef __cplusplus
}
#endif

#endif /* SIG_PCAP_READER_H */
