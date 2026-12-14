#ifndef SIG_SCTP_PARSER_H
#define SIG_SCTP_PARSER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pcap_reader.h"

#ifdef __cplusplus
extern "C" {
#endif

#define SCTP_COMMON_HDR_LEN       12U
#define SCTP_CHUNK_HDR_LEN        4U
#define SCTP_DATA_CHUNK_MIN_LEN   16U
#define SCTP_INIT_CHUNK_MIN_LEN   20U
#define SCTP_SACK_CHUNK_MIN_LEN   16U
#define SCTP_SHUTDOWN_MIN_LEN     8U
#define SCTP_MAX_CHUNKS_PER_PKT   16U
#define SCTP_ASSOC_MAX_CELLS      32U
#define SCTP_ASSOC_MAX_IPS        8U
#define SCTP_DEFAULT_TABLE_CAP    4096U

#define SCTP_PPID_S1AP            18U
#define SCTP_PPID_NGAP            60U
#define SCTP_PORT_S1AP            36412U
#define SCTP_PORT_NGAP            38412U

typedef enum {
    SCTP_CHUNK_DATA          = 0,
    SCTP_CHUNK_INIT          = 1,
    SCTP_CHUNK_INIT_ACK      = 2,
    SCTP_CHUNK_SACK          = 3,
    SCTP_CHUNK_HEARTBEAT     = 4,
    SCTP_CHUNK_ABORT         = 6,
    SCTP_CHUNK_SHUTDOWN      = 7,
    SCTP_CHUNK_ERROR         = 9
} sctp_chunk_type_t;

typedef enum {
    SCTP_ULP_OTHER = 0,
    SCTP_ULP_S1AP  = 18,
    SCTP_ULP_NGAP  = 60
} sctp_ulp_proto_t;

typedef enum {
    SCTP_STATE_UNKNOWN     = 0,
    SCTP_STATE_INIT_SEEN   = 1,
    SCTP_STATE_ESTABLISHED = 2,
    SCTP_STATE_DATA_ACTIVE = 3,
    SCTP_STATE_CLOSED      = 4,
    SCTP_STATE_ABORTED     = 5
} sctp_assoc_state_t;

typedef enum {
    SCTP_OK                =  0,
    SCTP_ERR_FILTERED      =  1, /* Non-S1AP/NGAP port or PPID skipped before assoc creation */
    SCTP_ERR_INVALID_ARG   = -1,
    SCTP_ERR_TRUNCATED     = -2,
    SCTP_ERR_BAD_CHUNK_LEN = -3,
    SCTP_ERR_TABLE_FULL    = -4,
    SCTP_ERR_NO_MEMORY     = -5
} sctp_err_t;

typedef struct {
    bool               in_use;
    uint32_t           assoc_id;
    uint32_t           ip_a;          /* Primary endpoint A IP (network order) */
    uint32_t           ip_b;          /* Primary endpoint B IP (network order) */
    size_t             ep_a_ip_count;
    uint32_t           ep_a_ips[SCTP_ASSOC_MAX_IPS];
    size_t             ep_b_ip_count;
    uint32_t           ep_b_ips[SCTP_ASSOC_MAX_IPS];
    uint16_t           port_a;        /* Normalized endpoint A port (host order) */
    uint16_t           port_b;        /* Normalized endpoint B port (host order) */
    uint32_t           init_vtag;
    uint32_t           ack_vtag;
    uint32_t           vtag_fwd;      /* Observed header VTag (direction 1, multi-homing merge) */
    uint32_t           vtag_rev;      /* Observed header VTag (direction 2, multi-homing merge) */
    bool               has_init;
    bool               has_init_ack;
    uint16_t           init_os;
    uint16_t           init_mis;
    uint16_t           ack_os;
    uint16_t           ack_mis;
    uint16_t           negotiated_os; /* Negotiated Outbound Streams (OS) */
    uint16_t           negotiated_mis;/* Negotiated Max Inbound Streams (MIS) */
    sctp_ulp_proto_t   ulp_proto;     /* S1AP / NGAP / OTHER */
    sctp_assoc_state_t state;
    bool               has_mme_group_id;
    uint16_t           mme_group_id;
    bool               has_mme_code;
    uint8_t            mme_code;
    uint8_t            mme_source_prio;
    bool               has_sgw_ip;
    uint32_t           sgw_ip;        /* SGW IPv4 from S1AP IE 24 / IE 16 */
    uint32_t           gtp_teid;      /* Sample GTP-TEID */
    uint64_t           pkt_count;
    uint64_t           data_chunks;
    uint64_t           sack_chunks;
    uint64_t           heartbeat_chunks;
    uint64_t           abort_chunks;
    uint64_t           shutdown_chunks;
    uint64_t           error_chunks;
    uint64_t           sig_ul_pkts;
    uint64_t           sig_dl_pkts;
    uint64_t           sig_err_pkts;
    uint64_t           paging_pkts;
    size_t             cell_id_count;
    uint64_t           cell_ids[SCTP_ASSOC_MAX_CELLS];
} sctp_assoc_t;

/* Fixed-capacity open-addressing association table for offline analysis.
 * Capacity is set at init time (default SCTP_DEFAULT_TABLE_CAP); full table
 * returns SCTP_ERR_TABLE_FULL to prevent unbounded memory growth. */
typedef struct {
    sctp_assoc_t *buckets;
    size_t        capacity;
    size_t        count;
    uint32_t      next_assoc_id;
    uint64_t      other_sctp_pkts;
} sctp_assoc_table_t;

typedef struct {
    uint32_t         tsn;
    uint16_t         stream_id;
    uint16_t         stream_seq;
    uint32_t         ppid;
    uint8_t          flags;
    sctp_ulp_proto_t ulp_proto;
    const uint8_t   *ulp_payload;
    size_t           ulp_len;
} sctp_data_desc_t;

typedef struct {
    uint16_t         src_port;
    uint16_t         dst_port;
    uint32_t         vtag;
    uint32_t         checksum;
    size_t           total_chunks;
    size_t           data_chunk_num;
    bool             data_truncated;
    sctp_data_desc_t data_chunks[SCTP_MAX_CHUNKS_PER_PKT];
} sctp_packet_info_t;

sctp_err_t sctp_table_init(sctp_assoc_table_t *table, size_t capacity);

void sctp_table_free(sctp_assoc_table_t *table);

sctp_assoc_t *sctp_assoc_find(sctp_assoc_table_t *table,
                              uint32_t src_ip,
                              uint32_t dst_ip,
                              uint16_t src_port,
                              uint16_t dst_port);

sctp_err_t sctp_assoc_add(sctp_assoc_table_t *table,
                          uint32_t src_ip,
                          uint32_t dst_ip,
                          uint16_t src_port,
                          uint16_t dst_port,
                          sctp_assoc_t **out_assoc);

sctp_err_t sctp_parse(const pcap_frame_info_t *frame,
                      sctp_assoc_table_t *table,
                      sctp_packet_info_t *out_pkt,
                      sctp_assoc_t **out_assoc);

#ifdef __cplusplus
}
#endif

#endif /* SIG_SCTP_PARSER_H */
