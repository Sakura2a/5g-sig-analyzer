#ifndef SIG_TOPO_EXPORT_H
#define SIG_TOPO_EXPORT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pcap_reader.h"
#include "sctp_parser.h"
#include "s1ap_ngap_decoder.h"

#ifdef __cplusplus
extern "C" {
#endif

#define TOPO_MAX_RAN_NODES     256U
#define TOPO_MAX_CN_NODES      64U
#define TOPO_MAX_CELLS         1024U
#define TOPO_MAX_UES           4096U
#define TOPO_MAX_PROC_STATS    64U
#define TOPO_MAX_FAULT_ITEMS   64U
#define TOPO_CAUSE_GROUP_COUNT 6U
#define TOPO_REG_STAT_COUNT    9U
#define TOPO_MAX_CAUSE_BUCKETS 16U
#define TOPO_MAX_GTPU_NODES    64U

typedef enum {
    TOPO_OK              =  0,
    TOPO_ERR_INVALID_ARG = -1,
    TOPO_ERR_IO          = -2,
    TOPO_ERR_NO_MEMORY   = -3
} topo_err_t;

typedef struct {
    uint32_t    ip;
    sig_proto_t proto;
    bool        has_node_id;
    uint32_t    ran_node_id;
    char        node_name[64];
    char        primary_plmn[16];
    uint64_t    msg_count;
} topo_ran_node_t;

typedef struct {
    uint32_t    ip;
    uint16_t    port;
    sig_proto_t proto;
    uint64_t    msg_count;
} topo_cn_node_t;

typedef struct {
    sig_proto_t proto;
    char        plmn_str[16];
    uint32_t    tac;
    uint64_t    cell_id;
    uint32_t    serving_ran_ip;
    uint64_t    msg_count;
} topo_cell_t;

typedef struct {
    sig_proto_t proto;
    bool        has_ran_ue_id;
    uint64_t    ran_ue_id;
    bool        has_cn_ue_id;
    uint64_t    cn_ue_id;
    char        plmn_str[16];
    uint32_t    tac;
    uint64_t    cell_id;
    char        last_cause[48];
    uint8_t     pending_nas_proc; /* 0=none, 1=attach, 2=tau */
} topo_ue_t;

typedef struct {
    uint32_t ip_a;
    uint32_t ip_b;
    uint32_t sample_teid;
    uint64_t pkts;
} topo_gtpu_peer_t;

typedef struct {
    char     cause[48];
    uint64_t count;
} topo_cause_bucket_t;

typedef struct {
    uint64_t            attempts;
    uint64_t            success;
    uint64_t            explicit_fail;
    size_t              cause_count;
    topo_cause_bucket_t causes[TOPO_MAX_CAUSE_BUCKETS];
} topo_kpi_stat_t;

typedef struct {
    uint64_t total;
    uint64_t service_req;
    uint64_t attach_req;
    uint64_t tau_req;
    uint64_t other;
    uint64_t other_plain;
    uint64_t other_cipher;
} topo_nas_group_t;

typedef struct {
    sig_proto_t proto;
    int32_t     procedure_code;
    char        proc_name[48];
    uint64_t    count;
} topo_proc_stat_t;

typedef struct {
    const char *proc_name;
    const char *proto_label;
    const char *proto_code;
    const char *desc;
    uint64_t    count;
    double      ratio_pct;
} topo_reg_stat_t;

typedef struct {
    sig_proto_t       proto;
    sig_cause_group_t cause_group;
    char              cause_name[48];
    uint64_t          count;
} topo_fault_item_t;

typedef struct {
    uint64_t          s1ap_by_group[TOPO_CAUSE_GROUP_COUNT];
    uint64_t          ngap_by_group[TOPO_CAUSE_GROUP_COUNT];
    uint64_t          s1ap_total;
    uint64_t          ngap_total;
    size_t            detail_count;
    topo_fault_item_t details[TOPO_MAX_FAULT_ITEMS];
} topo_fault_summary_t;

typedef struct {
    uint64_t             files_analyzed;
    pcap_stats_t         pcap_stats;
    uint64_t             frag_reassembled;
    uint64_t             frag_unreassembled;
    uint64_t             decode_errors;
    uint64_t             total_decoded_pdus;

    size_t               ran_node_count;
    topo_ran_node_t     *ran_nodes;

    size_t               cn_node_count;
    topo_cn_node_t      *cn_nodes;

    size_t               cell_count;
    topo_cell_t         *cells;

    size_t               ue_count;
    topo_ue_t           *ues;

    size_t               proc_stat_count;
    topo_proc_stat_t     proc_stats[TOPO_MAX_PROC_STATS];

    /* NAS message counters split by outer carrier (InitialUEMessage vs UplinkNASTransport) */
    topo_nas_group_t     nas_4g_init;
    topo_nas_group_t     nas_4g_uplink;
    topo_nas_group_t     nas_5g_init;
    topo_nas_group_t     nas_5g_uplink;

    /* 4G & 5G KPI success/failure + cause statistics (for success_stats JSON) */
    topo_kpi_stat_t      kpi_4g_attach;
    topo_kpi_stat_t      kpi_4g_tau;
    topo_kpi_stat_t      kpi_4g_service;
    topo_kpi_stat_t      kpi_4g_erab;
    topo_kpi_stat_t      kpi_4g_ho;
    uint64_t             ho_4g_notify;
    topo_kpi_stat_t      kpi_4g_paging;
    topo_kpi_stat_t      kpi_4g_rel_err;

    topo_kpi_stat_t      kpi_5g_reg;
    topo_kpi_stat_t      kpi_5g_service;
    topo_kpi_stat_t      kpi_5g_pdu;
    topo_kpi_stat_t      kpi_5g_ho;
    uint64_t             ho_5g_notify;
    topo_kpi_stat_t      kpi_5g_paging;
    topo_kpi_stat_t      kpi_5g_rel_err;

    size_t               gtpu_peer_count;
    topo_gtpu_peer_t     gtpu_peers[TOPO_MAX_GTPU_NODES];

    topo_fault_summary_t faults;
} topo_ctx_t;

topo_err_t topo_init(topo_ctx_t *ctx);

void topo_free(topo_ctx_t *ctx);

void topo_set_pcap_stats(topo_ctx_t *ctx,
                         const pcap_stats_t *stats,
                         uint64_t decode_errors);

void topo_set_frag_stats(topo_ctx_t *ctx,
                         uint64_t frag_reassembled,
                         uint64_t frag_unreassembled);

void topo_set_files_analyzed(topo_ctx_t *ctx, uint64_t files_analyzed);

topo_err_t topo_ingest(topo_ctx_t *ctx,
                       const pcap_frame_info_t *frame,
                       sctp_assoc_t *assoc,
                       const sig_record_t *sig);

void topo_ingest_gtpu(topo_ctx_t *ctx,
                      uint32_t src_ip,
                      uint32_t dst_ip,
                      uint32_t teid);

topo_err_t topo_fault_summary(const topo_ctx_t *ctx,
                              topo_fault_summary_t *out_summary);

size_t topo_collect_reg_stats(const topo_ctx_t *ctx,
                              topo_reg_stat_t out[TOPO_REG_STAT_COUNT]);

topo_err_t topo_export_json(const topo_ctx_t *ctx,
                            const sctp_assoc_table_t *assoc_table,
                            const char *json_path);

topo_err_t topo_render_json_buf(const topo_ctx_t *ctx,
                                const sctp_assoc_table_t *assoc_table,
                                char **out_json,
                                size_t *out_len);

topo_err_t topo_render_stats_json_buf(const topo_ctx_t *ctx,
                                      const sctp_assoc_table_t *assoc_table,
                                      char **out_json,
                                      size_t *out_len);

#ifdef __cplusplus
}
#endif

#endif /* SIG_TOPO_EXPORT_H */
