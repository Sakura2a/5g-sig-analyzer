#include "pcap_reader.h"
#include "frag_cache.h"
#include "sctp_parser.h"
#include "s1ap_ngap_decoder.h"
#include "topo_export.h"
#include "topo_html.h"
#include "http_server.h"

#include <dirent.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#define MOCK_MAX_UES 256U

typedef enum {
    CLI_MODE_NONE         = 0,
    CLI_MODE_ANALYZE      = 1,
    CLI_MODE_REPLAY_FRAME = 2,
    CLI_MODE_SERVE        = 3,
    CLI_MODE_ANALYZE_DIR  = 4,
    CLI_MODE_HELP         = 5
} cli_mode_t;

typedef enum {
    PROTO_FILTER_ALL  = 0,
    PROTO_FILTER_S1AP = 18,
    PROTO_FILTER_NGAP = 60
} proto_filter_t;

typedef struct {
    cli_mode_t     mode;
    const char    *pcap_path;
    const char    *out_json_path;
    uint32_t       replay_frame_no;
    uint16_t       serve_port;
    proto_filter_t proto_filter;
    bool           errors_only;
} cli_opts_t;

/* Lightweight Mock UEContext state machine for single-frame GDB debugging */
typedef enum {
    UE_STATE_IDLE       = 0,
    UE_STATE_INITIAL_UE = 1,
    UE_STATE_ACTIVE     = 2,
    UE_STATE_RELEASING  = 3,
    UE_STATE_RELEASED   = 4,
    UE_STATE_ERROR      = 5
} mock_ue_state_t;

typedef struct {
    bool            in_use;
    sig_proto_t     proto;
    bool            has_ran_ue_id;
    uint64_t        ran_ue_id;
    bool            has_cn_ue_id;
    uint64_t        cn_ue_id;
    mock_ue_state_t state;
    char            plmn_str[16];
    uint32_t        tac;
    uint64_t        cell_id;
    char            last_cause[48];
    uint32_t        last_frame_no;
} mock_ue_ctx_t;

typedef struct {
    mock_ue_ctx_t entries[MOCK_MAX_UES];
    size_t        count;
} mock_ue_table_t;

static const char *ue_state_str(mock_ue_state_t st)
{
    switch (st) {
    case UE_STATE_INITIAL_UE: return "INITIAL_UE";
    case UE_STATE_ACTIVE:     return "ACTIVE";
    case UE_STATE_RELEASING:  return "RELEASING";
    case UE_STATE_RELEASED:   return "RELEASED";
    case UE_STATE_ERROR:      return "ERROR";
    default:                  return "IDLE";
    }
}

static void format_ipv4(uint32_t ip_be, char out[16])
{
    const uint8_t *b = (const uint8_t *)&ip_be;
    snprintf(out, 16, "%u.%u.%u.%u", b[0], b[1], b[2], b[3]);
}

/* GDB-friendly state transition hook: break mock_ue_step to inspect each PDU */
static mock_ue_ctx_t *mock_ue_step(mock_ue_table_t *tbl,
                                   uint32_t frame_no,
                                   const sig_record_t *rec)
{
    if (!tbl || !rec || (!rec->has_ran_ue_id && !rec->has_cn_ue_id)) {
        return NULL;
    }

    mock_ue_ctx_t *ctx = NULL;
    for (size_t i = 0; i < tbl->count; i++) {
        mock_ue_ctx_t *c = &tbl->entries[i];
        if (c->proto != rec->proto) {
            continue;
        }
        if ((rec->has_ran_ue_id && c->has_ran_ue_id && c->ran_ue_id == rec->ran_ue_id) ||
            (rec->has_cn_ue_id && c->has_cn_ue_id && c->cn_ue_id == rec->cn_ue_id)) {
            ctx = c;
            break;
        }
    }

    if (!ctx) {
        if (tbl->count >= MOCK_MAX_UES) {
            return NULL;
        }
        ctx = &tbl->entries[tbl->count++];
        memset(ctx, 0, sizeof(*ctx));
        ctx->in_use = true;
        ctx->proto = rec->proto;
        ctx->state = UE_STATE_IDLE;
    }

    if (rec->has_ran_ue_id) {
        ctx->has_ran_ue_id = true;
        ctx->ran_ue_id = rec->ran_ue_id;
    }
    if (rec->has_cn_ue_id) {
        ctx->has_cn_ue_id = true;
        ctx->cn_ue_id = rec->cn_ue_id;
    }
    if (rec->has_plmn) {
        snprintf(ctx->plmn_str, sizeof(ctx->plmn_str), "%s", rec->plmn_str);
    }
    if (rec->has_tac) {
        ctx->tac = rec->tac;
    }
    if (rec->has_cell_id) {
        ctx->cell_id = rec->cell_id;
    }
    if (rec->has_cause) {
        snprintf(ctx->last_cause, sizeof(ctx->last_cause), "%s", rec->cause_name);
    }
    ctx->last_frame_no = frame_no;

    if (strcmp(rec->proc_name, "InitialUEMessage") == 0) {
        ctx->state = UE_STATE_INITIAL_UE;
    } else if (strcmp(rec->proc_name, "RerouteNASRequest") == 0) {
        ctx->state = UE_STATE_ACTIVE;
    } else if (strcmp(rec->proc_name, "UEContextReleaseCommand") == 0) {
        ctx->state = UE_STATE_RELEASING;
    } else if (strcmp(rec->proc_name, "UEContextReleaseComplete") == 0) {
        ctx->state = UE_STATE_RELEASED;
    } else if (strcmp(rec->proc_name, "ErrorIndication") == 0) {
        ctx->state = UE_STATE_ERROR;
    }
    return ctx;
}

static bool proto_matches_filter(uint32_t ppid, proto_filter_t filter)
{
    if (filter == PROTO_FILTER_ALL) {
        return true;
    }
    return ppid == (uint32_t)filter;
}

static void print_sig_summary(uint32_t frame_no,
                              const pcap_frame_info_t *frame,
                              const sig_record_t *rec,
                              const mock_ue_ctx_t *ue)
{
    char src[16], dst[16];
    format_ipv4(frame->src_ip, src);
    format_ipv4(frame->dst_ip, dst);
    printf("[Frame %u] %s -> %s | %s %s",
           frame_no, src, dst,
           rec->proto == SIG_PROTO_S1AP ? "S1AP" : "NGAP",
           rec->proc_name);
    if (rec->has_plmn) {
        printf(" PLMN=%s", rec->plmn_str);
    }
    if (rec->has_tac) {
        printf(" TAC=0x%x", rec->tac);
    }
    if (rec->has_cell_id) {
        printf(" CellID=0x%llx", (unsigned long long)rec->cell_id);
    }
    if (rec->has_ran_node_id) {
        printf(" RANNodeID=0x%x", rec->ran_node_id);
    }
    if (rec->has_cause) {
        printf(" Cause=%s", rec->cause_name);
    }
    if (ue) {
        printf(" [MockUE state=%s ran_ue=%llu cn_ue=%llu]",
               ue_state_str(ue->state),
               (unsigned long long)ue->ran_ue_id,
               (unsigned long long)ue->cn_ue_id);
    }
    printf("\n");
}

static void print_usage(FILE *out, const char *prog)
{
    fprintf(out,
            "Usage:\n"
            "  %s <file.pcap> [--out <topo.json>] [--proto s1ap|ngap] [--errors-only]\n"
            "  %s <dir>       [--out <topo.json>] [--proto s1ap|ngap] [--errors-only]\n"
            "  %s --analyze <file.pcap> [--out <topo.json>] [--proto s1ap|ngap] [--errors-only]\n"
            "  %s --analyze-dir <dir>   [--out <topo.json>] [--proto s1ap|ngap] [--errors-only]\n"
            "  %s --replay-frame <N> <file.pcap> [--proto s1ap|ngap] [--errors-only]\n"
            "  %s --serve <port> <file.pcap> [--proto s1ap|ngap]\n"
            "  %s --help\n"
            "\n"
            "Options:\n"
            "  <file.pcap>          Auto-analyze single PCAP/PCAPNG file (default out: ./topo.json + ./topo.html)\n"
            "  <dir>                Auto-merge all .pcap/.pcapng files in directory (default out: ./topo.json + ./topo.html)\n"
            "  --out <path>         Output JSON path (HTML report written alongside with .html suffix)\n"
            "  --replay-frame <N>   Decode and inspect a single 1-based frame number\n"
            "  --proto s1ap|ngap    Filter signaling protocol\n"
            "  --errors-only        Print only malformed/error frames\n"
            "  --serve <port>       Start HTTP API server (/api/v1/topology, /api/v1/stats)\n"
            "  --help, -h           Show this help message\n",
            prog, prog, prog, prog, prog, prog, prog);
}

static bool parse_u32(const char *s, uint32_t *out)
{
    if (!s || s[0] < '0' || s[0] > '9') {
        return false;
    }
    errno = 0;
    char *end = NULL;
    unsigned long v = strtoul(s, &end, 10);
    if (errno != 0 || end == s || *end != '\0' || v == 0UL || v > 0xffffffffUL) {
        return false;
    }
    *out = (uint32_t)v;
    return true;
}

static int parse_cli(int argc, char *argv[], cli_opts_t *opts)
{
    memset(opts, 0, sizeof(*opts));
    opts->out_json_path = "topo.json";

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            opts->mode = CLI_MODE_HELP;
            return 0;
        } else if (strcmp(argv[i], "--analyze") == 0 && i + 1 < argc) {
            if (opts->mode != CLI_MODE_NONE) {
                return 1;
            }
            opts->mode = CLI_MODE_ANALYZE;
            opts->pcap_path = argv[++i];
        } else if (strcmp(argv[i], "--analyze-dir") == 0 && i + 1 < argc) {
            if (opts->mode != CLI_MODE_NONE) {
                return 1;
            }
            opts->mode = CLI_MODE_ANALYZE_DIR;
            opts->pcap_path = argv[++i];
        } else if (strcmp(argv[i], "--replay-frame") == 0 && i + 2 < argc) {
            if (opts->mode != CLI_MODE_NONE) {
                return 1;
            }
            opts->mode = CLI_MODE_REPLAY_FRAME;
            if (!parse_u32(argv[++i], &opts->replay_frame_no)) {
                return 1;
            }
            opts->pcap_path = argv[++i];
        } else if (strcmp(argv[i], "--serve") == 0 && i + 2 < argc) {
            if (opts->mode != CLI_MODE_NONE) {
                return 1;
            }
            uint32_t port = 0;
            if (!parse_u32(argv[++i], &port) || port > 65535U) {
                return 1;
            }
            opts->mode = CLI_MODE_SERVE;
            opts->serve_port = (uint16_t)port;
            opts->pcap_path = argv[++i];
        } else if (strcmp(argv[i], "--out") == 0 && i + 1 < argc) {
            opts->out_json_path = argv[++i];
        } else if (strcmp(argv[i], "--proto") == 0 && i + 1 < argc) {
            const char *p = argv[++i];
            if (strcmp(p, "s1ap") == 0) {
                opts->proto_filter = PROTO_FILTER_S1AP;
            } else if (strcmp(p, "ngap") == 0) {
                opts->proto_filter = PROTO_FILTER_NGAP;
            } else {
                return 1;
            }
        } else if (strcmp(argv[i], "--errors-only") == 0) {
            opts->errors_only = true;
        } else if (argv[i][0] != '-' && opts->mode == CLI_MODE_NONE) {
            struct stat st;
            if (stat(argv[i], &st) == 0 && S_ISDIR(st.st_mode)) {
                opts->mode = CLI_MODE_ANALYZE_DIR;
            } else {
                opts->mode = CLI_MODE_ANALYZE;
            }
            opts->pcap_path = argv[i];
        } else {
            return 1;
        }
    }

    return (opts->mode != CLI_MODE_NONE && opts->pcap_path != NULL) ? 0 : 1;
}

static bool is_sig_3gpp_error(const sig_record_t *rec)
{
    if (rec->pdu_type == SIG_PDU_UNSUCCESSFUL_OUTCOME) {
        return true;
    }
    if (strcmp(rec->proc_name, "ErrorIndication") == 0 ||
        strcmp(rec->proc_name, "NASNonDeliveryIndication") == 0 ||
        strcmp(rec->proc_name, "Reset") == 0 ||
        strcmp(rec->proc_name, "LocationReportingFailureIndication") == 0) {
        return true;
    }
    if (!rec->has_cause) {
        return false;
    }
    if (rec->cause_group == SIG_CAUSE_NAS && rec->cause_value == 0U) {
        return false;
    }
    if (rec->cause_group == SIG_CAUSE_RADIO_NETWORK) {
        if (rec->proto == SIG_PROTO_S1AP &&
            (rec->cause_value == 2U || rec->cause_value == 3U || rec->cause_value == 20U)) {
            return false;
        }
        if (rec->proto == SIG_PROTO_NGAP &&
            (rec->cause_value == 2U || rec->cause_value == 3U || rec->cause_value == 4U)) {
            return false;
        }
    }
    return true;
}

static void process_sctp_frame(const pcap_frame_info_t *frame,
                               sctp_assoc_table_t *assoc_tbl,
                               topo_ctx_t *topo,
                               mock_ue_table_t *ue_tbl,
                               const cli_opts_t *opts,
                               uint64_t *decode_errs)
{
    sctp_packet_info_t spkt;
    sctp_assoc_t *assoc = NULL;
    sctp_err_t src = sctp_parse(frame, assoc_tbl, &spkt, &assoc);
    if (src == SCTP_ERR_FILTERED) {
        return;
    }
    if (src != SCTP_OK) {
        (*decode_errs)++;
        if (opts->errors_only) {
            printf("[ERROR][Frame %u] SCTP err=%d\n", frame->frame_no, (int)src);
        }
        return;
    }

    for (size_t i = 0; i < spkt.data_chunk_num; i++) {
        const sctp_data_desc_t *d = &spkt.data_chunks[i];
        if (!proto_matches_filter(d->ppid, opts->proto_filter)) {
            continue;
        }
        sig_record_t rec;
        sig_dec_err_t drc = decoder_extract_topo(d->ppid, d->ulp_payload, d->ulp_len, &rec);
        if (drc == SIG_DEC_ERR_UNSUPPORTED_PPID) {
            continue;
        }
        if (drc != SIG_DEC_OK) {
            (*decode_errs)++;
            if (opts->errors_only) {
                printf("[ERROR][Frame %u] APER decode err=%d (ppid=%u)\n",
                       frame->frame_no, (int)drc, d->ppid);
            }
            continue;
        }
        mock_ue_ctx_t *ue = mock_ue_step(ue_tbl, frame->frame_no, &rec);
        if (assoc) {
            bool is_dl = (spkt.src_port == SCTP_PORT_S1AP || spkt.src_port == SCTP_PORT_NGAP);
            if (is_dl) {
                assoc->sig_dl_pkts++;
            } else {
                assoc->sig_ul_pkts++;
            }
            if (is_sig_3gpp_error(&rec)) {
                assoc->sig_err_pkts++;
            }
            if (strcmp(rec.proc_name, "Paging") == 0) {
                assoc->paging_pkts++;
            }
            if (rec.mme_source_prio > 0U) {
                if (rec.has_mme_group_id &&
                    (!assoc->has_mme_group_id || rec.mme_source_prio > assoc->mme_source_prio)) {
                    assoc->has_mme_group_id = true;
                    assoc->mme_group_id = rec.mme_group_id;
                }
                if (rec.has_mme_code &&
                    (!assoc->has_mme_code || rec.mme_source_prio > assoc->mme_source_prio)) {
                    assoc->has_mme_code = true;
                    assoc->mme_code = rec.mme_code;
                }
                if (rec.mme_source_prio > assoc->mme_source_prio) {
                    assoc->mme_source_prio = rec.mme_source_prio;
                }
            }
            if (rec.has_sgw_ip && !assoc->has_sgw_ip) {
                assoc->has_sgw_ip = true;
                assoc->sgw_ip = rec.sgw_ip;
                assoc->gtp_teid = rec.gtp_teid;
            }
        }
        if (!opts->errors_only && opts->mode == CLI_MODE_ANALYZE) {
            print_sig_summary(frame->frame_no, frame, &rec, ue);
        }
        (void)topo_ingest(topo, frame, assoc, &rec);
    }
}

static void feed_pcap_into_pipeline(pcap_reader_t *reader,
                                    frag_cache_t *fcache,
                                    sctp_assoc_table_t *assoc_tbl,
                                    topo_ctx_t *topo,
                                    mock_ue_table_t *ue_tbl,
                                    const cli_opts_t *opts,
                                    uint64_t *decode_errs)
{
    pcap_frame_info_t frame;
    while (true) {
        pcap_err_t prc = pcap_next_frame(reader, &frame);
        if (prc == PCAP_ERR_EOF) {
            break;
        }
        if (prc == PCAP_ERR_NON_IPV4_SCTP) {
            if (frame.is_gtpu) {
                topo_ingest_gtpu(topo, frame.src_ip, frame.dst_ip, frame.gtp_teid);
            }
            continue;
        }
        if (prc == PCAP_ERR_IP_FRAGMENT) {
            pcap_frame_info_t complete;
            uint8_t *reasm_buf = NULL;
            frag_err_t frc = frag_cache_push(fcache, &frame, &complete, &reasm_buf);
            if (frc == FRAG_COMPLETE) {
                if (complete.ip_proto == IPPROTO_SCTP_NUM) {
                    process_sctp_frame(&complete, assoc_tbl, topo, ue_tbl, opts, decode_errs);
                }
                free(reasm_buf);
            } else if (opts->errors_only) {
                printf("[ERROR][Frame %u] PCAP/IPv4 err=%d (mf=%d, frag_off=%u)\n",
                       frame.frame_no, (int)prc, frame.ip_mf ? 1 : 0, frame.ip_frag_offset);
            }
            continue;
        }
        if (prc != PCAP_OK) {
            (*decode_errs)++;
            if (opts->errors_only) {
                printf("[ERROR][Frame %u] PCAP/IPv4 err=%d (mf=%d, frag_off=%u)\n",
                       frame.frame_no, (int)prc, frame.ip_mf ? 1 : 0, frame.ip_frag_offset);
            }
            if (prc == PCAP_ERR_IO || prc == PCAP_ERR_NO_MEMORY) {
                break;
            }
            continue;
        }

        process_sctp_frame(&frame, assoc_tbl, topo, ue_tbl, opts, decode_errs);
    }
}

static void run_full_pipeline(pcap_reader_t *reader,
                              sctp_assoc_table_t *assoc_tbl,
                              topo_ctx_t *topo,
                              mock_ue_table_t *ue_tbl,
                              const cli_opts_t *opts)
{
    frag_cache_t fcache;
    (void)frag_cache_init(&fcache, FRAG_DEFAULT_TIMEOUT_SEC, FRAG_DEFAULT_MAX_ENTRIES);

    uint64_t decode_errs = 0;
    feed_pcap_into_pipeline(reader, &fcache, assoc_tbl, topo, ue_tbl, opts, &decode_errs);

    frag_cache_flush(&fcache);
    const frag_stats_t *fst = frag_cache_stats(&fcache);
    topo_set_files_analyzed(topo, 1U);
    topo_set_pcap_stats(topo, pcap_get_stats(reader), decode_errs);
    if (fst) {
        topo_set_frag_stats(topo, fst->frag_reassembled, fst->frag_unreassembled);
    }
    frag_cache_free(&fcache);
}

static bool has_pcap_ext(const char *name)
{
    size_t len = strlen(name);
    if (len >= 5U && strcmp(name + len - 5U, ".pcap") == 0) {
        return true;
    }
    if (len >= 7U && strcmp(name + len - 7U, ".pcapng") == 0) {
        return true;
    }
    return false;
}

static int cmp_str_ptr(const void *a, const void *b)
{
    const char *sa = *(const char *const *)a;
    const char *sb = *(const char *const *)b;
    return strcmp(sa, sb);
}

static int export_json_and_html(const topo_ctx_t *topo,
                                const sctp_assoc_table_t *assoc_tbl,
                                const char *out_json_path)
{
    if (topo_export_json(topo, assoc_tbl, out_json_path) != TOPO_OK) {
        fprintf(stderr, "Error: failed to export JSON to '%s'\n", out_json_path);
        return 2;
    }
    if (strcmp(out_json_path, "-") != 0 && strcmp(out_json_path, "/dev/null") != 0) {
        char html_path[512];
        size_t jlen = strlen(out_json_path);
        if (jlen >= 5U && strcmp(out_json_path + jlen - 5U, ".json") == 0 &&
            jlen < sizeof(html_path)) {
            memcpy(html_path, out_json_path, jlen - 5U);
            snprintf(html_path + jlen - 5U, sizeof(html_path) - (jlen - 5U), ".html");
        } else {
            snprintf(html_path, sizeof(html_path), "%s.html", out_json_path);
        }
        if (topo_export_html(topo, assoc_tbl, html_path) != TOPO_OK) {
            fprintf(stderr, "Error: failed to export HTML to '%s'\n", html_path);
            return 2;
        }
        char detail_path[528];
        size_t hlen = strlen(html_path);
        if (hlen >= 5U && strcmp(html_path + hlen - 5U, ".html") == 0 &&
            hlen + 8U < sizeof(detail_path)) {
            memcpy(detail_path, html_path, hlen - 5U);
            snprintf(detail_path + hlen - 5U, sizeof(detail_path) - (hlen - 5U), "-detail.html");
        } else {
            snprintf(detail_path, sizeof(detail_path), "%s-detail.html", html_path);
        }
        const char *slash = strrchr(html_path, '/');
        const char *main_base = slash ? (slash + 1) : html_path;
        if (topo_export_detail_html(topo, assoc_tbl, detail_path, main_base) != TOPO_OK) {
            fprintf(stderr, "Error: failed to export detail HTML to '%s'\n", detail_path);
            return 2;
        }
    }
    return 0;
}

static int run_analyze_dir(const cli_opts_t *opts,
                           sctp_assoc_table_t *assoc_tbl,
                           topo_ctx_t *topo,
                           mock_ue_table_t *ue_tbl)
{
    DIR *dir = opendir(opts->pcap_path);
    if (!dir) {
        fprintf(stderr, "Error: cannot open directory '%s'\n", opts->pcap_path);
        return 2;
    }

    char **files = NULL;
    size_t file_cnt = 0;
    size_t file_cap = 0;
    struct dirent *ent = NULL;
    while ((ent = readdir(dir)) != NULL) {
        if (!has_pcap_ext(ent->d_name)) {
            continue;
        }
        if (file_cnt >= file_cap) {
            size_t new_cap = (file_cap == 0U) ? 16U : (file_cap * 2U);
            char **nf = realloc(files, new_cap * sizeof(*nf));
            if (!nf) {
                break;
            }
            files = nf;
            file_cap = new_cap;
        }
        size_t nlen = strlen(ent->d_name) + 1U;
        char *dup = malloc(nlen);
        if (!dup) {
            break;
        }
        memcpy(dup, ent->d_name, nlen);
        files[file_cnt++] = dup;
    }
    closedir(dir);

    if (file_cnt == 0U) {
        fprintf(stderr, "Error: no .pcap/.pcapng files found in '%s'\n", opts->pcap_path);
        free(files);
        return 2;
    }

    qsort(files, file_cnt, sizeof(*files), cmp_str_ptr);

    frag_cache_t fcache;
    (void)frag_cache_init(&fcache, FRAG_DEFAULT_TIMEOUT_SEC, FRAG_DEFAULT_MAX_ENTRIES);

    pcap_stats_t total_st;
    memset(&total_st, 0, sizeof(total_st));
    uint64_t decode_errs = 0;
    uint64_t opened_files = 0;

    for (size_t i = 0; i < file_cnt; i++) {
        char full_path[1024];
        snprintf(full_path, sizeof(full_path), "%s/%s", opts->pcap_path, files[i]);
        pcap_reader_t *r = NULL;
        pcap_err_t prc = pcap_open(full_path, &r);
        if (prc != PCAP_OK) {
            fprintf(stderr, "Warning: skipping '%s' (pcap_open err=%d)\n", full_path, (int)prc);
            continue;
        }
        opened_files++;
        feed_pcap_into_pipeline(r, &fcache, assoc_tbl, topo, ue_tbl, opts, &decode_errs);
        const pcap_stats_t *st = pcap_get_stats(r);
        if (st) {
            total_st.total_pkts     += st->total_pkts;
            total_st.total_bytes    += st->total_bytes;
            total_st.sctp_pkts      += st->sctp_pkts;
            total_st.frag_pkts      += st->frag_pkts;
            total_st.malformed_pkts += st->malformed_pkts;
        }
        pcap_close(r);
    }

    for (size_t i = 0; i < file_cnt; i++) {
        free(files[i]);
    }
    free(files);

    frag_cache_flush(&fcache);
    const frag_stats_t *fst = frag_cache_stats(&fcache);
    topo_set_files_analyzed(topo, opened_files);
    topo_set_pcap_stats(topo, &total_st, decode_errs);
    if (fst) {
        topo_set_frag_stats(topo, fst->frag_reassembled, fst->frag_unreassembled);
    }
    frag_cache_free(&fcache);

    if (opened_files == 0U) {
        return 2;
    }
    return export_json_and_html(topo, assoc_tbl, opts->out_json_path);
}

int main(int argc, char *argv[])
{
    cli_opts_t opts;
    if (parse_cli(argc, argv, &opts) != 0) {
        print_usage(stderr, argv[0]);
        return 1;
    }
    if (opts.mode == CLI_MODE_HELP) {
        print_usage(stdout, argv[0]);
        return 0;
    }

    sctp_assoc_table_t assoc_tbl;
    if (sctp_table_init(&assoc_tbl, SCTP_DEFAULT_TABLE_CAP) != SCTP_OK) {
        return 2;
    }

    topo_ctx_t topo;
    if (topo_init(&topo) != TOPO_OK) {
        sctp_table_free(&assoc_tbl);
        return 2;
    }

    mock_ue_table_t ue_tbl;
    memset(&ue_tbl, 0, sizeof(ue_tbl));
    int exit_code = 0;

    if (opts.mode == CLI_MODE_ANALYZE_DIR) {
        exit_code = run_analyze_dir(&opts, &assoc_tbl, &topo, &ue_tbl);
        topo_free(&topo);
        sctp_table_free(&assoc_tbl);
        return exit_code;
    }

    pcap_reader_t *reader = NULL;
    pcap_err_t prc = pcap_open(opts.pcap_path, &reader);
    if (prc != PCAP_OK) {
        fprintf(stderr, "Error: pcap_open('%s') failed (err=%d)\n", opts.pcap_path, (int)prc);
        topo_free(&topo);
        sctp_table_free(&assoc_tbl);
        return 2;
    }

    if (opts.mode == CLI_MODE_REPLAY_FRAME) {
        pcap_frame_info_t frame;
        prc = pcap_read_frame_at(reader, opts.replay_frame_no, &frame);
        if (prc != PCAP_OK) {
            fprintf(stderr, "[ERROR][Frame %u] PCAP/L3 parse failed (err=%d)\n",
                    opts.replay_frame_no, (int)prc);
            exit_code = 3;
        } else {
            sctp_packet_info_t spkt;
            sctp_assoc_t *assoc = NULL;
            sctp_err_t src = sctp_parse(&frame, &assoc_tbl, &spkt, &assoc);
            if (src != SCTP_OK) {
                fprintf(stderr, "[ERROR][Frame %u] SCTP parse failed (err=%d)\n",
                        frame.frame_no, (int)src);
                exit_code = 3;
            } else {
                for (size_t i = 0; i < spkt.data_chunk_num; i++) {
                    const sctp_data_desc_t *d = &spkt.data_chunks[i];
                    if (!proto_matches_filter(d->ppid, opts.proto_filter)) {
                        continue;
                    }
                    sig_record_t rec;
                    sig_dec_err_t drc = decoder_extract_topo(d->ppid, d->ulp_payload, d->ulp_len, &rec);
                    if (drc == SIG_DEC_ERR_UNSUPPORTED_PPID) {
                        continue;
                    }
                    if (drc != SIG_DEC_OK) {
                        fprintf(stderr, "[ERROR][Frame %u] APER decode failed (ppid=%u, err=%d)\n",
                                frame.frame_no, d->ppid, (int)drc);
                        exit_code = 3;
                    } else if (!opts.errors_only) {
                        mock_ue_ctx_t *ue = mock_ue_step(&ue_tbl, frame.frame_no, &rec);
                        print_sig_summary(frame.frame_no, &frame, &rec, ue);
                    }
                }
            }
        }
    } else if (opts.mode == CLI_MODE_ANALYZE) {
        run_full_pipeline(reader, &assoc_tbl, &topo, &ue_tbl, &opts);
        exit_code = export_json_and_html(&topo, &assoc_tbl, opts.out_json_path);
    } else if (opts.mode == CLI_MODE_SERVE) {
        run_full_pipeline(reader, &assoc_tbl, &topo, &ue_tbl, &opts);
        char *topo_json = NULL;
        char *stats_json = NULL;
        if (topo_render_json_buf(&topo, &assoc_tbl, &topo_json, NULL) != TOPO_OK ||
            topo_render_stats_json_buf(&topo, &assoc_tbl, &stats_json, NULL) != TOPO_OK) {
            fprintf(stderr, "Error: failed to render JSON payloads\n");
            exit_code = 2;
        } else {
#ifdef HAVE_POSIX_HTTP
            if (http_server_start(opts.serve_port, topo_json, stats_json) != HTTP_OK) {
                fprintf(stderr, "Error: http_server_start(%u) failed\n", (unsigned)opts.serve_port);
                exit_code = 2;
            }
#else
            fprintf(stderr, "Error: --serve requires POSIX socket build (Linux)\n");
            exit_code = 2;
#endif
        }
        free(topo_json);
        free(stats_json);
    }

    topo_free(&topo);
    sctp_table_free(&assoc_tbl);
    pcap_close(reader);
    return exit_code;
}
