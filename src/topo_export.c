#include "topo_export.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    char  *data;
    size_t len;
    size_t cap;
    bool   oom;
} json_buf_t;

static void jbuf_init(json_buf_t *jb, size_t initial_cap)
{
    jb->cap = initial_cap > 0U ? initial_cap : 4096U;
    jb->data = malloc(jb->cap);
    jb->len = 0;
    jb->oom = (jb->data == NULL);
    if (jb->data) {
        jb->data[0] = '\0';
    }
}

static void jbuf_appendf(json_buf_t *jb, const char *fmt, ...)
{
    if (jb->oom) {
        return;
    }
    va_list ap, ap2;
    va_start(ap, fmt);
    va_copy(ap2, ap);
    int need = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);

    if (need < 0) {
        va_end(ap2);
        jb->oom = true;
        return;
    }

    size_t req = jb->len + (size_t)need + 1U;
    if (req > jb->cap) {
        size_t new_cap = jb->cap * 2U;
        while (new_cap < req) {
            new_cap *= 2U;
        }
        char *nb = realloc(jb->data, new_cap);
        if (!nb) {
            va_end(ap2);
            jb->oom = true;
            return;
        }
        jb->data = nb;
        jb->cap = new_cap;
    }

    vsnprintf(jb->data + jb->len, jb->cap - jb->len, fmt, ap2);
    va_end(ap2);
    jb->len += (size_t)need;
}

static void jbuf_append_escaped_str(json_buf_t *jb, const char *s)
{
    if (!s) {
        return;
    }
    for (const unsigned char *p = (const unsigned char *)s; *p != '\0'; p++) {
        if (*p == '"' || *p == '\\') {
            jbuf_appendf(jb, "\\%c", (char)*p);
        } else if (*p < 0x20U) {
            jbuf_appendf(jb, "\\u%04x", (unsigned)*p);
        } else {
            jbuf_appendf(jb, "%c", (char)*p);
        }
    }
}

static void format_ipv4(uint32_t ip_be, char out[16])
{
    const uint8_t *b = (const uint8_t *)&ip_be;
    snprintf(out, 16, "%u.%u.%u.%u", b[0], b[1], b[2], b[3]);
}

static const char *proto_name(sig_proto_t p)
{
    if (p == SIG_PROTO_S1AP) {
        return "S1AP";
    }
    if (p == SIG_PROTO_NGAP) {
        return "NGAP";
    }
    return "UNKNOWN";
}

static const char *cause_group_name(sig_cause_group_t g)
{
    switch (g) {
    case SIG_CAUSE_RADIO_NETWORK: return "radioNetwork";
    case SIG_CAUSE_TRANSPORT:     return "transport";
    case SIG_CAUSE_NAS:           return "nas";
    case SIG_CAUSE_PROTOCOL:      return "protocol";
    case SIG_CAUSE_MISC:          return "misc";
    default:                      return "none";
    }
}

topo_err_t topo_init(topo_ctx_t *ctx)
{
    if (!ctx) {
        return TOPO_ERR_INVALID_ARG;
    }
    memset(ctx, 0, sizeof(*ctx));

    ctx->ran_nodes = calloc(TOPO_MAX_RAN_NODES, sizeof(*ctx->ran_nodes));
    ctx->cn_nodes  = calloc(TOPO_MAX_CN_NODES, sizeof(*ctx->cn_nodes));
    ctx->cells     = calloc(TOPO_MAX_CELLS, sizeof(*ctx->cells));
    ctx->ues       = calloc(TOPO_MAX_UES, sizeof(*ctx->ues));

    if (!ctx->ran_nodes || !ctx->cn_nodes || !ctx->cells || !ctx->ues) {
        topo_free(ctx);
        return TOPO_ERR_NO_MEMORY;
    }
    return TOPO_OK;
}

void topo_free(topo_ctx_t *ctx)
{
    if (!ctx) {
        return;
    }
    free(ctx->ran_nodes);
    free(ctx->cn_nodes);
    free(ctx->cells);
    free(ctx->ues);
    memset(ctx, 0, sizeof(*ctx));
}

void topo_set_pcap_stats(topo_ctx_t *ctx,
                         const pcap_stats_t *stats,
                         uint64_t decode_errors)
{
    if (!ctx) {
        return;
    }
    if (stats) {
        ctx->pcap_stats = *stats;
    }
    ctx->decode_errors = decode_errors;
}

void topo_set_frag_stats(topo_ctx_t *ctx,
                         uint64_t frag_reassembled,
                         uint64_t frag_unreassembled)
{
    if (!ctx) {
        return;
    }
    ctx->frag_reassembled = frag_reassembled;
    ctx->frag_unreassembled = frag_unreassembled;
}

void topo_set_files_analyzed(topo_ctx_t *ctx, uint64_t files_analyzed)
{
    if (!ctx) {
        return;
    }
    ctx->files_analyzed = files_analyzed;
}

static void upsert_ran_node(topo_ctx_t *ctx, uint32_t ip, const sig_record_t *sig)
{
    topo_ran_node_t *node = NULL;
    for (size_t i = 0; i < ctx->ran_node_count; i++) {
        if (ctx->ran_nodes[i].ip == ip && ctx->ran_nodes[i].proto == sig->proto) {
            node = &ctx->ran_nodes[i];
            break;
        }
    }
    if (!node) {
        if (ctx->ran_node_count >= TOPO_MAX_RAN_NODES) {
            return;
        }
        node = &ctx->ran_nodes[ctx->ran_node_count++];
        node->ip = ip;
        node->proto = sig->proto;
    }
    node->msg_count++;
    if (sig->has_ran_node_id) {
        node->has_node_id = true;
        node->ran_node_id = sig->ran_node_id;
    }
    if (sig->ran_node_name[0] != '\0') {
        snprintf(node->node_name, sizeof(node->node_name), "%s", sig->ran_node_name);
    }
    if (sig->has_plmn && node->primary_plmn[0] == '\0') {
        snprintf(node->primary_plmn, sizeof(node->primary_plmn), "%s", sig->plmn_str);
    }
}

static void upsert_cn_node(topo_ctx_t *ctx, uint32_t ip, uint16_t port, sig_proto_t proto)
{
    for (size_t i = 0; i < ctx->cn_node_count; i++) {
        if (ctx->cn_nodes[i].ip == ip && ctx->cn_nodes[i].proto == proto) {
            ctx->cn_nodes[i].msg_count++;
            return;
        }
    }
    if (ctx->cn_node_count < TOPO_MAX_CN_NODES) {
        topo_cn_node_t *cn = &ctx->cn_nodes[ctx->cn_node_count++];
        cn->ip = ip;
        cn->port = port;
        cn->proto = proto;
        cn->msg_count = 1;
    }
}

static void upsert_cell(topo_ctx_t *ctx, uint32_t ran_ip, const sig_record_t *sig)
{
    if (!sig->has_plmn && !sig->has_tac && !sig->has_cell_id) {
        return;
    }
    for (size_t i = 0; i < ctx->cell_count; i++) {
        topo_cell_t *c = &ctx->cells[i];
        if (c->proto == sig->proto &&
            strcmp(c->plmn_str, sig->has_plmn ? sig->plmn_str : "") == 0 &&
            c->tac == (sig->has_tac ? sig->tac : 0U) &&
            c->cell_id == (sig->has_cell_id ? sig->cell_id : 0ULL)) {
            c->msg_count++;
            return;
        }
    }
    if (ctx->cell_count < TOPO_MAX_CELLS) {
        topo_cell_t *c = &ctx->cells[ctx->cell_count++];
        c->proto = sig->proto;
        if (sig->has_plmn) {
            snprintf(c->plmn_str, sizeof(c->plmn_str), "%s", sig->plmn_str);
        }
        c->tac = sig->has_tac ? sig->tac : 0U;
        c->cell_id = sig->has_cell_id ? sig->cell_id : 0ULL;
        c->serving_ran_ip = ran_ip;
        c->msg_count = 1;
    }
}

static topo_ue_t *upsert_ue(topo_ctx_t *ctx, const sig_record_t *sig)
{
    if (!sig->has_ran_ue_id && !sig->has_cn_ue_id) {
        return NULL;
    }
    topo_ue_t *ue = NULL;
    for (size_t i = 0; i < ctx->ue_count; i++) {
        topo_ue_t *u = &ctx->ues[i];
        if (u->proto != sig->proto) {
            continue;
        }
        if ((sig->has_ran_ue_id && u->has_ran_ue_id && u->ran_ue_id == sig->ran_ue_id) ||
            (sig->has_cn_ue_id && u->has_cn_ue_id && u->cn_ue_id == sig->cn_ue_id)) {
            ue = u;
            break;
        }
    }
    if (!ue) {
        if (ctx->ue_count >= TOPO_MAX_UES) {
            return NULL;
        }
        ue = &ctx->ues[ctx->ue_count++];
        ue->proto = sig->proto;
    }
    if (sig->has_ran_ue_id) {
        ue->has_ran_ue_id = true;
        ue->ran_ue_id = sig->ran_ue_id;
    }
    if (sig->has_cn_ue_id) {
        ue->has_cn_ue_id = true;
        ue->cn_ue_id = sig->cn_ue_id;
    }
    if (sig->has_plmn) {
        snprintf(ue->plmn_str, sizeof(ue->plmn_str), "%s", sig->plmn_str);
    }
    if (sig->has_tac) {
        ue->tac = sig->tac;
    }
    if (sig->has_cell_id) {
        ue->cell_id = sig->cell_id;
    }
    if (sig->has_cause) {
        snprintf(ue->last_cause, sizeof(ue->last_cause), "%s", sig->cause_name);
    }
    return ue;
}

static bool is_normal_release_cause(const sig_record_t *sig)
{
    if (!sig || !sig->has_cause) {
        return false;
    }
    if (sig->cause_group == SIG_CAUSE_NAS && sig->cause_value == 0U) {
        return true; /* normal-release */
    }
    if (sig->cause_group == SIG_CAUSE_RADIO_NETWORK) {
        if (sig->proto == SIG_PROTO_S1AP) {
            /* 2=successful-handover, 3=release-due-to-eutran-generated-reason, 20=user-inactivity */
            if (sig->cause_value == 2U || sig->cause_value == 3U || sig->cause_value == 20U) {
                return true;
            }
        } else if (sig->proto == SIG_PROTO_NGAP) {
            /* 2=user-inactivity, 3=release-due-to-ngran-generated-reason, 4=successful-handover */
            if (sig->cause_value == 2U || sig->cause_value == 3U || sig->cause_value == 4U) {
                return true;
            }
        }
    }
    return false;
}

static void record_proc_and_fault(topo_ctx_t *ctx, const sig_record_t *sig)
{
    bool found = false;
    for (size_t i = 0; i < ctx->proc_stat_count; i++) {
        if (ctx->proc_stats[i].proto == sig->proto &&
            ctx->proc_stats[i].procedure_code == sig->procedure_code &&
            strcmp(ctx->proc_stats[i].proc_name, sig->proc_name) == 0) {
            ctx->proc_stats[i].count++;
            found = true;
            break;
        }
    }
    if (!found && ctx->proc_stat_count < TOPO_MAX_PROC_STATS) {
        topo_proc_stat_t *ps = &ctx->proc_stats[ctx->proc_stat_count++];
        ps->proto = sig->proto;
        ps->procedure_code = sig->procedure_code;
        snprintf(ps->proc_name, sizeof(ps->proc_name), "%s", sig->proc_name);
        ps->count = 1;
    }

    if (!sig->has_cause ||
        sig->cause_group == SIG_CAUSE_NONE ||
        (unsigned)sig->cause_group >= TOPO_CAUSE_GROUP_COUNT ||
        is_normal_release_cause(sig)) {
        return;
    }

    if (sig->proto == SIG_PROTO_S1AP) {
        ctx->faults.s1ap_by_group[sig->cause_group]++;
        ctx->faults.s1ap_total++;
    } else if (sig->proto == SIG_PROTO_NGAP) {
        ctx->faults.ngap_by_group[sig->cause_group]++;
        ctx->faults.ngap_total++;
    }

    for (size_t i = 0; i < ctx->faults.detail_count; i++) {
        topo_fault_item_t *fi = &ctx->faults.details[i];
        if (fi->proto == sig->proto &&
            fi->cause_group == sig->cause_group &&
            strcmp(fi->cause_name, sig->cause_name) == 0) {
            fi->count++;
            return;
        }
    }
    if (ctx->faults.detail_count < TOPO_MAX_FAULT_ITEMS) {
        topo_fault_item_t *fi = &ctx->faults.details[ctx->faults.detail_count++];
        fi->proto = sig->proto;
        fi->cause_group = sig->cause_group;
        snprintf(fi->cause_name, sizeof(fi->cause_name), "%s", sig->cause_name);
        fi->count = 1;
    }
}

static void assoc_record_cell_id(sctp_assoc_t *assoc, const sig_record_t *sig)
{
    if (!assoc || !sig || !sig->has_cell_id ||
        strcmp(sig->proc_name, "InitialUEMessage") != 0) {
        return;
    }
    for (size_t i = 0; i < assoc->cell_id_count; i++) {
        if (assoc->cell_ids[i] == sig->cell_id) {
            return;
        }
    }
    if (assoc->cell_id_count < SCTP_ASSOC_MAX_CELLS) {
        assoc->cell_ids[assoc->cell_id_count++] = sig->cell_id;
    }
}

static void kpi_add_cause(topo_kpi_stat_t *k, const char *cause_str)
{
    const char *name = (cause_str && cause_str[0] != '\0') ? cause_str : "unknown";
    for (size_t i = 0; i < k->cause_count; i++) {
        if (strcmp(k->causes[i].cause, name) == 0) {
            k->causes[i].count++;
            return;
        }
    }
    if (k->cause_count < TOPO_MAX_CAUSE_BUCKETS) {
        topo_cause_bucket_t *b = &k->causes[k->cause_count++];
        snprintf(b->cause, sizeof(b->cause), "%s", name);
        b->count = 1U;
    }
}

static void format_nas_cause(bool is_5g, bool has_cause, uint8_t code, char out[48])
{
    if (!has_cause) {
        snprintf(out, 48, "%s", "unknown");
        return;
    }
    switch (code) {
    case 2U:  snprintf(out, 48, "IMSI-unknown-in-HSS(2)"); break;
    case 3U:  snprintf(out, 48, "Illegal-UE(3)"); break;
    case 6U:  snprintf(out, 48, "Illegal-ME(6)"); break;
    case 7U:  snprintf(out, 48, is_5g ? "5GS-services-not-allowed(7)" : "EPS-services-not-allowed(7)"); break;
    case 9U:  snprintf(out, 48, "UE-identity-cannot-be-derived(9)"); break;
    case 10U: snprintf(out, 48, "Implicitly-detached(10)"); break;
    case 11U: snprintf(out, 48, "PLMN-not-allowed(11)"); break;
    case 12U: snprintf(out, 48, "TA-not-allowed(12)"); break;
    case 13U: snprintf(out, 48, "Roaming-not-allowed(13)"); break;
    case 15U: snprintf(out, 48, "No-suitable-cells-in-TA(15)"); break;
    case 17U: snprintf(out, 48, "Network-failure(17)"); break;
    case 22U: snprintf(out, 48, "Congestion(22)"); break;
    default:  snprintf(out, 48, "%s(%u)", is_5g ? "5gmm-cause" : "emm-cause", (unsigned)code); break;
    }
}

static void record_kpi_stats(topo_ctx_t *ctx, topo_ue_t *ue, const sig_record_t *sig)
{
    char nas_c[48];
    if (sig->proto == SIG_PROTO_S1AP) {
        if (sig->procedure_code == S1AP_PROC_INITIAL_UE_MSG ||
            (sig->procedure_code == S1AP_PROC_REROUTE_NAS_REQ && sig->has_embedded_init_ue) ||
            sig->procedure_code == 13) {
            if (ue && sig->nas_msg_type == SIG_NAS_ATTACH_REQ) {
                ue->pending_nas_proc = 1U;
            } else if (ue && sig->nas_msg_type == SIG_NAS_TAU_REQ) {
                ue->pending_nas_proc = 2U;
            }
        } else if (sig->procedure_code == 11) { /* DownlinkNASTransport */
            if (sig->nas_msg_type == SIG_NAS_ATTACH_ACC) {
                ctx->kpi_4g_attach.success++;
                if (ue && ue->pending_nas_proc == 1U) {
                    ue->pending_nas_proc = 0U;
                }
            } else if (sig->nas_msg_type == SIG_NAS_ATTACH_REJ) {
                ctx->kpi_4g_attach.explicit_fail++;
                format_nas_cause(false, sig->has_nas_cause, sig->nas_cause, nas_c);
                kpi_add_cause(&ctx->kpi_4g_attach, nas_c);
                if (ue && ue->pending_nas_proc == 1U) {
                    ue->pending_nas_proc = 0U;
                }
            } else if (sig->nas_msg_type == SIG_NAS_TAU_ACC) {
                ctx->kpi_4g_tau.success++;
                if (ue && ue->pending_nas_proc == 2U) {
                    ue->pending_nas_proc = 0U;
                }
            } else if (sig->nas_msg_type == SIG_NAS_TAU_REJ) {
                ctx->kpi_4g_tau.explicit_fail++;
                format_nas_cause(false, sig->has_nas_cause, sig->nas_cause, nas_c);
                kpi_add_cause(&ctx->kpi_4g_tau, nas_c);
                if (ue && ue->pending_nas_proc == 2U) {
                    ue->pending_nas_proc = 0U;
                }
            } else if (sig->nas_msg_type == SIG_NAS_SERVICE_REJ) {
                ctx->kpi_4g_service.explicit_fail++;
                format_nas_cause(false, sig->has_nas_cause, sig->nas_cause, nas_c);
                kpi_add_cause(&ctx->kpi_4g_service, nas_c);
            } else if (sig->nas_sec_type == SIG_NAS_SEC_INT_AND_CIPHER && ue) {
                /* Ciphered DownlinkNASTransport carries encrypted TAU/Attach Accept */
                if (ue->pending_nas_proc == 2U) {
                    ctx->kpi_4g_tau.success++;
                    ue->pending_nas_proc = 0U;
                } else if (ue->pending_nas_proc == 1U) {
                    ctx->kpi_4g_attach.success++;
                    ue->pending_nas_proc = 0U;
                }
            }
        } else if (sig->procedure_code == 9) { /* InitialContextSetup */
            if (sig->pdu_type == SIG_PDU_INITIATING_MSG && ue && ue->pending_nas_proc == 1U) {
                /* InitialContextSetupRequest carries Attach Accept (3GPP TS 23.401) */
                ctx->kpi_4g_attach.success++;
                ue->pending_nas_proc = 0U;
            } else if (sig->pdu_type == SIG_PDU_SUCCESSFUL_OUTCOME) {
                /* InitialContextSetupResponse: Service Request completion indicator */
                ctx->kpi_4g_service.success++;
            }
        } else if (sig->procedure_code == 5) { /* E-RABSetup */
            if (sig->pdu_type == SIG_PDU_INITIATING_MSG) {
                ctx->kpi_4g_erab.attempts++;
            } else if (sig->pdu_type == SIG_PDU_SUCCESSFUL_OUTCOME) {
                ctx->kpi_4g_erab.success++;
            } else if (sig->pdu_type == SIG_PDU_UNSUCCESSFUL_OUTCOME) {
                ctx->kpi_4g_erab.explicit_fail++;
                kpi_add_cause(&ctx->kpi_4g_erab, sig->has_cause ? sig->cause_name : "erab-setup-failure");
            }
        } else if (sig->procedure_code == 0) { /* HandoverPreparation */
            if (sig->pdu_type == SIG_PDU_INITIATING_MSG) {
                ctx->kpi_4g_ho.attempts++;
            } else if (sig->pdu_type == SIG_PDU_SUCCESSFUL_OUTCOME) {
                ctx->kpi_4g_ho.success++;
            } else if (sig->pdu_type == SIG_PDU_UNSUCCESSFUL_OUTCOME) {
                ctx->kpi_4g_ho.explicit_fail++;
                kpi_add_cause(&ctx->kpi_4g_ho, sig->has_cause ? sig->cause_name : "ho-prep-failure");
            }
        } else if (sig->procedure_code == 2) { /* HandoverNotification */
            ctx->ho_4g_notify++;
        } else if (sig->procedure_code == 10) { /* Paging */
            ctx->kpi_4g_paging.attempts++;
        } else if ((sig->procedure_code == S1AP_PROC_UE_CONTEXT_RELEASE ||
                    sig->procedure_code == 18) &&
                   sig->has_cause && sig->cause_group != SIG_CAUSE_NONE &&
                   !is_normal_release_cause(sig)) {
            ctx->kpi_4g_rel_err.explicit_fail++;
            kpi_add_cause(&ctx->kpi_4g_rel_err, sig->cause_name);
        }
    } else if (sig->proto == SIG_PROTO_NGAP) {
        if (sig->procedure_code == NGAP_PROC_INITIAL_UE_MSG ||
            sig->procedure_code == 46 || sig->procedure_code == 4) {
            if (sig->nas_msg_type == SIG_NAS_5G_REG_REQ) {
                ctx->kpi_5g_reg.attempts++;
            } else if (sig->nas_msg_type == SIG_NAS_5G_REG_ACC) {
                ctx->kpi_5g_reg.success++;
            } else if (sig->nas_msg_type == SIG_NAS_5G_REG_REJ) {
                ctx->kpi_5g_reg.explicit_fail++;
                format_nas_cause(true, sig->has_nas_cause, sig->nas_cause, nas_c);
                kpi_add_cause(&ctx->kpi_5g_reg, nas_c);
            } else if (sig->nas_msg_type == SIG_NAS_5G_SVC_REQ) {
                ctx->kpi_5g_service.attempts++;
            } else if (sig->nas_msg_type == SIG_NAS_5G_SVC_ACC) {
                ctx->kpi_5g_service.success++;
            } else if (sig->nas_msg_type == SIG_NAS_5G_SVC_REJ) {
                ctx->kpi_5g_service.explicit_fail++;
                format_nas_cause(true, sig->has_nas_cause, sig->nas_cause, nas_c);
                kpi_add_cause(&ctx->kpi_5g_service, nas_c);
            }
        } else if (sig->procedure_code == 29) { /* PDUSessionResourceSetup */
            if (sig->pdu_type == SIG_PDU_INITIATING_MSG) {
                ctx->kpi_5g_pdu.attempts++;
            } else if (sig->pdu_type == SIG_PDU_SUCCESSFUL_OUTCOME) {
                ctx->kpi_5g_pdu.success++;
            } else if (sig->pdu_type == SIG_PDU_UNSUCCESSFUL_OUTCOME) {
                ctx->kpi_5g_pdu.explicit_fail++;
                kpi_add_cause(&ctx->kpi_5g_pdu, sig->has_cause ? sig->cause_name : "pdu-setup-failure");
            }
        } else if (sig->procedure_code == 0) { /* NGAP HandoverPreparation */
            if (sig->pdu_type == SIG_PDU_INITIATING_MSG) {
                ctx->kpi_5g_ho.attempts++;
            } else if (sig->pdu_type == SIG_PDU_SUCCESSFUL_OUTCOME) {
                ctx->kpi_5g_ho.success++;
            } else if (sig->pdu_type == SIG_PDU_UNSUCCESSFUL_OUTCOME) {
                ctx->kpi_5g_ho.explicit_fail++;
                kpi_add_cause(&ctx->kpi_5g_ho, sig->has_cause ? sig->cause_name : "ho-prep-failure");
            }
        } else if (sig->procedure_code == 2) { /* NGAP HandoverNotification */
            ctx->ho_5g_notify++;
        } else if (sig->procedure_code == 24) { /* NGAP Paging */
            ctx->kpi_5g_paging.attempts++;
        } else if ((sig->procedure_code == NGAP_PROC_UE_CONTEXT_RELEASE ||
                    sig->procedure_code == 42) &&
                   sig->has_cause && sig->cause_group != SIG_CAUSE_NONE &&
                   !is_normal_release_cause(sig)) {
            ctx->kpi_5g_rel_err.explicit_fail++;
            kpi_add_cause(&ctx->kpi_5g_rel_err, sig->cause_name);
        }
    }
}

static void record_nas_group(topo_nas_group_t *g, sig_nas_msg_t mt, sig_nas_sec_t sec)
{
    g->total++;
    switch (mt) {
    case SIG_NAS_SERVICE_REQ: g->service_req++; break;
    case SIG_NAS_ATTACH_REQ:  g->attach_req++;  break;
    case SIG_NAS_TAU_REQ:     g->tau_req++;     break;
    default:
        g->other++;
        if (sec == SIG_NAS_SEC_INT_AND_CIPHER) {
            g->other_cipher++;
        } else {
            g->other_plain++;
        }
        break;
    }
}

topo_err_t topo_ingest(topo_ctx_t *ctx,
                       const pcap_frame_info_t *frame,
                       sctp_assoc_t *assoc,
                       const sig_record_t *sig)
{
    if (!ctx || !frame || !sig ||
        !ctx->ran_nodes || !ctx->cn_nodes || !ctx->cells || !ctx->ues) {
        return TOPO_ERR_INVALID_ARG;
    }

    ctx->total_decoded_pdus++;

    uint32_t ran_ip = frame->src_ip;
    uint32_t cn_ip  = frame->dst_ip;
    uint16_t cn_port = (sig->proto == SIG_PROTO_NGAP) ? 38412U : 36412U;

    if (assoc) {
        if (assoc->port_a == 36412U || assoc->port_a == 38412U) {
            cn_ip = assoc->ip_a;
            cn_port = assoc->port_a;
            ran_ip = assoc->ip_b;
        } else if (assoc->port_b == 36412U || assoc->port_b == 38412U) {
            cn_ip = assoc->ip_b;
            cn_port = assoc->port_b;
            ran_ip = assoc->ip_a;
        }
        assoc_record_cell_id(assoc, sig);
    }

    upsert_ran_node(ctx, ran_ip, sig);
    upsert_cn_node(ctx, cn_ip, cn_port, sig->proto);
    upsert_cell(ctx, ran_ip, sig);
    topo_ue_t *ue = upsert_ue(ctx, sig);
    record_proc_and_fault(ctx, sig);
    record_kpi_stats(ctx, ue, sig);

    if (sig->proto == SIG_PROTO_S1AP) {
        if (sig->procedure_code == S1AP_PROC_INITIAL_UE_MSG ||
            (sig->procedure_code == S1AP_PROC_REROUTE_NAS_REQ && sig->has_embedded_init_ue)) {
            record_nas_group(&ctx->nas_4g_init, sig->nas_msg_type, sig->nas_sec_type);
        } else if (sig->procedure_code == 13) { /* UplinkNASTransport */
            record_nas_group(&ctx->nas_4g_uplink, sig->nas_msg_type, sig->nas_sec_type);
        }
    } else if (sig->proto == SIG_PROTO_NGAP) {
        if (sig->procedure_code == NGAP_PROC_INITIAL_UE_MSG) {
            record_nas_group(&ctx->nas_5g_init, sig->nas_msg_type, sig->nas_sec_type);
        } else if (sig->procedure_code == 46) { /* NGAP UplinkNASTransport */
            record_nas_group(&ctx->nas_5g_uplink, sig->nas_msg_type, sig->nas_sec_type);
        }
    }
    return TOPO_OK;
}

void topo_ingest_gtpu(topo_ctx_t *ctx,
                      uint32_t src_ip,
                      uint32_t dst_ip,
                      uint32_t teid)
{
    if (!ctx) {
        return;
    }
    uint32_t a = (src_ip <= dst_ip) ? src_ip : dst_ip;
    uint32_t b = (src_ip <= dst_ip) ? dst_ip : src_ip;
    for (size_t i = 0; i < ctx->gtpu_peer_count; i++) {
        topo_gtpu_peer_t *p = &ctx->gtpu_peers[i];
        if (p->ip_a == a && p->ip_b == b) {
            p->pkts++;
            if (p->sample_teid == 0U && teid != 0U) {
                p->sample_teid = teid;
            }
            return;
        }
    }
    if (ctx->gtpu_peer_count < TOPO_MAX_GTPU_NODES) {
        topo_gtpu_peer_t *p = &ctx->gtpu_peers[ctx->gtpu_peer_count++];
        p->ip_a = a;
        p->ip_b = b;
        p->sample_teid = teid;
        p->pkts = 1U;
    }
}

topo_err_t topo_fault_summary(const topo_ctx_t *ctx,
                              topo_fault_summary_t *out_summary)
{
    if (!ctx || !out_summary) {
        return TOPO_ERR_INVALID_ARG;
    }
    *out_summary = ctx->faults;
    return TOPO_OK;
}

static void emit_fault_summary_json(json_buf_t *jb, const topo_fault_summary_t *fs)
{
    jbuf_appendf(jb, "  \"fault_summary\": {\n");
    jbuf_appendf(jb,
        "    \"s1ap\": {\"total\": %llu, \"radioNetwork\": %llu, \"transport\": %llu, "
        "\"nas\": %llu, \"protocol\": %llu, \"misc\": %llu},\n",
        (unsigned long long)fs->s1ap_total,
        (unsigned long long)fs->s1ap_by_group[SIG_CAUSE_RADIO_NETWORK],
        (unsigned long long)fs->s1ap_by_group[SIG_CAUSE_TRANSPORT],
        (unsigned long long)fs->s1ap_by_group[SIG_CAUSE_NAS],
        (unsigned long long)fs->s1ap_by_group[SIG_CAUSE_PROTOCOL],
        (unsigned long long)fs->s1ap_by_group[SIG_CAUSE_MISC]);
    jbuf_appendf(jb,
        "    \"ngap\": {\"total\": %llu, \"radioNetwork\": %llu, \"transport\": %llu, "
        "\"nas\": %llu, \"protocol\": %llu, \"misc\": %llu},\n",
        (unsigned long long)fs->ngap_total,
        (unsigned long long)fs->ngap_by_group[SIG_CAUSE_RADIO_NETWORK],
        (unsigned long long)fs->ngap_by_group[SIG_CAUSE_TRANSPORT],
        (unsigned long long)fs->ngap_by_group[SIG_CAUSE_NAS],
        (unsigned long long)fs->ngap_by_group[SIG_CAUSE_PROTOCOL],
        (unsigned long long)fs->ngap_by_group[SIG_CAUSE_MISC]);
    jbuf_appendf(jb, "    \"details\": [\n");
    for (size_t i = 0; i < fs->detail_count; i++) {
        const topo_fault_item_t *fi = &fs->details[i];
        jbuf_appendf(jb,
            "      {\"proto\": \"%s\", \"group\": \"%s\", \"cause\": \"%s\", \"count\": %llu}%s\n",
            proto_name(fi->proto), cause_group_name(fi->cause_group), fi->cause_name,
            (unsigned long long)fi->count, (i + 1U < fs->detail_count) ? "," : "");
    }
    jbuf_appendf(jb, "    ]\n  }");
}

static uint64_t sum_proc_stat(const topo_ctx_t *ctx,
                              sig_proto_t proto,
                              bool any_proto,
                              const char *name1,
                              const char *name2)
{
    uint64_t total = 0;
    for (size_t i = 0; i < ctx->proc_stat_count; i++) {
        const topo_proc_stat_t *ps = &ctx->proc_stats[i];
        if (!any_proto && ps->proto != proto) {
            continue;
        }
        if ((name1 && strcmp(ps->proc_name, name1) == 0) ||
            (name2 && strcmp(ps->proc_name, name2) == 0)) {
            total += ps->count;
        }
    }
    return total;
}

size_t topo_collect_reg_stats(const topo_ctx_t *ctx,
                              topo_reg_stat_t out[TOPO_REG_STAT_COUNT])
{
    if (!ctx || !out) {
        return 0U;
    }

    topo_reg_stat_t items[TOPO_REG_STAT_COUNT] = {
        {"S1Setup",                 "4G (S1AP)", "S1AP", "基站向 MME 注册",
         sum_proc_stat(ctx, SIG_PROTO_S1AP, false, "S1Setup", "S1SetupRequest"), 0.0},
        {"NGSetup",                 "5G (NGAP)", "NGAP", "基站向 AMF 注册",
         sum_proc_stat(ctx, SIG_PROTO_NGAP, false, "NGSetup", "NGSetupRequest"), 0.0},
        {"InitialUEMessage",        "4G (S1AP)", "S1AP", "UE 初始接入（外层 S1AP）",
         ctx->nas_4g_init.total, 0.0},
        {"InitialUEMessage",        "5G (NGAP)", "NGAP", "UE 初始接入（外层 NGAP）",
         ctx->nas_5g_init.total, 0.0},
        {"ServiceRequest",          "4G (S1AP)", "S1AP", "UE 业务请求（NAS-EPS）",
         ctx->nas_4g_init.service_req + ctx->nas_4g_uplink.service_req, 0.0},
        {"Attach Request",          "4G (S1AP)", "S1AP", "UE 附着注册（NAS-EPS）",
         ctx->nas_4g_init.attach_req + ctx->nas_4g_uplink.attach_req, 0.0},
        {"TAU Request",             "4G (S1AP)", "S1AP", "位置区更新（NAS-EPS）",
         ctx->nas_4g_init.tau_req + ctx->nas_4g_uplink.tau_req, 0.0},
        {"Paging",                  "4G (S1AP)", "S1AP", "核心网寻呼 UE",
         sum_proc_stat(ctx, SIG_PROTO_S1AP, true,  "Paging", NULL), 0.0},
        {"UEContextReleaseRequest", "4G (S1AP)", "S1AP", "基站请求释放 UE 上下文",
         sum_proc_stat(ctx, SIG_PROTO_S1AP, true,  "UEContextReleaseRequest", NULL), 0.0},
    };

    double denom = (ctx->total_decoded_pdus > 0U) ? (double)ctx->total_decoded_pdus : 0.0;
    for (size_t i = 0; i < TOPO_REG_STAT_COUNT; i++) {
        items[i].ratio_pct = (denom > 0.0) ? ((double)items[i].count * 100.0 / denom) : 0.0;
    }

    /* Stable insertion sort descending by count */
    for (size_t i = 1; i < TOPO_REG_STAT_COUNT; i++) {
        topo_reg_stat_t cur = items[i];
        size_t j = i;
        while (j > 0U && items[j - 1U].count < cur.count) {
            items[j] = items[j - 1U];
            j--;
        }
        items[j] = cur;
    }

    memcpy(out, items, sizeof(items));
    return TOPO_REG_STAT_COUNT;
}

static void emit_nas_group_json(json_buf_t *jb, const char *name, const topo_nas_group_t *g, bool comma)
{
    jbuf_appendf(jb,
        "      \"%s\": {\"total\": %llu, \"service_req\": %llu, \"attach_req\": %llu, "
        "\"tau_req\": %llu, \"other\": %llu, \"other_plain\": %llu, \"other_cipher\": %llu}%s\n",
        name, (unsigned long long)g->total, (unsigned long long)g->service_req,
        (unsigned long long)g->attach_req, (unsigned long long)g->tau_req,
        (unsigned long long)g->other, (unsigned long long)g->other_plain,
        (unsigned long long)g->other_cipher, comma ? "," : "");
}

static void emit_reg_stats_json(json_buf_t *jb, const topo_ctx_t *ctx)
{
    topo_reg_stat_t regs[TOPO_REG_STAT_COUNT];
    size_t n = topo_collect_reg_stats(ctx, regs);
    jbuf_appendf(jb, "  \"registration_stats\": [\n");
    for (size_t i = 0; i < n; i++) {
        jbuf_appendf(jb,
            "    {\"proc\": \"%s\", \"proto\": \"%s\", \"count\": %llu, "
            "\"ratio_pct\": %.2f, \"desc\": \"%s\"}%s\n",
            regs[i].proc_name, regs[i].proto_code,
            (unsigned long long)regs[i].count, regs[i].ratio_pct, regs[i].desc,
            (i + 1U < n) ? "," : "");
    }
    jbuf_appendf(jb, "  ],\n");
    jbuf_appendf(jb, "  \"nas_breakdown\": {\n");
    jbuf_appendf(jb, "    \"s1ap\": {\n");
    emit_nas_group_json(jb, "initial_ue", &ctx->nas_4g_init, true);
    emit_nas_group_json(jb, "uplink_nas", &ctx->nas_4g_uplink, true);
    jbuf_appendf(jb, "      \"nas_total\": %llu\n    },\n",
                 (unsigned long long)(ctx->nas_4g_init.total + ctx->nas_4g_uplink.total));
    jbuf_appendf(jb, "    \"ngap\": {\n");
    emit_nas_group_json(jb, "initial_ue", &ctx->nas_5g_init, true);
    emit_nas_group_json(jb, "uplink_nas", &ctx->nas_5g_uplink, true);
    jbuf_appendf(jb, "      \"nas_total\": %llu\n    }\n  }",
                 (unsigned long long)(ctx->nas_5g_init.total + ctx->nas_5g_uplink.total));
}

static uint64_t emit_kpi_row_json(json_buf_t *jb,
                                  const char *name,
                                  uint64_t attempts,
                                  uint64_t raw_succ,
                                  uint64_t raw_fail,
                                  const char *desc,
                                  bool comma)
{
    uint64_t fail = (raw_fail > attempts) ? attempts : raw_fail;
    uint64_t succ = (raw_succ > attempts - fail) ? (attempts - fail) : raw_succ;
    uint64_t unknown = attempts - succ - fail;
    jbuf_appendf(jb,
        "        {\"proc\": \"%s\", \"attempts\": %llu, \"success\": %llu, "
        "\"fail\": %llu, \"unknown\": %llu, \"rate_pct\": ",
        name, (unsigned long long)attempts, (unsigned long long)succ,
        (unsigned long long)fail, (unsigned long long)unknown);
    if (attempts == 0U) {
        jbuf_appendf(jb, "null");
    } else {
        jbuf_appendf(jb, "%.2f", (double)succ * 100.0 / (double)attempts);
    }
    jbuf_appendf(jb, ", \"desc\": \"%s\"}%s\n", desc, comma ? "," : "");
    return fail;
}

static void emit_top3_causes_json(json_buf_t *jb,
                                  const char *title,
                                  const topo_kpi_stat_t *k,
                                  uint64_t expected_fail,
                                  bool comma)
{
    topo_cause_bucket_t sorted[TOPO_MAX_CAUSE_BUCKETS + 1U];
    size_t n = k->cause_count;
    if (n > TOPO_MAX_CAUSE_BUCKETS) {
        n = TOPO_MAX_CAUSE_BUCKETS;
    }
    uint64_t sum_causes = 0;
    if (n > 0U) {
        memcpy(sorted, k->causes, n * sizeof(topo_cause_bucket_t));
        for (size_t i = 0; i < n; i++) {
            sum_causes += sorted[i].count;
        }
    }
    if (expected_fail > sum_causes) {
        snprintf(sorted[n].cause, sizeof(sorted[n].cause), "%s", "未知原因");
        sorted[n].count = expected_fail - sum_causes;
        sum_causes = expected_fail;
        n++;
    }
    for (size_t i = 1; i < n; i++) {
        topo_cause_bucket_t cur = sorted[i];
        size_t j = i;
        while (j > 0U && sorted[j - 1U].count < cur.count) {
            sorted[j] = sorted[j - 1U];
            j--;
        }
        sorted[j] = cur;
    }

    jbuf_appendf(jb, "        {\"title\": \"%s\", \"total\": %llu, \"items\": [",
                 title, (unsigned long long)sum_causes);
    size_t top = (n > 3U) ? 3U : n;
    uint64_t rest = 0;
    for (size_t i = 3U; i < n; i++) {
        rest += sorted[i].count;
    }
    for (size_t i = 0; i < top; i++) {
        double pct = (sum_causes > 0U) ? ((double)sorted[i].count * 100.0 / (double)sum_causes) : 0.0;
        jbuf_appendf(jb,
            "%s{\"rank\": \"%zu\", \"cause\": \"%s\", \"count\": %llu, \"ratio_pct\": %.2f}",
            (i > 0U) ? ", " : "", i + 1U, sorted[i].cause,
            (unsigned long long)sorted[i].count, pct);
    }
    if (rest > 0U) {
        double pct = (sum_causes > 0U) ? ((double)rest * 100.0 / (double)sum_causes) : 0.0;
        jbuf_appendf(jb,
            ", {\"rank\": \"其他\", \"cause\": \"其他\", \"count\": %llu, \"ratio_pct\": %.2f}",
            (unsigned long long)rest, pct);
    }
    jbuf_appendf(jb, "]}%s\n", comma ? "," : "");
}

static void emit_success_stats_json(json_buf_t *jb, const topo_ctx_t *ctx)
{
    uint64_t att_4g_attach  = ctx->nas_4g_init.attach_req + ctx->nas_4g_uplink.attach_req;
    uint64_t att_4g_tau     = ctx->nas_4g_init.tau_req + ctx->nas_4g_uplink.tau_req;
    uint64_t att_4g_service = ctx->nas_4g_init.service_req + ctx->nas_4g_uplink.service_req;

    char ho4_desc[96], ho5_desc[96];
    snprintf(ho4_desc, sizeof(ho4_desc),
             "HandoverRequired -> Command (Notify: %llu)",
             (unsigned long long)ctx->ho_4g_notify);
    snprintf(ho5_desc, sizeof(ho5_desc),
             "HandoverRequired -> Command (Notify: %llu)",
             (unsigned long long)ctx->ho_5g_notify);

    jbuf_appendf(jb, "  \"success_stats\": {\n");
    jbuf_appendf(jb, "    \"s1ap\": {\n      \"rates\": [\n");
    uint64_t f_4g_att = emit_kpi_row_json(jb, "Attach", att_4g_attach,
        ctx->kpi_4g_attach.success, ctx->kpi_4g_attach.explicit_fail,
        "Attach Request -> InitialContextSetup / DownlinkNAS Accept / Reject", true);
    uint64_t f_4g_tau = emit_kpi_row_json(jb, "TAU", att_4g_tau,
        ctx->kpi_4g_tau.success, ctx->kpi_4g_tau.explicit_fail,
        "TAU Request -> DownlinkNAS Accept (含加密) / Reject", true);
    (void)emit_kpi_row_json(jb, "Service Request", att_4g_service,
        ctx->kpi_4g_service.success, ctx->kpi_4g_service.explicit_fail,
        "Service Request -> InitialContextSetupResponse / Reject", true);
    uint64_t f_4g_erab = emit_kpi_row_json(jb, "E-RAB 建立", ctx->kpi_4g_erab.attempts,
        ctx->kpi_4g_erab.success, ctx->kpi_4g_erab.explicit_fail,
        "E-RABSetupRequest -> E-RABSetupResponse / Failure", true);
    uint64_t f_4g_ho = emit_kpi_row_json(jb, "S1 切换", ctx->kpi_4g_ho.attempts,
        ctx->kpi_4g_ho.success, ctx->kpi_4g_ho.explicit_fail,
        ho4_desc, true);
    (void)emit_kpi_row_json(jb, "Paging", ctx->kpi_4g_paging.attempts,
        ctx->nas_4g_init.total, 0U,
        "Paging -> InitialUEMessage 响应率", false);
    jbuf_appendf(jb, "      ],\n      \"error_top3\": [\n");
    emit_top3_causes_json(jb, "Attach Reject Top 3", &ctx->kpi_4g_attach, f_4g_att, true);
    emit_top3_causes_json(jb, "TAU Reject Top 3", &ctx->kpi_4g_tau, f_4g_tau, true);
    emit_top3_causes_json(jb, "E-RAB 失败 Top 3", &ctx->kpi_4g_erab, f_4g_erab, true);
    emit_top3_causes_json(jb, "切换失败 Top 3", &ctx->kpi_4g_ho, f_4g_ho, true);
    emit_top3_causes_json(jb, "UEContextRelease 异常原因 Top 3", &ctx->kpi_4g_rel_err,
                          ctx->kpi_4g_rel_err.explicit_fail, false);
    jbuf_appendf(jb, "      ]\n    },\n");

    jbuf_appendf(jb, "    \"ngap\": {\n      \"rates\": [\n");
    uint64_t f_5g_reg = emit_kpi_row_json(jb, "Registration", ctx->kpi_5g_reg.attempts,
        ctx->kpi_5g_reg.success, ctx->kpi_5g_reg.explicit_fail,
        "Registration Request -> Accept / Reject", true);
    (void)emit_kpi_row_json(jb, "Service Request", ctx->kpi_5g_service.attempts,
        ctx->kpi_5g_service.success, ctx->kpi_5g_service.explicit_fail,
        "Service Request -> Accept / Reject", true);
    uint64_t f_5g_pdu = emit_kpi_row_json(jb, "PDU 会话建立", ctx->kpi_5g_pdu.attempts,
        ctx->kpi_5g_pdu.success, ctx->kpi_5g_pdu.explicit_fail,
        "PDUSessionResourceSetup Request -> Response / Failure", true);
    uint64_t f_5g_ho = emit_kpi_row_json(jb, "NG 切换", ctx->kpi_5g_ho.attempts,
        ctx->kpi_5g_ho.success, ctx->kpi_5g_ho.explicit_fail,
        ho5_desc, true);
    (void)emit_kpi_row_json(jb, "Paging", ctx->kpi_5g_paging.attempts,
        ctx->nas_5g_init.total, 0U,
        "Paging -> InitialUEMessage 响应率", false);
    jbuf_appendf(jb, "      ],\n      \"error_top3\": [\n");
    emit_top3_causes_json(jb, "Registration Reject Top 3", &ctx->kpi_5g_reg, f_5g_reg, true);
    emit_top3_causes_json(jb, "PDU 会话失败 Top 3", &ctx->kpi_5g_pdu, f_5g_pdu, true);
    emit_top3_causes_json(jb, "切换失败 Top 3", &ctx->kpi_5g_ho, f_5g_ho, true);
    emit_top3_causes_json(jb, "UEContextRelease 异常原因 Top 3", &ctx->kpi_5g_rel_err,
                          ctx->kpi_5g_rel_err.explicit_fail, false);
    jbuf_appendf(jb, "      ]\n    }\n  }");
}

static void emit_proc_stats_json(json_buf_t *jb, const topo_ctx_t *ctx)
{
    jbuf_appendf(jb, "  \"proc_stats\": [\n");
    for (size_t i = 0; i < ctx->proc_stat_count; i++) {
        const topo_proc_stat_t *ps = &ctx->proc_stats[i];
        jbuf_appendf(jb,
            "    {\"proto\": \"%s\", \"code\": %d, \"name\": \"%s\", \"count\": %llu}%s\n",
            proto_name(ps->proto), ps->procedure_code, ps->proc_name,
            (unsigned long long)ps->count, (i + 1U < ctx->proc_stat_count) ? "," : "");
    }
    jbuf_appendf(jb, "  ]");
}

topo_err_t topo_render_stats_json_buf(const topo_ctx_t *ctx,
                                      const sctp_assoc_table_t *assoc_table,
                                      char **out_json,
                                      size_t *out_len)
{
    if (!ctx || !out_json) {
        return TOPO_ERR_INVALID_ARG;
    }
    *out_json = NULL;

    json_buf_t jb;
    jbuf_init(&jb, 2048U);
    jbuf_appendf(&jb, "{\n  \"summary\": {\n");
    jbuf_appendf(&jb, "    \"files_analyzed\": %llu,\n",
                 (unsigned long long)(ctx->files_analyzed > 0U ? ctx->files_analyzed : 1U));
    jbuf_appendf(&jb, "    \"total_pkts\": %llu,\n", (unsigned long long)ctx->pcap_stats.total_pkts);
    jbuf_appendf(&jb, "    \"total_bytes\": %llu,\n", (unsigned long long)ctx->pcap_stats.total_bytes);
    jbuf_appendf(&jb, "    \"sctp_pkts\": %llu,\n", (unsigned long long)ctx->pcap_stats.sctp_pkts);
    jbuf_appendf(&jb, "    \"other_sctp_pkts\": %llu,\n",
                 (unsigned long long)(assoc_table ? assoc_table->other_sctp_pkts : 0ULL));
    jbuf_appendf(&jb, "    \"frag_pkts\": %llu,\n", (unsigned long long)ctx->pcap_stats.frag_pkts);
    jbuf_appendf(&jb, "    \"frag_reassembled\": %llu,\n", (unsigned long long)ctx->frag_reassembled);
    jbuf_appendf(&jb, "    \"frag_unreassembled\": %llu,\n", (unsigned long long)ctx->frag_unreassembled);
    jbuf_appendf(&jb, "    \"malformed_pkts\": %llu,\n", (unsigned long long)ctx->pcap_stats.malformed_pkts);
    jbuf_appendf(&jb, "    \"decode_errors\": %llu,\n", (unsigned long long)ctx->decode_errors);
    jbuf_appendf(&jb, "    \"decoded_pdus\": %llu,\n", (unsigned long long)ctx->total_decoded_pdus);
    jbuf_appendf(&jb, "    \"sctp_associations\": %zu,\n", assoc_table ? assoc_table->count : 0U);
    jbuf_appendf(&jb, "    \"ran_nodes\": %zu,\n", ctx->ran_node_count);
    jbuf_appendf(&jb, "    \"core_nodes\": %zu,\n", ctx->cn_node_count);
    jbuf_appendf(&jb, "    \"cells\": %zu,\n", ctx->cell_count);
    jbuf_appendf(&jb, "    \"ues\": %zu\n  },\n", ctx->ue_count);

    emit_proc_stats_json(&jb, ctx);
    jbuf_appendf(&jb, ",\n");
    emit_reg_stats_json(&jb, ctx);
    jbuf_appendf(&jb, ",\n");
    emit_success_stats_json(&jb, ctx);
    jbuf_appendf(&jb, ",\n");
    emit_fault_summary_json(&jb, &ctx->faults);
    jbuf_appendf(&jb, "\n}\n");

    if (jb.oom) {
        free(jb.data);
        return TOPO_ERR_NO_MEMORY;
    }
    *out_json = jb.data;
    if (out_len) {
        *out_len = jb.len;
    }
    return TOPO_OK;
}

static bool assoc_is_ngap(const sctp_assoc_t *a)
{
    if (a->port_a == SCTP_PORT_NGAP || a->port_b == SCTP_PORT_NGAP) {
        return true;
    }
    if (a->port_a == SCTP_PORT_S1AP || a->port_b == SCTP_PORT_S1AP) {
        return false;
    }
    return (a->ulp_proto == SCTP_ULP_NGAP);
}

static void emit_assoc_array_json(json_buf_t *jb,
                                  const sctp_assoc_table_t *assoc_table,
                                  const char *key,
                                  int filter_gen)
{
    jbuf_appendf(jb, "  \"%s\": [\n", key);
    if (assoc_table && assoc_table->buckets) {
        size_t total = 0;
        for (size_t i = 0; i < assoc_table->capacity; i++) {
            const sctp_assoc_t *a = &assoc_table->buckets[i];
            if (!a->in_use) {
                continue;
            }
            bool is_5g = assoc_is_ngap(a);
            if ((filter_gen == 4 && is_5g) || (filter_gen == 5 && !is_5g)) {
                continue;
            }
            total++;
        }
        size_t emitted = 0;
        for (size_t i = 0; i < assoc_table->capacity; i++) {
            const sctp_assoc_t *a = &assoc_table->buckets[i];
            if (!a->in_use) {
                continue;
            }
            bool is_5g = assoc_is_ngap(a);
            if ((filter_gen == 4 && is_5g) || (filter_gen == 5 && !is_5g)) {
                continue;
            }
            char ipa[16], ipb[16];
            format_ipv4(a->ip_a, ipa);
            format_ipv4(a->ip_b, ipb);
            jbuf_appendf(jb,
                "    {\"id\": %u, \"proto\": \"%s\", \"ep_a\": \"%s:%u\", \"ep_b\": \"%s:%u\", \"ep_a_addrs\": [",
                a->assoc_id, is_5g ? "NGAP" : "S1AP", ipa, a->port_a, ipb, a->port_b);
            for (size_t k = 0; k < a->ep_a_ip_count; k++) {
                char tmp[16];
                format_ipv4(a->ep_a_ips[k], tmp);
                jbuf_appendf(jb, "%s\"%s:%u\"", (k > 0U) ? ", " : "", tmp, a->port_a);
            }
            jbuf_appendf(jb, "], \"ep_b_addrs\": [");
            for (size_t k = 0; k < a->ep_b_ip_count; k++) {
                char tmp[16];
                format_ipv4(a->ep_b_ips[k], tmp);
                jbuf_appendf(jb, "%s\"%s:%u\"", (k > 0U) ? ", " : "", tmp, a->port_b);
            }
            jbuf_appendf(jb,
                "], \"os\": %u, \"mis\": %u, \"mme_group_id\": ",
                a->negotiated_os, a->negotiated_mis);
            if (a->has_mme_group_id) {
                jbuf_appendf(jb, "%u", (unsigned)a->mme_group_id);
            } else {
                jbuf_appendf(jb, "null");
            }
            jbuf_appendf(jb, ", \"mme_code\": ");
            if (a->has_mme_code) {
                jbuf_appendf(jb, "%u", (unsigned)a->mme_code);
            } else {
                jbuf_appendf(jb, "null");
            }
            jbuf_appendf(jb, ", \"sgw_ip\": ");
            if (a->has_sgw_ip) {
                char sgw_s[16];
                format_ipv4(a->sgw_ip, sgw_s);
                jbuf_appendf(jb, "\"%s\"", sgw_s);
            } else {
                jbuf_appendf(jb, "null");
            }
            jbuf_appendf(jb, ", \"pkts\": %llu}%s\n",
                (unsigned long long)a->pkt_count,
                (++emitted < total) ? "," : "");
        }
    }
    jbuf_appendf(jb, "  ],\n");
}

static int cmp_topo_assoc_desc(const void *pa, const void *pb)
{
    const sctp_assoc_t *a = *(const sctp_assoc_t *const *)pa;
    const sctp_assoc_t *b = *(const sctp_assoc_t *const *)pb;
    uint64_t ta = a->sig_ul_pkts + a->sig_dl_pkts + a->heartbeat_chunks;
    uint64_t tb = b->sig_ul_pkts + b->sig_dl_pkts + b->heartbeat_chunks;
    if (tb > ta) {
        return 1;
    }
    if (tb < ta) {
        return -1;
    }
    return (a->assoc_id > b->assoc_id) ? 1 : ((a->assoc_id < b->assoc_id) ? -1 : 0);
}

static bool topo_assoc_is_a_cn(const sctp_assoc_t *a)
{
    if (a->port_a != a->port_b) {
        return (a->port_a == SCTP_PORT_S1AP || a->port_a == SCTP_PORT_NGAP);
    }
    return (a->ep_a_ip_count > a->ep_b_ip_count);
}

static void emit_net_topo_gen(json_buf_t *jb,
                              const topo_ctx_t *ctx,
                              const sctp_assoc_table_t *assoc_table,
                              bool is_5g,
                              bool comma)
{
    const sctp_assoc_t *biz[64];
    size_t cnt = 0;
    if (assoc_table && assoc_table->buckets) {
        for (size_t i = 0; i < assoc_table->capacity && cnt < 64U; i++) {
            const sctp_assoc_t *a = &assoc_table->buckets[i];
            if (!a->in_use) {
                continue;
            }
            if (assoc_is_ngap(a) != is_5g) {
                continue;
            }
            if (a->sig_ul_pkts + a->sig_dl_pkts == 0U) {
                continue;
            }
            biz[cnt++] = a;
        }
        if (cnt > 1U) {
            qsort(biz, cnt, sizeof(*biz), cmp_topo_assoc_desc);
        }
    }

    char ran_ip_s[16] = "";
    uint16_t ran_port = 0;
    char plmn_s[16] = "";
    uint32_t tac_v = 0;
    if (cnt > 0U) {
        bool a_is_cn = topo_assoc_is_a_cn(biz[0]);
        uint32_t ran_ip = a_is_cn ? biz[0]->ip_b : biz[0]->ip_a;
        ran_port = a_is_cn ? biz[0]->port_b : biz[0]->port_a;
        format_ipv4(ran_ip, ran_ip_s);
        sig_proto_t want_p = is_5g ? SIG_PROTO_NGAP : SIG_PROTO_S1AP;
        for (size_t i = 0; i < ctx->cell_count; i++) {
            if (ctx->cells[i].serving_ran_ip == ran_ip && ctx->cells[i].proto == want_p) {
                if (plmn_s[0] == '\0' && ctx->cells[i].plmn_str[0] != '\0') {
                    snprintf(plmn_s, sizeof(plmn_s), "%s", ctx->cells[i].plmn_str);
                }
                if (tac_v == 0U && ctx->cells[i].tac != 0U) {
                    tac_v = ctx->cells[i].tac;
                }
            }
        }
    }

    jbuf_appendf(jb, "    \"%s\": {\n", is_5g ? "ngap" : "s1ap");
    jbuf_appendf(jb, "      \"%s\": {\"ip\": \"%s\", \"port\": %u, \"plmn\": \"%s\", \"tac\": %u},\n",
                 is_5g ? "gnb" : "enb", ran_ip_s, (unsigned)ran_port, plmn_s, tac_v);
    jbuf_appendf(jb, "      \"%s\": [\n", is_5g ? "amfs" : "mmes");
    for (size_t i = 0; i < cnt; i++) {
        const sctp_assoc_t *a = biz[i];
        bool a_is_cn = topo_assoc_is_a_cn(a);
        uint32_t cn_ip = a_is_cn ? a->ip_a : a->ip_b;
        uint16_t cn_port = a_is_cn ? a->port_a : a->port_b;
        const uint32_t *cn_ips = a_is_cn ? a->ep_a_ips : a->ep_b_ips;
        size_t cn_ip_cnt = a_is_cn ? a->ep_a_ip_count : a->ep_b_ip_count;
        char ip_s[16];
        format_ipv4(cn_ip, ip_s);
        uint64_t sig_cnt = a->sig_ul_pkts + a->sig_dl_pkts;
        uint64_t hb_cnt  = a->heartbeat_chunks;

        jbuf_appendf(jb, "        {\"ip\": \"%s\", \"addrs\": [", ip_s);
        for (size_t k = 0; k < cn_ip_cnt; k++) {
            char tmp[16];
            format_ipv4(cn_ips[k], tmp);
            jbuf_appendf(jb, "%s\"%s:%u\"", (k > 0U) ? ", " : "", tmp, (unsigned)cn_port);
        }
        jbuf_appendf(jb, "], \"port\": %u, \"mme_group_id\": ", (unsigned)cn_port);
        if (a->has_mme_group_id) {
            jbuf_appendf(jb, "%u", (unsigned)a->mme_group_id);
        } else {
            jbuf_appendf(jb, "null");
        }
        jbuf_appendf(jb, ", \"mme_code\": ");
        if (a->has_mme_code) {
            jbuf_appendf(jb, "%u", (unsigned)a->mme_code);
        } else {
            jbuf_appendf(jb, "null");
        }
        jbuf_appendf(jb, ", \"sgw_ip\": ");
        if (a->has_sgw_ip) {
            char sgw_s[16];
            format_ipv4(a->sgw_ip, sgw_s);
            jbuf_appendf(jb, "\"%s\"", sgw_s);
        } else {
            jbuf_appendf(jb, "null");
        }
        jbuf_appendf(jb, ", \"sig_pkts\": %llu, \"hb_pkts\": %llu, \"total_pkts\": %llu}%s\n",
                     (unsigned long long)sig_cnt, (unsigned long long)hb_cnt,
                     (unsigned long long)(sig_cnt + hb_cnt),
                     (i + 1U < cnt) ? "," : "");
    }
    jbuf_appendf(jb, "      ],\n      \"gtpu_nodes\": [");
    if (cnt > 0U && ctx->gtpu_peer_count > 0U) {
        bool a_is_cn = topo_assoc_is_a_cn(biz[0]);
        uint32_t ran_ip_bin = a_is_cn ? biz[0]->ip_b : biz[0]->ip_a;
        typedef struct { uint32_t peer_ip; uint32_t teid; uint64_t pkts; } gtpu_out_t;
        gtpu_out_t gouts[TOPO_MAX_GTPU_NODES];
        size_t gcnt = 0;
        for (size_t i = 0; i < ctx->gtpu_peer_count; i++) {
            const topo_gtpu_peer_t *p = &ctx->gtpu_peers[i];
            uint32_t peer = 0;
            if (p->ip_a == ran_ip_bin) {
                peer = p->ip_b;
            } else if (p->ip_b == ran_ip_bin) {
                peer = p->ip_a;
            } else {
                continue;
            }
            gouts[gcnt].peer_ip = peer;
            gouts[gcnt].teid = p->sample_teid;
            gouts[gcnt].pkts = p->pkts;
            gcnt++;
        }
        for (size_t i = 1; i < gcnt; i++) {
            gtpu_out_t cur = gouts[i];
            size_t j = i;
            while (j > 0U && gouts[j - 1U].pkts < cur.pkts) {
                gouts[j] = gouts[j - 1U];
                j--;
            }
            gouts[j] = cur;
        }
        for (size_t i = 0; i < gcnt; i++) {
            char pip[16];
            format_ipv4(gouts[i].peer_ip, pip);
            jbuf_appendf(jb, "%s{\"ip\": \"%s\", \"teid\": \"0x%x\", \"pkts\": %llu}",
                         (i > 0U) ? ", " : "", pip, gouts[i].teid,
                         (unsigned long long)gouts[i].pkts);
        }
    }
    jbuf_appendf(jb, "]\n    }%s\n", comma ? "," : "");
}

static void emit_network_topology_json(json_buf_t *jb,
                                       const topo_ctx_t *ctx,
                                       const sctp_assoc_table_t *assoc_table)
{
    jbuf_appendf(jb, "  \"network_topology\": {\n");
    emit_net_topo_gen(jb, ctx, assoc_table, false, true);
    emit_net_topo_gen(jb, ctx, assoc_table, true, false);
    jbuf_appendf(jb, "  }");
}

topo_err_t topo_render_json_buf(const topo_ctx_t *ctx,
                                const sctp_assoc_table_t *assoc_table,
                                char **out_json,
                                size_t *out_len)
{
    if (!ctx || !out_json) {
        return TOPO_ERR_INVALID_ARG;
    }
    *out_json = NULL;

    json_buf_t jb;
    jbuf_init(&jb, 4096U);
    jbuf_appendf(&jb, "{\n  \"summary\": {\n");
    jbuf_appendf(&jb, "    \"files_analyzed\": %llu,\n",
                 (unsigned long long)(ctx->files_analyzed > 0U ? ctx->files_analyzed : 1U));
    jbuf_appendf(&jb, "    \"total_pkts\": %llu,\n", (unsigned long long)ctx->pcap_stats.total_pkts);
    jbuf_appendf(&jb, "    \"total_bytes\": %llu,\n", (unsigned long long)ctx->pcap_stats.total_bytes);
    jbuf_appendf(&jb, "    \"sctp_pkts\": %llu,\n", (unsigned long long)ctx->pcap_stats.sctp_pkts);
    jbuf_appendf(&jb, "    \"other_sctp_pkts\": %llu,\n",
                 (unsigned long long)(assoc_table ? assoc_table->other_sctp_pkts : 0ULL));
    jbuf_appendf(&jb, "    \"frag_pkts\": %llu,\n", (unsigned long long)ctx->pcap_stats.frag_pkts);
    jbuf_appendf(&jb, "    \"frag_reassembled\": %llu,\n", (unsigned long long)ctx->frag_reassembled);
    jbuf_appendf(&jb, "    \"frag_unreassembled\": %llu,\n", (unsigned long long)ctx->frag_unreassembled);
    jbuf_appendf(&jb, "    \"malformed_pkts\": %llu,\n", (unsigned long long)ctx->pcap_stats.malformed_pkts);
    jbuf_appendf(&jb, "    \"decode_errors\": %llu,\n", (unsigned long long)ctx->decode_errors);
    jbuf_appendf(&jb, "    \"decoded_pdus\": %llu\n  },\n", (unsigned long long)ctx->total_decoded_pdus);

    emit_assoc_array_json(&jb, assoc_table, "sctp_associations", 0);
    emit_assoc_array_json(&jb, assoc_table, "sctp_associations_4g", 4);
    emit_assoc_array_json(&jb, assoc_table, "sctp_associations_5g", 5);

    jbuf_appendf(&jb, "  \"ran_nodes\": [\n");
    for (size_t i = 0; i < ctx->ran_node_count; i++) {
        const topo_ran_node_t *rn = &ctx->ran_nodes[i];
        char ip[16];
        format_ipv4(rn->ip, ip);
        jbuf_appendf(&jb,
            "    {\"ip\": \"%s\", \"proto\": \"%s\", \"node_id\": %u, \"name\": \"",
            ip, proto_name(rn->proto), rn->has_node_id ? rn->ran_node_id : 0U);
        jbuf_append_escaped_str(&jb, rn->node_name);
        jbuf_appendf(&jb,
            "\", \"plmn\": \"%s\", \"msgs\": %llu}%s\n",
            rn->primary_plmn, (unsigned long long)rn->msg_count,
            (i + 1U < ctx->ran_node_count) ? "," : "");
    }
    jbuf_appendf(&jb, "  ],\n");

    jbuf_appendf(&jb, "  \"core_nodes\": [\n");
    for (size_t i = 0; i < ctx->cn_node_count; i++) {
        const topo_cn_node_t *cn = &ctx->cn_nodes[i];
        char ip[16];
        format_ipv4(cn->ip, ip);
        jbuf_appendf(&jb,
            "    {\"ip\": \"%s\", \"port\": %u, \"proto\": \"%s\", \"msgs\": %llu}%s\n",
            ip, cn->port, proto_name(cn->proto), (unsigned long long)cn->msg_count,
            (i + 1U < ctx->cn_node_count) ? "," : "");
    }
    jbuf_appendf(&jb, "  ],\n");

    jbuf_appendf(&jb, "  \"cells\": [\n");
    for (size_t i = 0; i < ctx->cell_count; i++) {
        const topo_cell_t *c = &ctx->cells[i];
        char ip[16];
        format_ipv4(c->serving_ran_ip, ip);
        jbuf_appendf(&jb,
            "    {\"proto\": \"%s\", \"plmn\": \"%s\", \"tac\": %u, \"cell_id\": %llu, "
            "\"ran_ip\": \"%s\", \"msgs\": %llu}%s\n",
            proto_name(c->proto), c->plmn_str, c->tac, (unsigned long long)c->cell_id,
            ip, (unsigned long long)c->msg_count, (i + 1U < ctx->cell_count) ? "," : "");
    }
    jbuf_appendf(&jb, "  ],\n");

    jbuf_appendf(&jb, "  \"ues\": [\n");
    for (size_t i = 0; i < ctx->ue_count; i++) {
        const topo_ue_t *u = &ctx->ues[i];
        jbuf_appendf(&jb,
            "    {\"proto\": \"%s\", \"ran_ue_id\": %llu, \"cn_ue_id\": %llu, "
            "\"plmn\": \"%s\", \"tac\": %u, \"cell_id\": %llu, \"last_cause\": \"%s\"}%s\n",
            proto_name(u->proto),
            (unsigned long long)(u->has_ran_ue_id ? u->ran_ue_id : 0ULL),
            (unsigned long long)(u->has_cn_ue_id ? u->cn_ue_id : 0ULL),
            u->plmn_str, u->tac, (unsigned long long)u->cell_id, u->last_cause,
            (i + 1U < ctx->ue_count) ? "," : "");
    }
    jbuf_appendf(&jb, "  ],\n");

    emit_proc_stats_json(&jb, ctx);
    jbuf_appendf(&jb, ",\n");
    emit_reg_stats_json(&jb, ctx);
    jbuf_appendf(&jb, ",\n");
    emit_success_stats_json(&jb, ctx);
    jbuf_appendf(&jb, ",\n");
    emit_network_topology_json(&jb, ctx, assoc_table);
    jbuf_appendf(&jb, ",\n");
    emit_fault_summary_json(&jb, &ctx->faults);
    jbuf_appendf(&jb, "\n}\n");

    if (jb.oom) {
        free(jb.data);
        return TOPO_ERR_NO_MEMORY;
    }
    *out_json = jb.data;
    if (out_len) {
        *out_len = jb.len;
    }
    return TOPO_OK;
}

topo_err_t topo_export_json(const topo_ctx_t *ctx,
                            const sctp_assoc_table_t *assoc_table,
                            const char *json_path)
{
    if (!ctx || !json_path) {
        return TOPO_ERR_INVALID_ARG;
    }

    char *buf = NULL;
    size_t len = 0;
    topo_err_t rc = topo_render_json_buf(ctx, assoc_table, &buf, &len);
    if (rc != TOPO_OK) {
        return rc;
    }

    FILE *fp = (strcmp(json_path, "-") == 0) ? stdout : fopen(json_path, "wb");
    if (!fp) {
        free(buf);
        return TOPO_ERR_IO;
    }

    size_t nw = fwrite(buf, 1, len, fp);
    if (fp != stdout) {
        fclose(fp);
    }
    free(buf);
    return (nw == len) ? TOPO_OK : TOPO_ERR_IO;
}
