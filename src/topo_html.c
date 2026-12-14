#include "topo_html.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void format_ipv4(uint32_t ip_be, char out[16])
{
    const uint8_t *b = (const uint8_t *)&ip_be;
    snprintf(out, 16, "%u.%u.%u.%u", b[0], b[1], b[2], b[3]);
}

static int cmp_assoc_by_pkts_desc(const void *pa, const void *pb)
{
    const sctp_assoc_t *a = *(const sctp_assoc_t *const *)pa;
    const sctp_assoc_t *b = *(const sctp_assoc_t *const *)pb;
    if (b->pkt_count > a->pkt_count) {
        return 1;
    }
    if (b->pkt_count < a->pkt_count) {
        return -1;
    }
    return (a->assoc_id > b->assoc_id) ? 1 : ((a->assoc_id < b->assoc_id) ? -1 : 0);
}

static void split_plmn(const char *plmn, char mcc[16], char mnc[16])
{
    mcc[0] = '\0';
    mnc[0] = '\0';
    if (!plmn || plmn[0] == '\0') {
        return;
    }
    const char *dash = strchr(plmn, '-');
    if (!dash) {
        snprintf(mcc, 16, "%s", plmn);
        return;
    }
    size_t mcc_len = (size_t)(dash - plmn);
    if (mcc_len >= 16U) {
        mcc_len = 15U;
    }
    memcpy(mcc, plmn, mcc_len);
    mcc[mcc_len] = '\0';
    snprintf(mnc, 16, "%s", dash + 1);
}

static void collect_plmn_tac_for_ran(const topo_ctx_t *ctx,
                                     uint32_t ran_ip,
                                     sig_proto_t proto,
                                     char plmn_out[16],
                                     char tac_out[64])
{
    plmn_out[0] = '\0';
    tac_out[0] = '\0';

    size_t tac_pos = 0;
    uint32_t seen_tacs[16];
    size_t seen_tac_cnt = 0;

    for (size_t i = 0; i < ctx->cell_count; i++) {
        const topo_cell_t *c = &ctx->cells[i];
        if (c->serving_ran_ip != ran_ip || c->proto != proto) {
            continue;
        }
        if (plmn_out[0] == '\0' && c->plmn_str[0] != '\0') {
            snprintf(plmn_out, 16, "%s", c->plmn_str);
        }
        if (c->tac != 0U) {
            bool dup = false;
            for (size_t k = 0; k < seen_tac_cnt; k++) {
                if (seen_tacs[k] == c->tac) {
                    dup = true;
                    break;
                }
            }
            if (!dup && seen_tac_cnt < 16U) {
                seen_tacs[seen_tac_cnt++] = c->tac;
                int n = snprintf(tac_out + tac_pos, 64U - tac_pos,
                                 "%s0x%x", (tac_pos > 0U) ? ", " : "", c->tac);
                if (n > 0 && tac_pos + (size_t)n < 64U) {
                    tac_pos += (size_t)n;
                }
            }
        }
    }
}

static void format_assoc_cells(const sctp_assoc_t *a, char cell_out[256])
{
    cell_out[0] = '\0';
    size_t pos = 0;
    for (size_t i = 0; i < a->cell_id_count; i++) {
        int n = snprintf(cell_out + pos, 256U - pos,
                         "%s0x%llx", (pos > 0U) ? ", " : "",
                         (unsigned long long)a->cell_ids[i]);
        if (n <= 0 || pos + (size_t)n >= 256U) {
            break;
        }
        pos += (size_t)n;
    }
}

static void format_ip_list(const uint32_t *ips, size_t cnt, uint32_t fallback_ip,
                           uint16_t port, char out[160])
{
    out[0] = '\0';
    size_t pos = 0;
    if (cnt == 0U) {
        char s[16];
        format_ipv4(fallback_ip, s);
        snprintf(out, 160U, "%s :%u", s, (unsigned)port);
        return;
    }
    for (size_t i = 0; i < cnt; i++) {
        char s[16];
        format_ipv4(ips[i], s);
        int n = snprintf(out + pos, 160U - pos, "%s%s", (pos > 0U) ? ", " : "", s);
        if (n <= 0 || pos + (size_t)n >= 160U) {
            break;
        }
        pos += (size_t)n;
    }
    if (pos < 160U) {
        snprintf(out + pos, 160U - pos, " :%u", (unsigned)port);
    }
}

static bool assoc_is_5g(const sctp_assoc_t *a)
{
    if (a->port_a == SCTP_PORT_NGAP || a->port_b == SCTP_PORT_NGAP) {
        return true;
    }
    if (a->port_a == SCTP_PORT_S1AP || a->port_b == SCTP_PORT_S1AP) {
        return false;
    }
    return (a->ulp_proto == SCTP_ULP_NGAP);
}

static void render_assoc_table(FILE *fp,
                               const topo_ctx_t *ctx,
                               const char *title,
                               const sctp_assoc_t *const *rows,
                               size_t cnt)
{
    fprintf(fp, "<h3 class=\"section-title\">%s (%zu)</h3>\n", title, cnt);
    fprintf(fp,
        "<table>\n<thead><tr>\n"
        "  <th>序号</th><th>制式</th><th>MCC</th><th>MNC</th><th>TAC</th>"
        "<th>MME_GROUP_ID</th><th>MME_CODE</th>"
        "<th>CELLID</th><th>包数（S1AP/NGAP + 心跳）</th><th>GNB IP ==&gt; AMF/MME IP</th>\n"
        "</tr></thead>\n<tbody>\n");

    if (cnt == 0U) {
        fprintf(fp, "<tr><td colspan=\"10\" style=\"text-align:center;color:#9ca3af;\">暂无数据</td></tr>\n");
        fprintf(fp, "</tbody>\n</table>\n");
        return;
    }

    for (size_t i = 0; i < cnt; i++) {
        const sctp_assoc_t *a = rows[i];
        bool a_is_cn = false;
        if (a->port_a != a->port_b) {
            a_is_cn = (a->port_a == SCTP_PORT_S1AP || a->port_a == SCTP_PORT_NGAP);
        } else {
            a_is_cn = (a->ep_a_ip_count > a->ep_b_ip_count);
        }
        uint32_t ran_ip   = a_is_cn ? a->ip_b   : a->ip_a;
        uint16_t ran_port = a_is_cn ? a->port_b : a->port_a;
        uint16_t cn_port  = a_is_cn ? a->port_a : a->port_b;

        bool is_5g = assoc_is_5g(a);
        sig_proto_t proto = is_5g ? SIG_PROTO_NGAP : SIG_PROTO_S1AP;

        char plmn[16], mcc[16], mnc[16], tac_str[64], cell_str[256];
        char ran_addrs[160], cn_addrs[160];
        if (a_is_cn) {
            format_ip_list(a->ep_b_ips, a->ep_b_ip_count, a->ip_b, ran_port, ran_addrs);
            format_ip_list(a->ep_a_ips, a->ep_a_ip_count, a->ip_a, cn_port, cn_addrs);
        } else {
            format_ip_list(a->ep_a_ips, a->ep_a_ip_count, a->ip_a, ran_port, ran_addrs);
            format_ip_list(a->ep_b_ips, a->ep_b_ip_count, a->ip_b, cn_port, cn_addrs);
        }

        if (a->sig_ul_pkts + a->sig_dl_pkts > 0U) {
            collect_plmn_tac_for_ran(ctx, ran_ip, proto, plmn, tac_str);
            split_plmn(plmn, mcc, mnc);
        } else {
            mcc[0] = '\0';
            mnc[0] = '\0';
            tac_str[0] = '\0';
        }
        format_assoc_cells(a, cell_str);

        char grp_s[16] = "", code_s[16] = "";
        if (a->has_mme_group_id) {
            snprintf(grp_s, sizeof(grp_s), "%u", (unsigned)a->mme_group_id);
        }
        if (a->has_mme_code) {
            snprintf(code_s, sizeof(code_s), "%u", (unsigned)a->mme_code);
        }

        uint64_t sig_cnt = a->sig_ul_pkts + a->sig_dl_pkts;
        uint64_t hb_cnt  = a->heartbeat_chunks;
        fprintf(fp,
            "<tr><td>%zu</td><td><span class=\"%s\">%s</span></td>"
            "<td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td>"
            "<td class=\"cells\">%s</td>"
            "<td>%s %llu + 心跳 %llu = %llu</td>"
            "<td>%s ==&gt; %s</td></tr>\n",
            i + 1U,
            is_5g ? "badge-5g" : "badge-4g",
            is_5g ? "5G (NGAP)" : "4G (S1AP)",
            mcc, mnc, tac_str, grp_s, code_s,
            cell_str,
            is_5g ? "NGAP" : "S1AP",
            (unsigned long long)sig_cnt,
            (unsigned long long)hb_cnt,
            (unsigned long long)(sig_cnt + hb_cnt),
            ran_addrs, cn_addrs);
    }

    fprintf(fp, "</tbody>\n</table>\n");
}

static uint64_t find_proc_count(const topo_ctx_t *ctx, sig_proto_t proto,
                                const char *n1, const char *n2)
{
    uint64_t total = 0;
    for (size_t i = 0; i < ctx->proc_stat_count; i++) {
        const topo_proc_stat_t *ps = &ctx->proc_stats[i];
        if (ps->proto != proto) {
            continue;
        }
        if ((n1 && strcmp(ps->proc_name, n1) == 0) ||
            (n2 && strcmp(ps->proc_name, n2) == 0)) {
            total += ps->count;
        }
    }
    return total;
}

static void emit_reg_row(FILE *fp, const char *proc, bool is_5g,
                         const char *enc_cell,
                         uint64_t cnt, uint64_t denom, const char *desc,
                         const char *row_cls)
{
    double pct = (denom > 0U) ? ((double)cnt * 100.0 / (double)denom) : 0.0;
    fprintf(fp,
        "<tr%s><td>%s</td><td><span class=\"%s\">%s</span></td><td>%s</td>"
        "<td>%llu</td><td>%.2f%%</td><td>%s</td></tr>\n",
        row_cls ? row_cls : "",
        proc,
        is_5g ? "badge-5g" : "badge-4g",
        is_5g ? "5G (NGAP)" : "4G (S1AP)",
        enc_cell,
        (unsigned long long)cnt, pct, desc);
}

static void emit_nas_group_rows(FILE *fp, bool is_5g,
                                const char *group_title, const char *group_desc,
                                const topo_nas_group_t *g, uint64_t denom)
{
    emit_reg_row(fp, group_title, is_5g, "—", g->total, denom, group_desc,
                 " style=\"background:#f1f5f9;font-weight:600;\"");
    emit_reg_row(fp, "&nbsp;&nbsp;&#8627; Service Request", is_5g,
                 "<span class=\"badge-plain\">明文</span>",
                 g->service_req, denom, "UE 业务请求（NAS）", NULL);
    emit_reg_row(fp, "&nbsp;&nbsp;&#8627; Attach Request", is_5g,
                 "<span class=\"badge-plain\">明文</span>",
                 g->attach_req, denom, "UE 附着注册（NAS）", NULL);
    emit_reg_row(fp, "&nbsp;&nbsp;&#8627; TAU Request", is_5g,
                 "<span class=\"badge-plain\">明文</span>",
                 g->tau_req, denom, "位置区更新（NAS）", NULL);
    emit_reg_row(fp, "&nbsp;&nbsp;&#8627; Other / 未识别 NAS", is_5g, "—",
                 g->other, denom, "其他 NAS 合计（明文 + 加密）", NULL);
    emit_reg_row(fp, "&nbsp;&nbsp;&nbsp;&nbsp;&#8627; Other - 明文 NAS", is_5g,
                 "<span class=\"badge-plain\">明文</span>",
                 g->other_plain, denom, "安全头 0 明文 / 安全头 1 仅完整性保护", NULL);
    emit_reg_row(fp, "&nbsp;&nbsp;&nbsp;&nbsp;&#8627; Other - 加密 NAS（完整性保护 + 加密）", is_5g,
                 "<span class=\"badge-enc\">加密</span>",
                 g->other_cipher, denom, "安全头 2/4 完整性保护 + 加密", NULL);
}

static void render_reg_stats_subtable(FILE *fp,
                                      const topo_ctx_t *ctx,
                                      const char *title,
                                      bool is_5g)
{
    uint64_t denom = ctx->total_decoded_pdus;
    fprintf(fp, "<h3 class=\"section-title\">%s</h3>\n", title);
    fprintf(fp,
        "<table>\n<thead><tr>\n"
        "  <th>过程</th><th>制式</th><th>是否加密</th><th>数量</th><th>占比</th><th>说明</th>\n"
        "</tr></thead>\n<tbody>\n");

    if (!is_5g) {
        uint64_t paging_cnt = find_proc_count(ctx, SIG_PROTO_S1AP, "Paging", NULL);
        uint64_t setup_cnt  = find_proc_count(ctx, SIG_PROTO_S1AP, "S1Setup", "S1SetupRequest");
        emit_reg_row(fp, "<b>Paging</b>", false, "—", paging_cnt, denom, "核心网寻呼 UE", NULL);
        emit_reg_row(fp, "<b>S1Setup</b>", false, "—", setup_cnt, denom, "基站向 MME 注册", NULL);
        emit_nas_group_rows(fp, false, "<b>InitialUEMessage（外层 S1AP）</b>",
                            "UE 初始接入（第一组）", &ctx->nas_4g_init, denom);
        emit_nas_group_rows(fp, false, "<b>UplinkNASTransport（外层 S1AP）</b>",
                            "上行 NAS 透传（第二组）", &ctx->nas_4g_uplink, denom);
        emit_reg_row(fp, "<b>NAS 总计（Initial + Uplink）</b>", false, "—",
                     ctx->nas_4g_init.total + ctx->nas_4g_uplink.total, denom,
                     "4G 上行 NAS 合计", " style=\"background:#eff6ff;font-weight:700;\"");
    } else {
        uint64_t setup_cnt = find_proc_count(ctx, SIG_PROTO_NGAP, "NGSetup", "NGSetupRequest");
        emit_reg_row(fp, "<b>NGSetup</b>", true, "—", setup_cnt, denom, "基站向 AMF 注册", NULL);
        emit_nas_group_rows(fp, true, "<b>InitialUEMessage（外层 NGAP）</b>",
                            "UE 初始接入（第一组）", &ctx->nas_5g_init, denom);
        emit_nas_group_rows(fp, true, "<b>UplinkNASTransport（外层 NGAP）</b>",
                            "上行 NAS 透传（第二组）", &ctx->nas_5g_uplink, denom);
        emit_reg_row(fp, "<b>NAS 总计（Initial + Uplink）</b>", true, "—",
                     ctx->nas_5g_init.total + ctx->nas_5g_uplink.total, denom,
                     "5G 上行 NAS 合计", " style=\"background:#f0fdf4;font-weight:700;\"");
    }
    fprintf(fp, "</tbody>\n</table>\n");
}

topo_err_t topo_export_html(const topo_ctx_t *ctx,
                            const sctp_assoc_table_t *assoc_table,
                            const char *html_path)
{
    if (!ctx || !assoc_table || !html_path) {
        return TOPO_ERR_INVALID_ARG;
    }

    FILE *fp = fopen(html_path, "wb");
    if (!fp) {
        return TOPO_ERR_IO;
    }

    const sctp_assoc_t **rows_4g_biz = NULL;
    const sctp_assoc_t **rows_4g_hb  = NULL;
    const sctp_assoc_t **rows_5g_biz = NULL;
    const sctp_assoc_t **rows_5g_hb  = NULL;
    size_t cnt_4g_biz = 0, cnt_4g_hb = 0;
    size_t cnt_5g_biz = 0, cnt_5g_hb = 0;
    size_t row_cnt = 0;
    if (assoc_table->count > 0U && assoc_table->buckets) {
        rows_4g_biz = malloc(assoc_table->count * sizeof(*rows_4g_biz));
        rows_4g_hb  = malloc(assoc_table->count * sizeof(*rows_4g_hb));
        rows_5g_biz = malloc(assoc_table->count * sizeof(*rows_5g_biz));
        rows_5g_hb  = malloc(assoc_table->count * sizeof(*rows_5g_hb));
        if (!rows_4g_biz || !rows_4g_hb || !rows_5g_biz || !rows_5g_hb) {
            free(rows_4g_biz);
            free(rows_4g_hb);
            free(rows_5g_biz);
            free(rows_5g_hb);
            fclose(fp);
            return TOPO_ERR_NO_MEMORY;
        }
        for (size_t i = 0; i < assoc_table->capacity && row_cnt < assoc_table->count; i++) {
            if (!assoc_table->buckets[i].in_use) {
                continue;
            }
            const sctp_assoc_t *a = &assoc_table->buckets[i];
            bool has_sig = (a->sig_ul_pkts + a->sig_dl_pkts > 0U);
            if (assoc_is_5g(a)) {
                if (has_sig) {
                    rows_5g_biz[cnt_5g_biz++] = a;
                } else {
                    rows_5g_hb[cnt_5g_hb++] = a;
                }
            } else {
                if (has_sig) {
                    rows_4g_biz[cnt_4g_biz++] = a;
                } else {
                    rows_4g_hb[cnt_4g_hb++] = a;
                }
            }
            row_cnt++;
        }
        if (cnt_4g_biz > 1U) {
            qsort(rows_4g_biz, cnt_4g_biz, sizeof(*rows_4g_biz), cmp_assoc_by_pkts_desc);
        }
        if (cnt_4g_hb > 1U) {
            qsort(rows_4g_hb, cnt_4g_hb, sizeof(*rows_4g_hb), cmp_assoc_by_pkts_desc);
        }
        if (cnt_5g_biz > 1U) {
            qsort(rows_5g_biz, cnt_5g_biz, sizeof(*rows_5g_biz), cmp_assoc_by_pkts_desc);
        }
        if (cnt_5g_hb > 1U) {
            qsort(rows_5g_hb, cnt_5g_hb, sizeof(*rows_5g_hb), cmp_assoc_by_pkts_desc);
        }
    }
    size_t cnt_4g = cnt_4g_biz + cnt_4g_hb;
    size_t cnt_5g = cnt_5g_biz + cnt_5g_hb;

    fprintf(fp,
        "<!DOCTYPE html>\n"
        "<html lang=\"zh-CN\">\n<head>\n"
        "<meta charset=\"UTF-8\">\n"
        "<title>5G/4G 信令偶联拓扑报告</title>\n"
        "<style>\n"
        "body{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;"
        "background:#f5f7fa;color:#1f2937;margin:20px;}\n"
        "h1{font-size:20px;margin:0 0 12px;}\n"
        "h2.gen-banner{font-size:18px;margin:22px 0 10px;padding:8px 14px;border-radius:6px;}\n"
        "h2.gen-4g{background:#dbeafe;color:#1e40af;border-left:4px solid #2563eb;}\n"
        "h2.gen-5g{background:#dcfce7;color:#166534;border-left:4px solid #16a34a;}\n"
        "hr.gen-divider{border:none;border-top:2px solid #cbd5e1;margin:28px 0;}\n"
        "h3.section-title{font-size:15px;margin:14px 0 8px;color:#0f172a;}\n"
        ".summary{background:#fff;border:1px solid #e5e7eb;border-radius:8px;padding:12px 16px;"
        "margin-bottom:16px;display:flex;flex-wrap:wrap;gap:20px;font-size:14px;}\n"
        ".summary .err{color:#dc2626;font-weight:700;}\n"
        "table{width:100%%;border-collapse:collapse;background:#fff;font-size:13px;"
        "border:1px solid #e5e7eb;border-radius:8px;overflow:hidden;margin-bottom:12px;}\n"
        "th,td{padding:8px 10px;border-bottom:1px solid #e5e7eb;text-align:left;white-space:nowrap;}\n"
        "th{background:#1e293b;color:#f8fafc;font-weight:600;}\n"
        "tr:nth-child(even){background:#f9fafb;}\n"
        "tr:hover{background:#eff6ff;}\n"
        ".badge-4g{background:#dbeafe;color:#1d4ed8;padding:2px 6px;border-radius:4px;font-weight:600;}\n"
        ".badge-5g{background:#dcfce7;color:#15803d;padding:2px 6px;border-radius:4px;font-weight:600;}\n"
        ".badge-plain{background:#ecfdf5;color:#047857;padding:2px 6px;border-radius:4px;font-weight:600;}\n"
        ".badge-enc{background:#fef2f2;color:#b91c1c;padding:2px 6px;border-radius:4px;font-weight:600;}\n"
        ".nav-bar{margin:0 0 14px;font-size:14px;}\n"
        ".nav-bar a{display:inline-block;background:#1e293b;color:#f8fafc;text-decoration:none;"
        "padding:6px 14px;border-radius:6px;font-weight:600;}\n"
        ".nav-bar a:hover{background:#334155;}\n"
        ".num-err{color:#dc2626;font-weight:600;}\n"
        "td.cells{white-space:normal;max-width:220px;word-break:break-all;}\n"
        "</style>\n</head>\n<body>\n"
        "<h1>5G/4G 信令偶联拓扑报告 (5g-sig-analyzer)</h1>\n");

    fprintf(fp,
        "<div class=\"summary\">\n"
        "  <span>分析文件数: <b>%llu</b></span>\n"
        "  <span>总包数: <b>%llu</b></span>\n"
        "  <span>SCTP 包数: <b>%llu</b></span>\n"
        "  <span>已解码信令: <b>%llu</b></span>\n"
        "  <span class=\"err\">解码异常: %llu</span>\n"
        "  <span>偶联数: <b>%zu</b> (4G: <b>%zu</b>, 5G: <b>%zu</b>)</span>\n"
        "  <span>分片重组: <b>%llu</b> / 未重组: <b>%llu</b></span>\n"
        "</div>\n",
        (unsigned long long)(ctx->files_analyzed > 0U ? ctx->files_analyzed : 1U),
        (unsigned long long)ctx->pcap_stats.total_pkts,
        (unsigned long long)ctx->pcap_stats.sctp_pkts,
        (unsigned long long)ctx->total_decoded_pdus,
        (unsigned long long)ctx->decode_errors,
        row_cnt, cnt_4g, cnt_5g,
        (unsigned long long)ctx->frag_reassembled,
        (unsigned long long)ctx->frag_unreassembled);

    char detail_href[256];
    const char *slash = strrchr(html_path, '/');
    const char *base = slash ? (slash + 1) : html_path;
    size_t blen = strlen(base);
    if (blen >= 5U && strcmp(base + blen - 5U, ".html") == 0 && blen + 8U < sizeof(detail_href)) {
        memcpy(detail_href, base, blen - 5U);
        snprintf(detail_href + blen - 5U, sizeof(detail_href) - (blen - 5U), "-detail.html");
    } else {
        snprintf(detail_href, sizeof(detail_href), "topo-detail.html");
    }
    fprintf(fp,
        "<div class=\"nav-bar\"><a href=\"%s\">查看 Cell / 核心网详情 &rarr; %s</a></div>\n",
        detail_href, detail_href);

    fprintf(fp, "<h2 class=\"gen-banner gen-4g\">4G (LTE / S1AP)</h2>\n");
    render_assoc_table(fp, ctx, "4G S1AP 偶联表", rows_4g_biz, cnt_4g_biz);
    render_assoc_table(fp, ctx, "纯心跳链路", rows_4g_hb, cnt_4g_hb);
    render_reg_stats_subtable(fp, ctx, "4G 注册 / 关键信令统计", false);

    fprintf(fp, "<hr class=\"gen-divider\">\n");

    fprintf(fp, "<h2 class=\"gen-banner gen-5g\">5G (NR / NGAP)</h2>\n");
    render_assoc_table(fp, ctx, "5G NGAP 偶联表", rows_5g_biz, cnt_5g_biz);
    render_assoc_table(fp, ctx, "纯心跳链路", rows_5g_hb, cnt_5g_hb);
    render_reg_stats_subtable(fp, ctx, "5G 注册 / 关键信令统计", true);

    fprintf(fp, "</body>\n</html>\n");
    free(rows_4g_biz);
    free(rows_4g_hb);
    free(rows_5g_biz);
    free(rows_5g_hb);
    fclose(fp);
    return TOPO_OK;
}

static int cmp_cell_by_msgs_desc(const void *pa, const void *pb)
{
    const topo_cell_t *a = *(const topo_cell_t *const *)pa;
    const topo_cell_t *b = *(const topo_cell_t *const *)pb;
    if (b->msg_count > a->msg_count) {
        return 1;
    }
    if (b->msg_count < a->msg_count) {
        return -1;
    }
    return (a->cell_id > b->cell_id) ? 1 : ((a->cell_id < b->cell_id) ? -1 : 0);
}

static int cmp_assoc_by_sig_hb_desc(const void *pa, const void *pb)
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

static void render_detail_cn_table(FILE *fp,
                                   const char *title,
                                   const sctp_assoc_t *const *rows,
                                   size_t cnt,
                                   bool is_5g)
{
    fprintf(fp,
        "<h2 class=\"section-title\">%s (%zu)</h2>\n"
        "<table>\n<thead><tr>\n"
        "  <th>IP</th><th>端口</th><th>制式</th><th>SGW IP</th><th>msgs</th><th>说明</th>\n"
        "</tr></thead>\n<tbody>\n",
        title, cnt);
    if (cnt == 0U) {
        fprintf(fp, "<tr><td colspan=\"6\" style=\"text-align:center;color:#9ca3af;\">暂无数据</td></tr>\n");
    }
    for (size_t i = 0; i < cnt; i++) {
        const sctp_assoc_t *a = rows[i];
        bool a_is_cn = false;
        if (a->port_a != a->port_b) {
            a_is_cn = (a->port_a == SCTP_PORT_S1AP || a->port_a == SCTP_PORT_NGAP);
        } else {
            a_is_cn = (a->ep_a_ip_count > a->ep_b_ip_count);
        }
        uint32_t cn_ip   = a_is_cn ? a->ip_a   : a->ip_b;
        uint16_t cn_port = a_is_cn ? a->port_a : a->port_b;
        char ip[16], sgw_s[16] = "-";
        format_ipv4(cn_ip, ip);
        if (a->has_sgw_ip) {
            format_ipv4(a->sgw_ip, sgw_s);
        }

        uint64_t sig_cnt = a->sig_ul_pkts + a->sig_dl_pkts;
        uint64_t hb_cnt  = a->heartbeat_chunks;
        fprintf(fp,
            "<tr><td>%s</td><td>%u</td><td><span class=\"%s\">%s</span></td><td>%s</td>"
            "<td>%s %llu + 心跳 %llu = %llu</td><td>%s</td></tr>\n",
            ip, (unsigned)cn_port,
            is_5g ? "badge-5g" : "badge-4g",
            is_5g ? "5G (NGAP)" : "4G (S1AP)",
            sgw_s,
            is_5g ? "NGAP" : "S1AP",
            (unsigned long long)sig_cnt,
            (unsigned long long)hb_cnt,
            (unsigned long long)(sig_cnt + hb_cnt),
            (sig_cnt == 0U) ? "纯心跳，无解码信令" : "正常业务链路");
    }
    fprintf(fp, "</tbody>\n</table>\n");
}

topo_err_t topo_export_detail_html(const topo_ctx_t *ctx,
                                   const sctp_assoc_table_t *assoc_table,
                                   const char *detail_html_path,
                                   const char *main_html_href)
{
    if (!ctx || !assoc_table || !detail_html_path) {
        return TOPO_ERR_INVALID_ARG;
    }
    const char *back_href = (main_html_href && main_html_href[0] != '\0')
                                ? main_html_href : "topo.html";

    FILE *fp = fopen(detail_html_path, "wb");
    if (!fp) {
        return TOPO_ERR_IO;
    }

    const topo_cell_t **cells = NULL;
    const sctp_assoc_t **cn_4g_biz = NULL;
    const sctp_assoc_t **cn_4g_hb  = NULL;
    const sctp_assoc_t **cn_5g_biz = NULL;
    const sctp_assoc_t **cn_5g_hb  = NULL;
    size_t cnt_4g_biz = 0, cnt_4g_hb = 0;
    size_t cnt_5g_biz = 0, cnt_5g_hb = 0;

    if (ctx->cell_count > 0U && ctx->cells) {
        cells = malloc(ctx->cell_count * sizeof(*cells));
        if (!cells) {
            fclose(fp);
            return TOPO_ERR_NO_MEMORY;
        }
        for (size_t i = 0; i < ctx->cell_count; i++) {
            cells[i] = &ctx->cells[i];
        }
        qsort(cells, ctx->cell_count, sizeof(*cells), cmp_cell_by_msgs_desc);
    }
    if (assoc_table->count > 0U && assoc_table->buckets) {
        cn_4g_biz = malloc(assoc_table->count * sizeof(*cn_4g_biz));
        cn_4g_hb  = malloc(assoc_table->count * sizeof(*cn_4g_hb));
        cn_5g_biz = malloc(assoc_table->count * sizeof(*cn_5g_biz));
        cn_5g_hb  = malloc(assoc_table->count * sizeof(*cn_5g_hb));
        if (!cn_4g_biz || !cn_4g_hb || !cn_5g_biz || !cn_5g_hb) {
            free(cells);
            free(cn_4g_biz);
            free(cn_4g_hb);
            free(cn_5g_biz);
            free(cn_5g_hb);
            fclose(fp);
            return TOPO_ERR_NO_MEMORY;
        }
        size_t seen = 0;
        for (size_t i = 0; i < assoc_table->capacity && seen < assoc_table->count; i++) {
            if (!assoc_table->buckets[i].in_use) {
                continue;
            }
            const sctp_assoc_t *a = &assoc_table->buckets[i];
            bool has_sig = (a->sig_ul_pkts + a->sig_dl_pkts > 0U);
            if (assoc_is_5g(a)) {
                if (has_sig) {
                    cn_5g_biz[cnt_5g_biz++] = a;
                } else {
                    cn_5g_hb[cnt_5g_hb++] = a;
                }
            } else {
                if (has_sig) {
                    cn_4g_biz[cnt_4g_biz++] = a;
                } else {
                    cn_4g_hb[cnt_4g_hb++] = a;
                }
            }
            seen++;
        }
        if (cnt_4g_biz > 1U) {
            qsort(cn_4g_biz, cnt_4g_biz, sizeof(*cn_4g_biz), cmp_assoc_by_sig_hb_desc);
        }
        if (cnt_4g_hb > 1U) {
            qsort(cn_4g_hb, cnt_4g_hb, sizeof(*cn_4g_hb), cmp_assoc_by_sig_hb_desc);
        }
        if (cnt_5g_biz > 1U) {
            qsort(cn_5g_biz, cnt_5g_biz, sizeof(*cn_5g_biz), cmp_assoc_by_sig_hb_desc);
        }
        if (cnt_5g_hb > 1U) {
            qsort(cn_5g_hb, cnt_5g_hb, sizeof(*cn_5g_hb), cmp_assoc_by_sig_hb_desc);
        }
    }
    size_t cnt_4g = cnt_4g_biz + cnt_4g_hb;
    size_t cnt_5g = cnt_5g_biz + cnt_5g_hb;

    fprintf(fp,
        "<!DOCTYPE html>\n"
        "<html lang=\"zh-CN\">\n<head>\n"
        "<meta charset=\"UTF-8\">\n"
        "<title>5G/4G 信令详情页 (Cell / 核心网)</title>\n"
        "<style>\n"
        "body{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;"
        "background:#f5f7fa;color:#1f2937;margin:20px;}\n"
        "h1{font-size:20px;margin:0 0 12px;}\n"
        "h2.section-title{font-size:16px;margin:20px 0 8px;color:#0f172a;}\n"
        "hr.gen-divider{border:none;border-top:2px solid #cbd5e1;margin:24px 0;}\n"
        ".nav-bar{margin:0 0 14px;font-size:14px;}\n"
        ".nav-bar a{display:inline-block;background:#1e293b;color:#f8fafc;text-decoration:none;"
        "padding:6px 14px;border-radius:6px;font-weight:600;}\n"
        ".nav-bar a:hover{background:#334155;}\n"
        ".summary{background:#fff;border:1px solid #e5e7eb;border-radius:8px;padding:12px 16px;"
        "margin-bottom:16px;display:flex;flex-wrap:wrap;gap:20px;font-size:14px;}\n"
        "table{width:100%%;border-collapse:collapse;background:#fff;font-size:13px;"
        "border:1px solid #e5e7eb;border-radius:8px;overflow:hidden;margin-bottom:10px;}\n"
        "th,td{padding:8px 10px;border-bottom:1px solid #e5e7eb;text-align:left;white-space:nowrap;}\n"
        "th{background:#1e293b;color:#f8fafc;font-weight:600;}\n"
        "tr:nth-child(even){background:#f9fafb;}\n"
        "tr:hover{background:#eff6ff;}\n"
        ".badge-4g{background:#dbeafe;color:#1d4ed8;padding:2px 6px;border-radius:4px;font-weight:600;}\n"
        ".badge-5g{background:#dcfce7;color:#15803d;padding:2px 6px;border-radius:4px;font-weight:600;}\n"
        ".note{font-size:12px;color:#64748b;margin:4px 0 16px;}\n"
        "</style>\n</head>\n<body>\n"
        "<h1>5G/4G 信令详情页 — Cell / 核心网 (5g-sig-analyzer)</h1>\n"
        "<div class=\"nav-bar\"><a href=\"%s\">&larr; 返回主表 &rarr; %s</a></div>\n"
        "<div class=\"summary\">\n"
        "  <span>Cell 总数: <b>%zu</b></span>\n"
        "  <span>4G 核心网: <b>%zu</b></span>\n"
        "  <span>5G 核心网: <b>%zu</b></span>\n"
        "</div>\n",
        back_href, back_href, ctx->cell_count, cnt_4g, cnt_5g);

    /* 1. Cell table */
    fprintf(fp,
        "<h2 class=\"section-title\">1. Cell 表 (%zu)</h2>\n"
        "<table>\n<thead><tr>\n"
        "  <th>CellID</th><th>PLMN</th><th>TAC</th><th>基站 IP</th><th>msgs</th>\n"
        "</tr></thead>\n<tbody>\n",
        ctx->cell_count);
    for (size_t i = 0; i < ctx->cell_count; i++) {
        const topo_cell_t *c = cells[i];
        char ip[16], tac_s[40] = "", cell_s[48] = "";
        format_ipv4(c->serving_ran_ip, ip);
        if (c->tac != 0U) {
            snprintf(tac_s, sizeof(tac_s), "0x%x (%u)", c->tac, c->tac);
        }
        if (c->cell_id != 0U) {
            snprintf(cell_s, sizeof(cell_s), "0x%llx (%llu)",
                     (unsigned long long)c->cell_id,
                     (unsigned long long)c->cell_id);
        }
        fprintf(fp,
            "<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%llu</td></tr>\n",
            cell_s, c->plmn_str, tac_s, ip, (unsigned long long)c->msg_count);
    }
    fprintf(fp, "</tbody>\n</table>\n");

    /* 2. 4G Core Network table + pure heartbeat + divider + 3. 5G Core Network table + pure heartbeat */
    render_detail_cn_table(fp, "2. 4G 核心网表", cn_4g_biz, cnt_4g_biz, false);
    render_detail_cn_table(fp, "纯心跳链路", cn_4g_hb, cnt_4g_hb, false);
    fprintf(fp, "<hr class=\"gen-divider\">\n");
    render_detail_cn_table(fp, "3. 5G 核心网表", cn_5g_biz, cnt_5g_biz, true);
    render_detail_cn_table(fp, "纯心跳链路", cn_5g_hb, cnt_5g_hb, true);

    fprintf(fp,
        "<p class=\"note\">说明：多归属第二个 IP 不单独计数，同一条偶联只算 1 个。</p>\n"
        "</body>\n</html>\n");

    free(cells);
    free(cn_4g_biz);
    free(cn_4g_hb);
    free(cn_5g_biz);
    free(cn_5g_hb);
    fclose(fp);
    return TOPO_OK;
}
