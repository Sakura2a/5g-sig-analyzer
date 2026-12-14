#include "topo_html.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void test_topo_html_generation(void)
{
    topo_ctx_t ctx;
    assert(topo_init(&ctx) == TOPO_OK);

    sctp_assoc_table_t tbl;
    assert(sctp_table_init(&tbl, 16) == SCTP_OK);

    sctp_assoc_t *a = NULL;
    assert(sctp_assoc_add(&tbl, 0x72dfe80aU, 0xe234500aU, 36422U, 36412U, &a) == SCTP_OK);
    a->pkt_count = 420U;
    a->sig_ul_pkts = 180U;
    a->sig_dl_pkts = 240U;
    a->heartbeat_chunks = 10U;
    a->sig_err_pkts = 12U;
    a->paging_pkts = 50U;
    a->has_mme_group_id = true;
    a->mme_group_id = 1234U;
    a->has_mme_code = true;
    a->mme_code = 144U;

    pcap_stats_t ps = {1000, 500000, 420, 10, 0};
    topo_set_pcap_stats(&ctx, &ps, 3);
    topo_set_frag_stats(&ctx, 10, 0);

    pcap_frame_info_t f = {0};
    f.src_ip = 0x72dfe80aU;
    f.dst_ip = 0xe234500aU;

    sig_record_t r = {0};
    r.proto = SIG_PROTO_S1AP;
    r.procedure_code = S1AP_PROC_INITIAL_UE_MSG;
    snprintf(r.proc_name, sizeof(r.proc_name), "InitialUEMessage");
    r.has_plmn = true;
    snprintf(r.plmn_str, sizeof(r.plmn_str), "454-06");
    r.has_tac = true;
    r.tac = 0x2a33U;
    r.has_cell_id = true;
    r.cell_id = 0x271f2aULL;
    r.nas_msg_type = SIG_NAS_SERVICE_REQ;
    assert(topo_ingest(&ctx, &f, a, &r) == TOPO_OK);
    r.nas_msg_type = SIG_NAS_TAU_REQ;
    assert(topo_ingest(&ctx, &f, a, &r) == TOPO_OK); /* Duplicate cell_id must deduplicate */
    assert(a->cell_id_count == 1U && a->cell_ids[0] == 0x271f2aULL);

    /* Second association (4G) with no InitialUEMessage cell_id must stay empty in HTML */
    sctp_assoc_t *a2 = NULL;
    assert(sctp_assoc_add(&tbl, 0x72dfe80aU, 0xe23e500aU, 36422U, 36412U, &a2) == SCTP_OK);
    a2->pkt_count = 20U;
    a2->sig_dl_pkts = 10U;

    /* Third association (5G NGAP) with business sig_ul_pkts=5 */
    sctp_assoc_t *a5g = NULL;
    assert(sctp_assoc_add(&tbl, 0x72dfe80aU, 0xe834500aU, 38412U, 38412U, &a5g) == SCTP_OK);
    a5g->pkt_count = 50U;
    a5g->sig_ul_pkts = 5U;

    const char *path = "test_batch7_topo.html";
    assert(topo_export_html(&ctx, &tbl, path) == TOPO_OK);

    FILE *fp = fopen(path, "rb");
    assert(fp != NULL);
    char buf[16384];
    size_t n = fread(buf, 1, sizeof(buf) - 1U, fp);
    buf[n] = '\0';
    fclose(fp);

    assert(strstr(buf, "解码异常: 3") != NULL);
    const char *sec_4g = strstr(buf, "4G S1AP 偶联表 (2)");
    const char *sec_reg4 = strstr(buf, "4G 注册 / 关键信令统计");
    const char *divider = strstr(buf, "<hr class=\"gen-divider\">");
    const char *sec_5g = strstr(buf, "5G NGAP 偶联表 (1)");
    const char *sec_reg5 = strstr(buf, "5G 注册 / 关键信令统计");
    assert(sec_4g && sec_reg4 && divider && sec_5g && sec_reg5);
    assert(sec_4g < sec_reg4 && sec_reg4 < divider && divider < sec_5g && sec_5g < sec_reg5);
    assert(strstr(buf, "UEContextReleaseRequest") == NULL);
    assert(strstr(sec_reg4, "<th>过程</th><th>制式</th><th>是否加密</th><th>数量</th><th>占比</th><th>说明</th>") != NULL);
    assert(strstr(sec_reg4, "InitialUEMessage（外层 S1AP）") != NULL);
    assert(strstr(sec_reg4, "UplinkNASTransport（外层 S1AP）") != NULL);
    assert(strstr(sec_reg4, "Other - 明文 NAS") != NULL);
    assert(strstr(sec_reg4, "Other - 加密 NAS（完整性保护 + 加密）") != NULL);
    assert(strstr(sec_reg4, "NAS 总计（Initial + Uplink）") != NULL);
    assert(strstr(sec_reg5, "InitialUEMessage（外层 NGAP）") != NULL);
    assert(strstr(sec_reg5, "UplinkNASTransport（外层 NGAP）") != NULL);
    assert(strstr(buf, "<th>MME_GROUP_ID</th>") != NULL);
    assert(strstr(buf, "<th>MME_CODE</th>") != NULL);
    assert(strstr(buf, "<th>Paging") == NULL);
    assert(strstr(buf, "<td>454</td><td>06</td>") != NULL);
    assert(strstr(buf, "<td>1234</td><td>144</td>") != NULL);
    assert(strstr(buf, "<td class=\"cells\">0x271f2a</td>") != NULL);
    assert(strstr(buf, "<td class=\"cells\"></td>") != NULL);
    assert(strstr(buf, "10.232.223.114 :36422 ==&gt; 10.80.52.226 :36412") != NULL);
    assert(strstr(buf, "<th>包数（S1AP/NGAP + 心跳）</th>") != NULL);
    assert(strstr(buf, "S1AP 420 + 心跳 10 = 430") != NULL);
    assert(strstr(buf, "查看 Cell / 核心网详情") != NULL);
    assert(strstr(buf, "test_batch7_topo-detail.html") != NULL);

    const char *dpath = "test_batch7_topo-detail.html";
    assert(topo_export_detail_html(&ctx, &tbl, dpath, path) == TOPO_OK);
    FILE *dfp = fopen(dpath, "rb");
    assert(dfp != NULL);
    size_t dn = fread(buf, 1, sizeof(buf) - 1U, dfp);
    buf[dn] = '\0';
    fclose(dfp);
    assert(strstr(buf, "返回主表") != NULL);
    assert(strstr(buf, "test_batch7_topo.html") != NULL);
    assert(strstr(buf, "UE 表") == NULL);
    assert(strstr(buf, "1. Cell 表") != NULL);
    const char *cn4 = strstr(buf, "2. 4G 核心网表 (2)");
    const char *hb4 = strstr(buf, "纯心跳链路 (0)");
    const char *div = strstr(buf, "<hr class=\"gen-divider\">");
    const char *cn5 = strstr(buf, "3. 5G 核心网表 (1)");
    assert(cn4 && hb4 && div && cn5 && cn4 < hb4 && hb4 < div && div < cn5);
    assert(strstr(buf, "0x271f2a (2563882)") != NULL);
    assert(strstr(buf, "0x2a33 (10803)") != NULL);
    assert(strstr(buf, "多归属第二个 IP 不单独计数") != NULL);

    remove(dpath);
    remove(path);
    sctp_table_free(&tbl);
    topo_free(&ctx);
    printf("[PASS] test_topo_html_generation\n");
}

int main(void)
{
    test_topo_html_generation();
    printf("All Batch 7 (topo_html) tests PASSED!\n");
    return 0;
}
