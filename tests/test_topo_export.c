#include "topo_export.h"
#include "http_server.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void test_topo_export_and_fault_summary(void)
{
    topo_ctx_t ctx;
    assert(topo_init(&ctx) == TOPO_OK);

    sctp_assoc_table_t tbl;
    assert(sctp_table_init(&tbl, 32) == SCTP_OK);

    sctp_assoc_t *a_ngap = NULL;
    assert(sctp_assoc_add(&tbl, 0x0100000aU, 0x0200000aU, 49152U, 38412U, &a_ngap) == SCTP_OK);
    a_ngap->negotiated_os = 8U;
    a_ngap->negotiated_mis = 16U;
    a_ngap->pkt_count = 5U;

    sctp_assoc_t *a_s1ap = NULL;
    assert(sctp_assoc_add(&tbl, 0x0300000aU, 0x0400000aU, 50000U, 36412U, &a_s1ap) == SCTP_OK);
    a_s1ap->negotiated_os = 10U;
    a_s1ap->negotiated_mis = 10U;
    a_s1ap->pkt_count = 4U;

    pcap_stats_t ps = {10, 1024, 8, 1, 1};
    topo_set_pcap_stats(&ctx, &ps, 2);

    pcap_frame_info_t f_ng = {0};
    f_ng.src_ip = 0x0100000aU;
    f_ng.dst_ip = 0x0200000aU;

    /* 1. NGAP InitialUEMessage */
    sig_record_t r1 = {0};
    r1.proto = SIG_PROTO_NGAP;
    r1.procedure_code = NGAP_PROC_INITIAL_UE_MSG;
    snprintf(r1.proc_name, sizeof(r1.proc_name), "InitialUEMessage");
    r1.has_plmn = true;
    snprintf(r1.plmn_str, sizeof(r1.plmn_str), "460-11");
    r1.has_tac = true;
    r1.tac = 0x00aabbU;
    r1.has_cell_id = true;
    r1.cell_id = 0x123456789ULL;
    r1.has_ran_ue_id = true;
    r1.ran_ue_id = 1001ULL;
    assert(topo_ingest(&ctx, &f_ng, a_ngap, &r1) == TOPO_OK);

    /* 2. NGAP UEContextReleaseCommand with radioNetwork cause (ingested twice to test dedup & count) */
    sig_record_t r2 = {0};
    r2.proto = SIG_PROTO_NGAP;
    r2.procedure_code = NGAP_PROC_UE_CONTEXT_RELEASE;
    snprintf(r2.proc_name, sizeof(r2.proc_name), "UEContextReleaseCommand");
    snprintf(r2.ran_node_name, sizeof(r2.ran_node_name), "gNB-\"A\"\\1");
    r2.has_ran_ue_id = true;
    r2.ran_ue_id = 1001ULL;
    r2.has_cn_ue_id = true;
    r2.cn_ue_id = 42ULL;
    r2.has_cause = true;
    r2.cause_group = SIG_CAUSE_RADIO_NETWORK;
    r2.cause_value = 26U;
    snprintf(r2.cause_name, sizeof(r2.cause_name), "radio-connection-with-ue-lost");
    assert(topo_ingest(&ctx, &f_ng, a_ngap, &r2) == TOPO_OK);
    assert(topo_ingest(&ctx, &f_ng, a_ngap, &r2) == TOPO_OK);

    /* 3. S1AP ErrorIndication with abnormal transport cause */
    pcap_frame_info_t f_s1 = {0};
    f_s1.src_ip = 0x0300000aU;
    f_s1.dst_ip = 0x0400000aU;

    sig_record_t r3 = {0};
    r3.proto = SIG_PROTO_S1AP;
    r3.procedure_code = S1AP_PROC_ERROR_INDICATION;
    snprintf(r3.proc_name, sizeof(r3.proc_name), "ErrorIndication");
    r3.has_plmn = true;
    snprintf(r3.plmn_str, sizeof(r3.plmn_str), "460-00");
    r3.has_tac = true;
    r3.tac = 0x1a2bU;
    r3.has_cause = true;
    r3.cause_group = SIG_CAUSE_TRANSPORT;
    r3.cause_value = 0U;
    snprintf(r3.cause_name, sizeof(r3.cause_name), "transport(0)");
    assert(topo_ingest(&ctx, &f_s1, a_s1ap, &r3) == TOPO_OK);

    /* 4. Normal S1AP release (user-inactivity / normal-release) must be excluded from fault_summary */
    sig_record_t r_norm = {0};
    r_norm.proto = SIG_PROTO_S1AP;
    r_norm.procedure_code = S1AP_PROC_UE_CONTEXT_RELEASE;
    snprintf(r_norm.proc_name, sizeof(r_norm.proc_name), "UEContextReleaseCommand");
    r_norm.has_cause = true;
    r_norm.cause_group = SIG_CAUSE_RADIO_NETWORK;
    r_norm.cause_value = 20U; /* user-inactivity */
    snprintf(r_norm.cause_name, sizeof(r_norm.cause_name), "user-inactivity");
    assert(topo_ingest(&ctx, &f_s1, a_s1ap, &r_norm) == TOPO_OK);

    /* Verify UE dedup (ue_count == 1) and fault_summary excludes normal-release/user-inactivity */
    assert(ctx.ue_count == 1U);
    topo_fault_summary_t fs;
    assert(topo_fault_summary(&ctx, &fs) == TOPO_OK);
    assert(fs.ngap_total == 2U && fs.ngap_by_group[SIG_CAUSE_RADIO_NETWORK] == 2U);
    assert(fs.s1ap_total == 1U && fs.s1ap_by_group[SIG_CAUSE_TRANSPORT] == 1U);
    assert(fs.detail_count == 2U && fs.details[0].count == 2U);

    /* Export topo.json to file and verify all required JSON fields + escaped node_name */
    const char *path = "test_batch5_topo.json";
    assert(topo_export_json(&ctx, &tbl, path) == TOPO_OK);

    char *topo_json = NULL;
    size_t topo_len = 0;
    assert(topo_render_json_buf(&ctx, &tbl, &topo_json, &topo_len) == TOPO_OK);
    assert(strstr(topo_json, "\"sctp_associations\"") != NULL);
    assert(strstr(topo_json, "\"sctp_associations_4g\"") != NULL);
    assert(strstr(topo_json, "\"sctp_associations_5g\"") != NULL);
    assert(strstr(topo_json, "\"proto\": \"S1AP\"") != NULL);
    assert(strstr(topo_json, "\"proto\": \"NGAP\"") != NULL);
    assert(strstr(topo_json, "\"ep_b_addrs\"") != NULL);
    assert(strstr(topo_json, "\"460-11\"") != NULL);
    assert(strstr(topo_json, "\"460-00\"") != NULL);
    assert(strstr(topo_json, "\"gNB-\\\"A\\\"\\\\1\"") != NULL);
    assert(strstr(topo_json, "\"proc_stats\"") != NULL);
    assert(strstr(topo_json, "\"registration_stats\"") != NULL);
    assert(strstr(topo_json, "\"success_stats\"") != NULL);
    assert(strstr(topo_json, "\"network_topology\"") != NULL);
    assert(strstr(topo_json, "\"error_top3\"") != NULL);
    assert(strstr(topo_json, "\"TAU Request\"") != NULL);
    assert(strstr(topo_json, "\"fault_summary\"") != NULL);
    assert(strstr(topo_json, "\"radio-connection-with-ue-lost\"") != NULL);
    assert(strstr(topo_json, "\"transport(0)\"") != NULL);

    char *stats_json = NULL;
    size_t stats_len = 0;
    assert(topo_render_stats_json_buf(&ctx, &tbl, &stats_json, &stats_len) == TOPO_OK);
    assert(strstr(stats_json, "\"decoded_pdus\": 5") != NULL);
    assert(strstr(stats_json, "\"fault_summary\"") != NULL);

#ifdef HAVE_POSIX_HTTP
    /* Test HTTP route builder: GET /api/v1/topology, GET /api/v1/stats, 404, and BUF_SMALL */
    char resp[8192];
    size_t rlen = 0;

    const char *req_topo = "GET /api/v1/topology HTTP/1.1\r\nHost: localhost\r\n\r\n";
    assert(http_build_response(req_topo, strlen(req_topo), topo_json, stats_json,
                               resp, sizeof(resp), &rlen) == HTTP_OK);
    assert(strstr(resp, "HTTP/1.1 200 OK") != NULL);
    assert(strstr(resp, "Content-Type: application/json") != NULL);
    assert(strstr(resp, "\"sctp_associations\"") != NULL);

    const char *req_stats = "GET /api/v1/stats HTTP/1.1\r\nHost: localhost\r\n\r\n";
    assert(http_build_response(req_stats, strlen(req_stats), topo_json, stats_json,
                               resp, sizeof(resp), &rlen) == HTTP_OK);
    assert(strstr(resp, "HTTP/1.1 200 OK") != NULL);
    assert(strstr(resp, "\"decoded_pdus\": 5") != NULL);

    const char *req_404 = "GET /api/v1/unknown HTTP/1.1\r\nHost: localhost\r\n\r\n";
    assert(http_build_response(req_404, strlen(req_404), topo_json, stats_json,
                               resp, sizeof(resp), &rlen) == HTTP_OK);
    assert(strstr(resp, "HTTP/1.1 404 Not Found") != NULL);
    assert(strstr(resp, "{\"error\":\"not found\"}") != NULL);

    char tiny[16];
    assert(http_build_response(req_topo, strlen(req_topo), topo_json, stats_json,
                               tiny, sizeof(tiny), &rlen) == HTTP_ERR_BUF_SMALL);
#endif

    free(topo_json);
    free(stats_json);
    remove(path);
    sctp_table_free(&tbl);
    topo_free(&ctx);
    printf("[PASS] test_topo_export_and_fault_summary\n");
}

int main(void)
{
    test_topo_export_and_fault_summary();
    printf("All Batch 5 (topo_export + http_server) tests PASSED!\n");
    return 0;
}
