#include "s1ap_ngap_decoder.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

/* Minimal APER PDU builder for deterministic 3GPP unit tests */
static size_t build_pdu(uint8_t *out, size_t out_cap,
                        uint8_t pdu_choice, uint8_t proc_code,
                        uint16_t ie_count, const uint8_t *ies_buf, size_t ies_len)
{
    size_t val_len = 3U + ies_len;
    assert(val_len < 128U);
    size_t total = 4U + val_len;
    assert(total <= out_cap);

    out[0] = (uint8_t)(pdu_choice << 5U);
    out[1] = proc_code;
    out[2] = 0x00U; /* criticality = reject */
    out[3] = (uint8_t)val_len;
    out[4] = 0x00U; /* SEQUENCE ext bit */
    out[5] = (uint8_t)(ie_count >> 8U);
    out[6] = (uint8_t)(ie_count & 0xffU);
    if (ies_len > 0U) {
        memcpy(out + 7, ies_buf, ies_len);
    }
    return total;
}

static size_t append_ie(uint8_t *buf, size_t off, uint16_t ie_id,
                        const uint8_t *val, size_t vlen)
{
    assert(vlen < 128U);
    buf[off + 0] = (uint8_t)(ie_id >> 8U);
    buf[off + 1] = (uint8_t)(ie_id & 0xffU);
    buf[off + 2] = 0x00U;
    buf[off + 3] = (uint8_t)vlen;
    memcpy(buf + off + 4, val, vlen);
    return off + 4U + vlen;
}

static void test_s1ap_setup_and_initial_ue(void)
{
    /* 1. S1SetupRequest: Global-ENB-ID (PLMN 460-00, macroENB=0x12345) + SupportedTAs (TAC=0x1A2B) */
    uint8_t ies[128];
    size_t off = 0;

    /* Global-ENB-ID: ext=0, opt=0 (byte 0x00), PLMN 460-00 -> 64 f0 00, enb_ext=0, choice=0 (0x00), 20-bit 0x12345 -> 12 34 50 */
    const uint8_t global_enb[] = {0x00, 0x64, 0xf0, 0x00, 0x00, 0x12, 0x34, 0x50};
    off = append_ie(ies, off, 59U, global_enb, sizeof(global_enb));

    /* SupportedTAs: count-1=0 (0x00), ext/opt=0 (0x00), TAC=0x1A2B, plmn_cnt=0 (0x00), PLMN 460-00 */
    const uint8_t supp_tas[] = {0x00, 0x00, 0x1a, 0x2b, 0x00, 0x64, 0xf0, 0x00};
    off = append_ie(ies, off, 64U, supp_tas, sizeof(supp_tas));

    uint8_t pdu[256];
    size_t plen = build_pdu(pdu, sizeof(pdu), SIG_PDU_INITIATING_MSG, S1AP_PROC_S1_SETUP, 2, ies, off);

    sig_record_t rec;
    assert(decoder_extract_topo(SIG_PPID_S1AP, pdu, plen, &rec) == SIG_DEC_OK);
    assert(rec.proto == SIG_PROTO_S1AP && rec.is_known_proc);
    assert(strcmp(rec.proc_name, "S1Setup") == 0);
    assert(rec.has_plmn && rec.mcc == 460U && rec.mnc == 0U && strcmp(rec.plmn_str, "460-00") == 0);
    assert(rec.has_ran_node_id && rec.ran_node_id == 0x12345U);
    assert(rec.has_tac && rec.tac == 0x1a2bU);

    /* 2. S1AP InitialUEMessage: eNB-UE-S1AP-ID=0x1020 + TAI + EUTRAN-CGI (CellID=0x0ABCDEF) */
    off = 0;
    const uint8_t enb_ue_id[] = {0x40, 0x10, 0x20}; /* len_bits=01 -> 2 bytes */
    off = append_ie(ies, off, 8U, enb_ue_id, sizeof(enb_ue_id));
    const uint8_t tai[] = {0x00, 0x64, 0xf0, 0x10, 0x00, 0x55}; /* PLMN 460-01, TAC 0x0055 */
    off = append_ie(ies, off, 67U, tai, sizeof(tai));
    const uint8_t cgi[] = {0x00, 0x64, 0xf0, 0x10, 0x0a, 0xbc, 0xde, 0xf0}; /* 28-bit 0x0ABCDEF */
    off = append_ie(ies, off, 100U, cgi, sizeof(cgi));

    plen = build_pdu(pdu, sizeof(pdu), SIG_PDU_INITIATING_MSG, S1AP_PROC_INITIAL_UE_MSG, 3, ies, off);
    assert(s1ap_decode(pdu, plen, &rec) == SIG_DEC_OK);
    assert(strcmp(rec.proc_name, "InitialUEMessage") == 0);
    assert(rec.has_ran_ue_id && rec.ran_ue_id == 0x1020U);
    assert(rec.has_plmn && strcmp(rec.plmn_str, "460-01") == 0);
    assert(rec.has_tac && rec.tac == 0x0055U);
    assert(rec.has_cell_id && rec.cell_id == 0x0abcdefULL);

    printf("[PASS] test_s1ap_setup_and_initial_ue\n");
}

static void test_ngap_setup_and_initial_ue(void)
{
    uint8_t ies[128];
    size_t off = 0;

    /* GlobalRANNodeID: ext=0, choice=0 (globalGNB-ID), g_ext=0, g_opt=0 -> 5 bits 00000 -> byte 0x00;
       PLMN 460-11 (64 f0 11); id_ext=0, id_len_off=2 (24 bits -> 00010 -> 0x10); 24-bit gNB-ID=0x345678 */
    const uint8_t global_gnb[] = {0x00, 0x64, 0xf0, 0x11, 0x10, 0x34, 0x56, 0x78};
    off = append_ie(ies, off, 27U, global_gnb, sizeof(global_gnb));

    /* SupportedTAList: count-1=0(8b), ext/opt=0(2b->byte 0x00), TAC=0x010203, b_cnt(4b)+b_ext(1b)+b_opt(1b)=0(byte 0x00), PLMN 460-11 */
    const uint8_t supp_ta[] = {0x00, 0x00, 0x01, 0x02, 0x03, 0x00, 0x64, 0xf0, 0x11};
    off = append_ie(ies, off, 102U, supp_ta, sizeof(supp_ta));

    uint8_t pdu[256];
    size_t plen = build_pdu(pdu, sizeof(pdu), SIG_PDU_INITIATING_MSG, NGAP_PROC_NG_SETUP, 2, ies, off);

    sig_record_t rec;
    assert(decoder_extract_topo(SIG_PPID_NGAP, pdu, plen, &rec) == SIG_DEC_OK);
    assert(rec.proto == SIG_PROTO_NGAP && strcmp(rec.proc_name, "NGSetup") == 0);
    assert(rec.has_plmn && strcmp(rec.plmn_str, "460-11") == 0);
    assert(rec.has_ran_node_id && rec.ran_node_id == 0x345678U);
    assert(rec.has_tac && rec.tac == 0x010203U);

    /* NGAP InitialUEMessage: RAN-UE-NGAP-ID=0x7788 + UserLocationInformationNR (36-bit CellID + 24-bit TAC) */
    off = 0;
    const uint8_t ran_ue[] = {0x40, 0x77, 0x88};
    off = append_ie(ies, off, 85U, ran_ue, sizeof(ran_ue));
    /* ULI-NR: ext=0(1b), choice=1(2b->01), nr_ext=0(1b), nr_opt=00(2b), cgi_ext=0(1b), cgi_opt=0(1b) => 0b00100000 = 0x20
       PLMN 460-11 (64 f0 11), 36-bit NRCellID 0x123456789 -> 12 34 56 78 90 (upper 4 bits of last byte, lower 4 bits: tai_ext=0, tai_opt=0 + 2 pad)
       PLMN 460-11 (64 f0 11), TAC 0x00AABB */
    const uint8_t uli_nr[] = {
        0x20, 0x64, 0xf0, 0x11,
        0x12, 0x34, 0x56, 0x78, 0x90,
        0x64, 0xf0, 0x11, 0x00, 0xaa, 0xbb
    };
    off = append_ie(ies, off, 121U, uli_nr, sizeof(uli_nr));

    plen = build_pdu(pdu, sizeof(pdu), SIG_PDU_INITIATING_MSG, NGAP_PROC_INITIAL_UE_MSG, 2, ies, off);
    assert(ngap_decode(pdu, plen, &rec) == SIG_DEC_OK);
    assert(rec.has_ran_ue_id && rec.ran_ue_id == 0x7788U);
    assert(rec.has_cell_id && rec.cell_id == 0x123456789ULL);
    assert(rec.has_tac && rec.tac == 0x00aabbU);

    printf("[PASS] test_ngap_setup_and_initial_ue\n");
}

static void test_reroute_release_error_and_cause(void)
{
    uint8_t ies[128], pdu[256];
    sig_record_t rec;

    /* 1. RerouteNASRequest (NGAP) */
    size_t off = 0;
    const uint8_t ran_ue[] = {0x00, 0x09}; /* 1-byte RAN-UE-NGAP-ID = 9 */
    off = append_ie(ies, off, 85U, ran_ue, sizeof(ran_ue));
    size_t plen = build_pdu(pdu, sizeof(pdu), SIG_PDU_INITIATING_MSG, NGAP_PROC_REROUTE_NAS_REQ, 1, ies, off);
    assert(ngap_decode(pdu, plen, &rec) == SIG_DEC_OK);
    assert(strcmp(rec.proc_name, "RerouteNASRequest") == 0 && rec.ran_ue_id == 9U);

    /* 2. UEContextReleaseCommand (NGAP) with Cause = radioNetwork(26) = radio-connection-with-ue-lost */
    off = 0;
    /* UE-NGAP-ID-pair: ext=0, choice=0, p_ext=0, p_opt=0 (4b=0), AMF-UE-ID len_bits=000(1B)->0x00, val=0x2A; RAN-UE-ID len_bits=00(1B)->0x00, val=0x09 */
    const uint8_t ue_pair[] = {0x00, 0x2a, 0x00, 0x09};
    off = append_ie(ies, off, 114U, ue_pair, sizeof(ue_pair));
    /* Cause: ext=0(1b), grp=000(3b=radioNetwork), inner_ext=0(1b), code=26(6b=011010) => 0000_0011 0100_0000 = 0x03, 0x40 */
    const uint8_t cause_rlf[] = {0x03, 0x40};
    off = append_ie(ies, off, 15U, cause_rlf, sizeof(cause_rlf));
    plen = build_pdu(pdu, sizeof(pdu), SIG_PDU_INITIATING_MSG, NGAP_PROC_UE_CONTEXT_RELEASE, 2, ies, off);
    assert(ngap_decode(pdu, plen, &rec) == SIG_DEC_OK);
    assert(strcmp(rec.proc_name, "UEContextReleaseCommand") == 0);
    assert(rec.has_cn_ue_id && rec.cn_ue_id == 0x2aU);
    assert(rec.has_ran_ue_id && rec.ran_ue_id == 0x09U);
    assert(rec.has_cause && rec.cause_group == SIG_CAUSE_RADIO_NETWORK && rec.cause_value == 26U);
    assert(strcmp(rec.cause_name, "radio-connection-with-ue-lost") == 0);

    /* 2b. S1AP radioNetwork(20) must map to user-inactivity, and (21) to radio-connection-with-ue-lost */
    off = 0;
    const uint8_t s1_inact[] = {0x02, 0x80}; /* code=20 */
    off = append_ie(ies, off, 2U, s1_inact, sizeof(s1_inact));
    plen = build_pdu(pdu, sizeof(pdu), SIG_PDU_INITIATING_MSG, S1AP_PROC_UE_CONTEXT_RELEASE, 1, ies, off);
    assert(s1ap_decode(pdu, plen, &rec) == SIG_DEC_OK);
    assert(strcmp(rec.cause_name, "user-inactivity") == 0);

    off = 0;
    const uint8_t s1_rlf[] = {0x02, 0xa0}; /* code=21 */
    off = append_ie(ies, off, 2U, s1_rlf, sizeof(s1_rlf));
    plen = build_pdu(pdu, sizeof(pdu), SIG_PDU_INITIATING_MSG, S1AP_PROC_UE_CONTEXT_RELEASE, 1, ies, off);
    assert(s1ap_decode(pdu, plen, &rec) == SIG_DEC_OK);
    assert(strcmp(rec.cause_name, "radio-connection-with-ue-lost") == 0);

    /* 3. UEContextReleaseComplete (S1AP SuccessfulOutcome) */
    off = 0;
    const uint8_t mme_ue[] = {0x00, 0x55};
    off = append_ie(ies, off, 0U, mme_ue, sizeof(mme_ue));
    plen = build_pdu(pdu, sizeof(pdu), SIG_PDU_SUCCESSFUL_OUTCOME, S1AP_PROC_UE_CONTEXT_RELEASE, 1, ies, off);
    assert(s1ap_decode(pdu, plen, &rec) == SIG_DEC_OK);
    assert(strcmp(rec.proc_name, "UEContextReleaseComplete") == 0 && rec.cn_ue_id == 0x55U);

    /* 4. ErrorIndication (S1AP) with Cause = nas(0) = normal-release */
    off = 0;
    /* ext=0(1b), grp=010(3b=nas), inner_ext=0(1b), code=00(2b) => 0010_0000 = 0x20 */
    const uint8_t cause_nas[] = {0x20};
    off = append_ie(ies, off, 2U, cause_nas, sizeof(cause_nas));
    plen = build_pdu(pdu, sizeof(pdu), SIG_PDU_INITIATING_MSG, S1AP_PROC_ERROR_INDICATION, 1, ies, off);
    assert(s1ap_decode(pdu, plen, &rec) == SIG_DEC_OK);
    assert(strcmp(rec.proc_name, "ErrorIndication") == 0);
    assert(rec.has_cause && rec.cause_group == SIG_CAUSE_NAS && strcmp(rec.cause_name, "normal-release") == 0);

    /* 5. Unknown procedure code (> 66) labeled "Unknown" without decoding inner IEs */
    plen = build_pdu(pdu, sizeof(pdu), SIG_PDU_INITIATING_MSG, 99U, 0, NULL, 0);
    assert(s1ap_decode(pdu, plen, &rec) == SIG_DEC_OK);
    assert(!rec.is_known_proc && rec.procedure_code == 99 && strcmp(rec.proc_name, "Unknown") == 0);

    /* 6. Standard 3GPP TS 36.413 mapped S1AP procedure codes (Paging=10, InitialContextSetup=9, UEContextReleaseRequest=18) */
    plen = build_pdu(pdu, sizeof(pdu), SIG_PDU_INITIATING_MSG, 10U, 0, NULL, 0);
    assert(s1ap_decode(pdu, plen, &rec) == SIG_DEC_OK);
    assert(rec.is_known_proc && strcmp(rec.proc_name, "Paging") == 0);

    plen = build_pdu(pdu, sizeof(pdu), SIG_PDU_INITIATING_MSG, 9U, 0, NULL, 0);
    assert(s1ap_decode(pdu, plen, &rec) == SIG_DEC_OK);
    assert(rec.is_known_proc && strcmp(rec.proc_name, "InitialContextSetup") == 0);

    plen = build_pdu(pdu, sizeof(pdu), SIG_PDU_INITIATING_MSG, 18U, 0, NULL, 0);
    assert(s1ap_decode(pdu, plen, &rec) == SIG_DEC_OK);
    assert(rec.is_known_proc && strcmp(rec.proc_name, "UEContextReleaseRequest") == 0);

    /* 7. S1AP GUMMEI (prio 2) overrides S-TMSI (prio 1), and S-TMSI alone leaves group_id unset */
    off = 0;
    /* S-TMSI: ext=0, opt=0 (2b) + mMEC=0x38 (56, 8b unaligned -> 00_001110 00_000000 = 0x0e, 0x00) + 4B m-TMSI */
    const uint8_t s_tmsi[] = {0x0e, 0x00, 0x11, 0x22, 0x33, 0x44};
    off = append_ie(ies, off, 96U, s_tmsi, sizeof(s_tmsi));
    plen = build_pdu(pdu, sizeof(pdu), SIG_PDU_INITIATING_MSG, S1AP_PROC_INITIAL_UE_MSG, 1, ies, off);
    assert(s1ap_decode(pdu, plen, &rec) == SIG_DEC_OK);
    assert(!rec.has_mme_group_id && rec.has_mme_code && rec.mme_code == 56U && rec.mme_source_prio == 1U);

    const uint8_t gummei[] = {0x00, 0x64, 0xf0, 0x00, 0x04, 0xd2, 0x38}; /* grp=1234, mmec=56 */
    off = append_ie(ies, off, 75U, gummei, sizeof(gummei));
    plen = build_pdu(pdu, sizeof(pdu), SIG_PDU_INITIATING_MSG, S1AP_PROC_INITIAL_UE_MSG, 2, ies, off);
    assert(s1ap_decode(pdu, plen, &rec) == SIG_DEC_OK);
    assert(rec.has_mme_group_id && rec.mme_group_id == 1234U && rec.mme_code == 56U && rec.mme_source_prio == 2U);

    printf("[PASS] test_reroute_release_error_and_cause\n");
}

static void test_malformed_ie_truncation_and_aper_spoofing(void)
{
    sig_record_t rec;
    uint8_t bad[64] = {0};

    /* 1. Unsupported PPID rejected */
    assert(decoder_extract_topo(99U, bad, 16, &rec) == SIG_DEC_ERR_UNSUPPORTED_PPID);

    /* 2. APER open-type length spoofing (claims 100 bytes in 10-byte buffer) */
    bad[0] = 0x00U;
    bad[1] = S1AP_PROC_S1_SETUP;
    bad[2] = 0x00U;
    bad[3] = 100U;
    assert(s1ap_decode(bad, 10, &rec) == SIG_DEC_ERR_APER_LEN);

    /* 3. Optional/Protocol IE truncated mid-payload (ie_len claims 20 bytes, only 4 available) */
    uint8_t ies[32] = {0};
    ies[0] = 0x00U; ies[1] = 59U; /* Global-ENB-ID */
    ies[2] = 0x00U; ies[3] = 20U; /* Spoofed IE length */
    uint8_t pdu[64];
    size_t plen = build_pdu(pdu, sizeof(pdu), SIG_PDU_INITIATING_MSG, S1AP_PROC_S1_SETUP, 1, ies, 8);
    assert(s1ap_decode(pdu, plen, &rec) == SIG_DEC_ERR_TRUNCATED);

    /* 4. Valid IE wrapper, but truncated Global-ENB-ID inner bytes (only 2 bytes) */
    const uint8_t short_enb[] = {0x00, 0x64};
    size_t off = append_ie(ies, 0, 59U, short_enb, sizeof(short_enb));
    plen = build_pdu(pdu, sizeof(pdu), SIG_PDU_INITIATING_MSG, S1AP_PROC_S1_SETUP, 1, ies, off);
    assert(s1ap_decode(pdu, plen, &rec) == SIG_DEC_ERR_MALFORMED_IE);

    /* 5. Spoofed huge IE count (> APER_MAX_IES) */
    plen = build_pdu(pdu, sizeof(pdu), SIG_PDU_INITIATING_MSG, NGAP_PROC_NG_SETUP, 5000U, NULL, 0);
    assert(ngap_decode(pdu, plen, &rec) == SIG_DEC_ERR_APER_LEN);

    /* 6. eNBname normal & spoofed length exceeding remaining bytes */
    const uint8_t enb_name_ok[] = {0x00, 0x05, 'e', 'N', 'B', '-', '1'};
    off = append_ie(ies, 0, 60U, enb_name_ok, sizeof(enb_name_ok));
    plen = build_pdu(pdu, sizeof(pdu), SIG_PDU_INITIATING_MSG, S1AP_PROC_S1_SETUP, 1, ies, off);
    assert(s1ap_decode(pdu, plen, &rec) == SIG_DEC_OK);
    assert(strcmp(rec.ran_node_name, "eNB-1") == 0);

    const uint8_t enb_name_bad[] = {0x00, 0x50, 'e', 'N', 'B'}; /* claims 80B in 5B buffer */
    off = append_ie(ies, 0, 60U, enb_name_bad, sizeof(enb_name_bad));
    plen = build_pdu(pdu, sizeof(pdu), SIG_PDU_INITIATING_MSG, S1AP_PROC_S1_SETUP, 1, ies, off);
    assert(s1ap_decode(pdu, plen, &rec) == SIG_DEC_ERR_MALFORMED_IE);

    /* 7. 3-digit MNC TBCD PLMN (310-410 -> 0x13, 0x00, 0x14) */
    const uint8_t tai_3mnc[] = {0x00, 0x13, 0x00, 0x14, 0x01, 0x02};
    off = append_ie(ies, 0, 67U, tai_3mnc, sizeof(tai_3mnc));
    plen = build_pdu(pdu, sizeof(pdu), SIG_PDU_INITIATING_MSG, S1AP_PROC_INITIAL_UE_MSG, 1, ies, off);
    assert(s1ap_decode(pdu, plen, &rec) == SIG_DEC_OK);
    assert(rec.has_plmn && rec.mnc_digits == 3U && strcmp(rec.plmn_str, "310-410") == 0);

    /* 8. 2-byte APER length determinant (>= 128B, e.g., 140 bytes = 0x80, 0x8C) */
    uint8_t big_pdu[256] = {0};
    big_pdu[0] = 0x00U;
    big_pdu[1] = S1AP_PROC_S1_SETUP;
    big_pdu[2] = 0x00U;
    big_pdu[3] = 0x80U;
    big_pdu[4] = 0x8cU; /* 140 bytes open-type value */
    big_pdu[5] = 0x00U; /* seq ext */
    big_pdu[6] = 0x00U;
    big_pdu[7] = 0x01U; /* 1 IE */
    /* 1 unknown IE (id=999) of length 130 bytes (0x80, 0x82) */
    big_pdu[8]  = 0x03U;
    big_pdu[9]  = 0xe7U;
    big_pdu[10] = 0x00U;
    big_pdu[11] = 0x80U;
    big_pdu[12] = 0x82U; /* 130B */
    assert(s1ap_decode(big_pdu, 5U + 140U, &rec) == SIG_DEC_OK);
    assert(strcmp(rec.proc_name, "S1Setup") == 0);

    printf("[PASS] test_malformed_ie_truncation_and_aper_spoofing\n");
}

int main(void)
{
    test_s1ap_setup_and_initial_ue();
    test_ngap_setup_and_initial_ue();
    test_reroute_release_error_and_cause();
    test_malformed_ie_truncation_and_aper_spoofing();
    printf("All Batch 3 (s1ap_ngap_decoder) tests PASSED!\n");
    return 0;
}
