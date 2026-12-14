#include "s1ap_ngap_decoder.h"

#include <string.h>

#ifndef USE_ASN1C_BACKEND

#include <stdio.h>

/* S1AP ProtocolIE-IDs (3GPP TS 36.413) */
#define S1AP_IE_MME_UE_ID         0U
#define S1AP_IE_CAUSE             2U
#define S1AP_IE_ENB_UE_ID         8U
#define S1AP_IE_ERAB_LIST_BEARER  16U
#define S1AP_IE_ERAB_LIST_CTXT    24U
#define S1AP_IE_NAS_PDU           26U
#define S1AP_IE_UE_PAGING_ID      43U
#define S1AP_IE_GLOBAL_ENB_ID     59U
#define S1AP_IE_ENB_NAME          60U
#define S1AP_IE_SUPPORTED_TAS     64U
#define S1AP_IE_TAI               67U
#define S1AP_IE_GUMMEI_ID         75U
#define S1AP_IE_S_TMSI            96U
#define S1AP_IE_UE_S1AP_IDS       99U
#define S1AP_IE_EUTRAN_CGI        100U
#define S1AP_IE_SERVED_GUMMEIS    105U
#define S1AP_IE_MME_GROUP_ID      223U
#define S1AP_IE_ADDITIONAL_GUTI   224U
#define S1AP_IE_S1AP_MESSAGE      225U

/* NGAP ProtocolIE-IDs (3GPP TS 38.413) */
#define NGAP_IE_AMF_UE_ID         10U
#define NGAP_IE_CAUSE             15U
#define NGAP_IE_FIVEG_S_TMSI      26U
#define NGAP_IE_GLOBAL_RAN_ID     27U
#define NGAP_IE_GUAMI             28U
#define NGAP_IE_NAS_PDU           38U
#define NGAP_IE_RAN_NODE_NAME     82U
#define NGAP_IE_RAN_UE_ID         85U
#define NGAP_IE_SERVED_GUAMI_LIST 96U
#define NGAP_IE_SUPPORTED_TA_LIST 102U
#define NGAP_IE_UE_NGAP_IDS       114U
#define NGAP_IE_USER_LOC_INFO     121U

#define APER_MAX_IES              256U

/* Bit-level APER reader with strict bounds checking */
typedef struct {
    const uint8_t *buf;
    size_t         len_bytes;
    size_t         bit_pos;
} aper_bitbuf_t;

static void aper_init(aper_bitbuf_t *bb, const uint8_t *buf, size_t len)
{
    bb->buf = buf;
    bb->len_bytes = len;
    bb->bit_pos = 0;
}

static size_t aper_rem_bits(const aper_bitbuf_t *bb)
{
    size_t total = bb->len_bytes * 8U;
    return (bb->bit_pos <= total) ? (total - bb->bit_pos) : 0U;
}

static bool aper_read_bits(aper_bitbuf_t *bb, size_t nbits, uint64_t *out)
{
    if (nbits > 64U || nbits > aper_rem_bits(bb)) {
        return false;
    }
    uint64_t val = 0;
    for (size_t i = 0; i < nbits; i++) {
        size_t byte_idx = bb->bit_pos >> 3U;
        size_t bit_idx  = 7U - (bb->bit_pos & 7U);
        val = (val << 1U) | (uint64_t)((bb->buf[byte_idx] >> bit_idx) & 1U);
        bb->bit_pos++;
    }
    if (out) {
        *out = val;
    }
    return true;
}

static void aper_align_octet(aper_bitbuf_t *bb)
{
    size_t rem = bb->bit_pos & 7U;
    if (rem != 0U) {
        bb->bit_pos += (8U - rem);
    }
}

static bool aper_read_bytes(aper_bitbuf_t *bb, uint8_t *dst, size_t nbytes)
{
    aper_align_octet(bb);
    if (nbytes > bb->len_bytes || (bb->bit_pos >> 3U) > bb->len_bytes - nbytes) {
        return false;
    }
    if (dst && nbytes > 0U) {
        memcpy(dst, bb->buf + (bb->bit_pos >> 3U), nbytes);
    }
    bb->bit_pos += nbytes * 8U;
    return true;
}

/* APER unconstrained length determinant (ITU-T X.691 Section 11.9.3) */
static bool aper_read_length(aper_bitbuf_t *bb, size_t *out_len)
{
    aper_align_octet(bb);
    uint8_t b0 = 0;
    if (!aper_read_bytes(bb, &b0, 1U)) {
        return false;
    }
    if ((b0 & 0x80U) == 0U) {
        *out_len = (size_t)b0;
        return true;
    }
    if ((b0 & 0xc0U) == 0x80U) {
        uint8_t b1 = 0;
        if (!aper_read_bytes(bb, &b1, 1U)) {
            return false;
        }
        *out_len = (((size_t)(b0 & 0x3fU)) << 8U) | (size_t)b1;
        return true;
    }
    /* Fragmented length (>=16K) rejected in lightweight offline parser */
    return false;
}

/* APER constrained integer with length-in-octets prefix (e.g., UE-IDs) */
static bool aper_read_var_uint(aper_bitbuf_t *bb, size_t len_bits, size_t max_bytes, uint64_t *out)
{
    uint64_t len_minus_1 = 0;
    if (!aper_read_bits(bb, len_bits, &len_minus_1)) {
        return false;
    }
    size_t nbytes = (size_t)len_minus_1 + 1U;
    if (nbytes > max_bytes) {
        return false;
    }
    uint8_t raw[8] = {0};
    if (!aper_read_bytes(bb, raw, nbytes)) {
        return false;
    }
    uint64_t v = 0;
    for (size_t i = 0; i < nbytes; i++) {
        v = (v << 8U) | (uint64_t)raw[i];
    }
    *out = v;
    return true;
}

static bool decode_tbcd_plmn(const uint8_t tbcd[3], sig_record_t *rec)
{
    uint8_t mcc1 = (uint8_t)(tbcd[0] & 0x0fU);
    uint8_t mcc2 = (uint8_t)(tbcd[0] >> 4U);
    uint8_t mcc3 = (uint8_t)(tbcd[1] & 0x0fU);
    uint8_t mnc3 = (uint8_t)(tbcd[1] >> 4U);
    uint8_t mnc1 = (uint8_t)(tbcd[2] & 0x0fU);
    uint8_t mnc2 = (uint8_t)(tbcd[2] >> 4U);

    if (mcc1 > 9U || mcc2 > 9U || mcc3 > 9U || mnc1 > 9U || mnc2 > 9U ||
        (mnc3 > 9U && mnc3 != 0x0fU)) {
        return false;
    }

    rec->mcc = (uint16_t)(mcc1 * 100U + mcc2 * 10U + mcc3);
    if (mnc3 == 0x0fU) {
        rec->mnc = (uint16_t)(mnc1 * 10U + mnc2);
        rec->mnc_digits = 2U;
        snprintf(rec->plmn_str, sizeof(rec->plmn_str), "%03u-%02u",
                 (unsigned)(rec->mcc % 1000U), (unsigned)(rec->mnc % 100U));
    } else {
        rec->mnc = (uint16_t)(mnc1 * 100U + mnc2 * 10U + mnc3);
        rec->mnc_digits = 3U;
        snprintf(rec->plmn_str, sizeof(rec->plmn_str), "%03u-%03u",
                 (unsigned)(rec->mcc % 1000U), (unsigned)(rec->mnc % 1000U));
    }
    rec->has_plmn = true;
    return true;
}

static void fill_cause_name(sig_record_t *rec)
{
    const char *grp = "unknown";
    switch (rec->cause_group) {
    case SIG_CAUSE_RADIO_NETWORK:
        if (rec->proto == SIG_PROTO_S1AP) {
            if (rec->cause_value == 20U) {
                snprintf(rec->cause_name, sizeof(rec->cause_name), "user-inactivity");
                return;
            }
            if (rec->cause_value == 21U) {
                snprintf(rec->cause_name, sizeof(rec->cause_name), "radio-connection-with-ue-lost");
                return;
            }
        } else if (rec->proto == SIG_PROTO_NGAP) {
            if (rec->cause_value == 2U) {
                snprintf(rec->cause_name, sizeof(rec->cause_name), "user-inactivity");
                return;
            }
            if (rec->cause_value == 26U) {
                snprintf(rec->cause_name, sizeof(rec->cause_name), "radio-connection-with-ue-lost");
                return;
            }
        }
        grp = "radioNetwork";
        break;
    case SIG_CAUSE_TRANSPORT: grp = "transport"; break;
    case SIG_CAUSE_NAS:
        if (rec->cause_value == 0U) {
            snprintf(rec->cause_name, sizeof(rec->cause_name), "normal-release");
            return;
        }
        grp = "nas";
        break;
    case SIG_CAUSE_PROTOCOL: grp = "protocol"; break;
    case SIG_CAUSE_MISC:     grp = "misc"; break;
    default:                 break;
    }
    snprintf(rec->cause_name, sizeof(rec->cause_name), "%s(%u)", grp, (unsigned)rec->cause_value);
}

static bool decode_cause_ie(const uint8_t *val, size_t len, sig_record_t *rec)
{
    aper_bitbuf_t bb;
    aper_init(&bb, val, len);
    uint64_t ext = 0, grp = 0, code = 0;
    if (!aper_read_bits(&bb, 1U, &ext) || ext != 0U) {
        return false;
    }
    /* 5 root choices -> 3 bits */
    if (!aper_read_bits(&bb, 3U, &grp) || grp > 4U) {
        return false;
    }
    /* Extension bit of inner ENUMERATED */
    uint64_t inner_ext = 0;
    if (!aper_read_bits(&bb, 1U, &inner_ext)) {
        return false;
    }
    if (inner_ext != 0U) {
        /* ITU-T X.691 normally small non-negative whole number (1-bit flag + 6-bit value) */
        uint64_t ns_flag = 0;
        if (!aper_read_bits(&bb, 1U, &ns_flag) || ns_flag != 0U ||
            !aper_read_bits(&bb, 6U, &code)) {
            return false;
        }
    } else {
        size_t vbits = (grp == 0U) ? 6U : ((grp == 1U) ? 1U : ((grp == 2U) ? 2U : 3U));
        if (aper_rem_bits(&bb) < vbits || !aper_read_bits(&bb, vbits, &code)) {
            return false;
        }
    }
    rec->has_cause = true;
    rec->cause_group = (sig_cause_group_t)(grp + 1U);
    rec->cause_value = (uint16_t)code;
    fill_cause_name(rec);
    return true;
}

static bool decode_printable_name(const uint8_t *val, size_t len, char out[64])
{
    aper_bitbuf_t bb;
    aper_init(&bb, val, len);
    uint64_t ext = 0;
    if (!aper_read_bits(&bb, 1U, &ext)) {
        return false;
    }
    size_t slen = 0;
    if (!aper_read_length(&bb, &slen)) {
        return false;
    }
    aper_align_octet(&bb);
    size_t rem_bytes = bb.len_bytes - (bb.bit_pos >> 3U);
    if (slen > rem_bytes) {
        return false;
    }
    size_t copy_len = (slen < 63U) ? slen : 63U;
    uint8_t tmp[64] = {0};
    if (!aper_read_bytes(&bb, tmp, copy_len)) {
        return false;
    }
    memcpy(out, tmp, copy_len);
    out[copy_len] = '\0';
    return true;
}

/* 3GPP TS 36.413 Table 9.3.6 S1AP Elementary Procedure Codes (0..66) */
static const char *s1ap_proc_table_name(int32_t code, sig_pdu_type_t pdu_type)
{
    if (code == S1AP_PROC_UE_CONTEXT_RELEASE) {
        return (pdu_type == SIG_PDU_SUCCESSFUL_OUTCOME)
                   ? "UEContextReleaseComplete"
                   : "UEContextReleaseCommand";
    }
    switch (code) {
    case 0:  return "HandoverPreparation";
    case 1:  return "HandoverResourceAllocation";
    case 2:  return "HandoverNotification";
    case 3:  return "PathSwitchRequest";
    case 4:  return "HandoverCancel";
    case 5:  return "E-RABSetup";
    case 6:  return "E-RABModify";
    case 7:  return "E-RABRelease";
    case 8:  return "E-RABReleaseIndication";
    case 9:  return "InitialContextSetup";
    case 10: return "Paging";
    case 11: return "DownlinkNASTransport";
    case 12: return "InitialUEMessage";
    case 13: return "UplinkNASTransport";
    case 14: return "Reset";
    case 15: return "ErrorIndication";
    case 16: return "NASNonDeliveryIndication";
    case 17: return "S1Setup";
    case 18: return "UEContextReleaseRequest";
    case 19: return "DownlinkS1cdma2000tunnelling";
    case 20: return "UplinkS1cdma2000tunnelling";
    case 21: return "UEContextModification";
    case 22: return "UECapabilityInfoIndication";
    case 24: return "eNBStatusTransfer";
    case 25: return "MMEStatusTransfer";
    case 26: return "DeactivateTrace";
    case 27: return "TraceStart";
    case 28: return "TraceFailureIndication";
    case 29: return "ENBConfigurationUpdate";
    case 30: return "MMEConfigurationUpdate";
    case 31: return "LocationReportingControl";
    case 32: return "LocationReportingFailureIndication";
    case 33: return "LocationReport";
    case 34: return "OverloadStart";
    case 35: return "OverloadStop";
    case 36: return "WriteReplaceWarning";
    case 37: return "eNBDirectInformationTransfer";
    case 38: return "MMEDirectInformationTransfer";
    case 39: return "PrivateMessage";
    case 40: return "eNBConfigurationTransfer";
    case 41: return "MMEConfigurationTransfer";
    case 42: return "CellTrafficTrace";
    case 43: return "Kill";
    case 44: return "DownlinkUEAssociatedLPPaTransport";
    case 45: return "UplinkUEAssociatedLPPaTransport";
    case 46: return "DownlinkNonUEAssociatedLPPaTransport";
    case 47: return "UplinkNonUEAssociatedLPPaTransport";
    case 48: return "UERadioCapabilityMatch";
    case 49: return "PWSRestartIndication";
    case 50: return "E-RABModificationIndication";
    case 51: return "PWSFailureIndication";
    case 52: return "RerouteNASRequest";
    case 53: return "UEContextModificationIndication";
    case 54: return "ConnectionEstablishmentIndication";
    case 55: return "UEContextSuspend";
    case 56: return "UEContextResume";
    case 57: return "NASDeliveryIndication";
    case 58: return "RetrieveUEInformation";
    case 59: return "UEInformationTransfer";
    case 60: return "eNBCPRelocationIndication";
    case 61: return "MMECPRelocationIndication";
    case 62: return "SecondaryRATDataUsageReport";
    case 63: return "UERadioCapabilityIDMapping";
    case 64: return "HandoverSuccess";
    case 65: return "ENBEarlyStatusTransfer";
    case 66: return "MMEEarlyStatusTransfer";
    default: return NULL;
    }
}

static bool s1ap_proc_has_topo_ies(int32_t code)
{
    switch (code) {
    case 3:  /* PathSwitchRequest */
    case 5:  /* E-RABSetup */
    case 9:  /* InitialContextSetup */
    case 10: /* Paging */
    case 11: /* DownlinkNASTransport */
    case 12: /* InitialUEMessage */
    case 13: /* UplinkNASTransport */
    case 15: /* ErrorIndication */
    case 17: /* S1Setup */
    case 18: /* UEContextReleaseRequest */
    case 23: /* UEContextRelease */
    case 52: /* RerouteNASRequest */
        return true;
    default:
        return false;
    }
}

static bool classify_s1ap_proc(sig_record_t *rec)
{
    const char *name = s1ap_proc_table_name(rec->procedure_code, rec->pdu_type);
    if (name) {
        snprintf(rec->proc_name, sizeof(rec->proc_name), "%s", name);
        if (rec->procedure_code == 5) {
            return (rec->pdu_type == SIG_PDU_INITIATING_MSG);
        }
        return s1ap_proc_has_topo_ies(rec->procedure_code);
    }
    snprintf(rec->proc_name, sizeof(rec->proc_name), "Unknown");
    return false;
}

static bool classify_ngap_proc(sig_record_t *rec)
{
    switch (rec->procedure_code) {
    case NGAP_PROC_NG_SETUP:
        snprintf(rec->proc_name, sizeof(rec->proc_name), "NGSetup");
        return true;
    case NGAP_PROC_INITIAL_UE_MSG:
        snprintf(rec->proc_name, sizeof(rec->proc_name), "InitialUEMessage");
        return true;
    case NGAP_PROC_REROUTE_NAS_REQ:
        snprintf(rec->proc_name, sizeof(rec->proc_name), "RerouteNASRequest");
        return true;
    case NGAP_PROC_UE_CONTEXT_RELEASE:
        snprintf(rec->proc_name, sizeof(rec->proc_name),
                 rec->pdu_type == SIG_PDU_SUCCESSFUL_OUTCOME
                     ? "UEContextReleaseComplete"
                     : "UEContextReleaseCommand");
        return true;
    case NGAP_PROC_ERROR_INDICATION:
        snprintf(rec->proc_name, sizeof(rec->proc_name), "ErrorIndication");
        return true;
    case 4: /* DownlinkNASTransport */
        snprintf(rec->proc_name, sizeof(rec->proc_name), "DownlinkNASTransport");
        return true;
    case 46: /* UplinkNASTransport */
        snprintf(rec->proc_name, sizeof(rec->proc_name), "UplinkNASTransport");
        return true;
    default:
        snprintf(rec->proc_name, sizeof(rec->proc_name), "NGAP_Proc_%d", rec->procedure_code);
        return false;
    }
}

static sig_nas_sec_t classify_nas_sht(uint8_t sht)
{
    if (sht == 0x00U) {
        return SIG_NAS_SEC_PLAIN;
    }
    if (sht == 0x01U || sht == 0x03U) {
        return SIG_NAS_SEC_INT_ONLY;
    }
    if (sht == 0x02U || sht == 0x04U) {
        return SIG_NAS_SEC_INT_AND_CIPHER;
    }
    return SIG_NAS_SEC_UNKNOWN;
}

static void decode_nas_eps_pdu(const uint8_t *val, size_t len, sig_record_t *rec)
{
    aper_bitbuf_t bb;
    aper_init(&bb, val, len);

    size_t nas_len = 0;
    if (!aper_read_length(&bb, &nas_len)) {
        return;
    }
    aper_align_octet(&bb);
    size_t off = bb.bit_pos >> 3U;
    if (nas_len == 0U || nas_len > len - off) {
        return;
    }

    const uint8_t *nas = val + off;
    uint8_t sht = (uint8_t)((nas[0] >> 4U) & 0x0fU);
    uint8_t pd  = (uint8_t)(nas[0] & 0x0fU);
    rec->nas_sec_type = classify_nas_sht(sht);
    if (pd != 0x07U) { /* 0x07 = EPS Mobility Management (EMM) */
        rec->nas_msg_type = SIG_NAS_OTHER;
        return;
    }

    /* 3GPP TS 24.301: Security Header Type 0x0c = Service Request */
    if (sht == 0x0cU) {
        rec->nas_msg_type = SIG_NAS_SERVICE_REQ;
        return;
    }

    uint8_t mt = 0;
    size_t cause_off = 0;
    if (sht == 0x00U && nas_len >= 2U) {
        mt = nas[1];
        cause_off = 2U;
    } else if ((sht == 0x01U || sht == 0x03U) && nas_len >= 8U &&
               (nas[6] & 0x0fU) == 0x07U) {
        /* Integrity-protected (unciphered): 1B hdr + 4B MAC + 1B SN + plain NAS */
        mt = nas[7];
        cause_off = 8U;
    } else {
        rec->nas_msg_type = SIG_NAS_OTHER;
        return;
    }

    if (mt == 0x41U) {
        rec->nas_msg_type = SIG_NAS_ATTACH_REQ;
    } else if (mt == 0x42U) {
        rec->nas_msg_type = SIG_NAS_ATTACH_ACC;
    } else if (mt == 0x44U) {
        rec->nas_msg_type = SIG_NAS_ATTACH_REJ;
        if (cause_off < nas_len) {
            rec->has_nas_cause = true;
            rec->nas_cause = nas[cause_off];
        }
    } else if (mt == 0x48U) {
        rec->nas_msg_type = SIG_NAS_TAU_REQ;
    } else if (mt == 0x49U) {
        rec->nas_msg_type = SIG_NAS_TAU_ACC;
    } else if (mt == 0x4bU) {
        rec->nas_msg_type = SIG_NAS_TAU_REJ;
        if (cause_off < nas_len) {
            rec->has_nas_cause = true;
            rec->nas_cause = nas[cause_off];
        }
    } else if (mt == 0x4cU) {
        rec->nas_msg_type = SIG_NAS_SERVICE_REQ;
    } else if (mt == 0x4eU) {
        rec->nas_msg_type = SIG_NAS_SERVICE_REJ;
        if (cause_off < nas_len) {
            rec->has_nas_cause = true;
            rec->nas_cause = nas[cause_off];
        }
    } else {
        rec->nas_msg_type = SIG_NAS_OTHER;
    }
}

static void decode_nas_5gs_pdu(const uint8_t *val, size_t len, sig_record_t *rec)
{
    aper_bitbuf_t bb;
    aper_init(&bb, val, len);

    size_t nas_len = 0;
    if (!aper_read_length(&bb, &nas_len)) {
        return;
    }
    aper_align_octet(&bb);
    size_t off = bb.bit_pos >> 3U;
    if (nas_len < 2U || nas_len > len - off) {
        return;
    }

    /* 3GPP TS 24.501: Byte 0 = Extended PD (0x7e = 5GMM), Byte 1 low nibble = SHT */
    const uint8_t *nas = val + off;
    rec->nas_msg_type = SIG_NAS_OTHER;
    if (nas[0] != 0x7eU) {
        rec->nas_sec_type = SIG_NAS_SEC_UNKNOWN;
        return;
    }
    uint8_t sht = (uint8_t)(nas[1] & 0x0fU);
    rec->nas_sec_type = classify_nas_sht(sht);

    uint8_t mt = 0;
    size_t cause_off = 0;
    if (sht == 0x00U && nas_len >= 3U) {
        mt = nas[2];
        cause_off = 3U;
    } else if ((sht == 0x01U || sht == 0x03U) && nas_len >= 10U && nas[7] == 0x7eU) {
        mt = nas[9];
        cause_off = 10U;
    } else {
        return;
    }

    if (mt == 0x41U) {
        rec->nas_msg_type = SIG_NAS_5G_REG_REQ;
    } else if (mt == 0x42U) {
        rec->nas_msg_type = SIG_NAS_5G_REG_ACC;
    } else if (mt == 0x44U) {
        rec->nas_msg_type = SIG_NAS_5G_REG_REJ;
        if (cause_off < nas_len) {
            rec->has_nas_cause = true;
            rec->nas_cause = nas[cause_off];
        }
    } else if (mt == 0x4cU) {
        rec->nas_msg_type = SIG_NAS_5G_SVC_REQ;
    } else if (mt == 0x4eU) {
        rec->nas_msg_type = SIG_NAS_5G_SVC_ACC;
    } else if (mt == 0x4dU) {
        rec->nas_msg_type = SIG_NAS_5G_SVC_REJ;
        if (cause_off < nas_len) {
            rec->has_nas_cause = true;
            rec->nas_cause = nas[cause_off];
        }
    }
}

static void decode_s1ap_erab_setup_list(const uint8_t *val, size_t len,
                                        bool is_ctxt_req, sig_record_t *rec)
{
    aper_bitbuf_t bb;
    aper_init(&bb, val, len);

    uint64_t cnt_m1 = 0, item_ie_id = 0, item_crit = 0;
    size_t item_len = 0;
    if (!aper_read_bits(&bb, 8U, &cnt_m1) ||
        !aper_read_bits(&bb, 16U, &item_ie_id) ||
        !aper_read_bits(&bb, 2U, &item_crit) ||
        !aper_read_length(&bb, &item_len)) {
        return;
    }
    aper_align_octet(&bb);
    size_t off = bb.bit_pos >> 3U;
    if (item_len < 10U || item_len > len - off) {
        return;
    }

    aper_bitbuf_t ib;
    aper_init(&ib, val + off, item_len);

    uint64_t item_ext = 0, item_opt = 0, erab_ext = 0, erab_id = 0;
    uint64_t qos_ext = 0, qos_opt = 0, qci = 0;
    uint64_t arp_ext = 0, arp_opt = 0, arp_prio = 0, arp_cap = 0, arp_vul = 0;
    size_t opt_bits = is_ctxt_req ? 2U : 1U;
    if (!aper_read_bits(&ib, 1U, &item_ext) ||
        !aper_read_bits(&ib, opt_bits, &item_opt) ||
        !aper_read_bits(&ib, 1U, &erab_ext) ||
        !aper_read_bits(&ib, 4U, &erab_id) ||
        !aper_read_bits(&ib, 1U, &qos_ext) ||
        !aper_read_bits(&ib, 1U, &qos_opt)) {
        return;
    }
    aper_align_octet(&ib); /* QCI ::= INTEGER (0..255) is octet-aligned */
    if (!aper_read_bits(&ib, 8U, &qci) ||
        !aper_read_bits(&ib, 1U, &arp_ext) ||
        !aper_read_bits(&ib, 1U, &arp_opt) ||
        !aper_read_bits(&ib, 4U, &arp_prio) ||
        !aper_read_bits(&ib, 1U, &arp_cap) ||
        !aper_read_bits(&ib, 1U, &arp_vul)) {
        return;
    }

    if (qos_opt != 0U) {
        /* Skip GBR-QosInformation: ext(1b)+opt(1b) + 4 x BitRate(0..10^10, 3b len + bytes) */
        uint64_t g_ext = 0, g_opt = 0;
        if (!aper_read_bits(&ib, 1U, &g_ext) || !aper_read_bits(&ib, 1U, &g_opt)) {
            return;
        }
        for (int k = 0; k < 4; k++) {
            uint64_t br_val = 0;
            if (!aper_read_var_uint(&ib, 3U, 5U, &br_val)) {
                return;
            }
        }
    }

    /* TransportLayerAddress: BIT STRING (SIZE(1..160, ...)) -> 32-bit IPv4 has ext=0, len-1=31 */
    uint64_t tla_ext = 0, tla_bits_m1 = 0;
    uint8_t ip_bytes[4] = {0}, teid_bytes[4] = {0};
    if (!aper_read_bits(&ib, 1U, &tla_ext) || tla_ext != 0U ||
        !aper_read_bits(&ib, 8U, &tla_bits_m1) || tla_bits_m1 != 31U) {
        return;
    }
    if (!aper_read_bytes(&ib, ip_bytes, 4U) || !aper_read_bytes(&ib, teid_bytes, 4U)) {
        return;
    }

    uint32_t ip_net = 0;
    memcpy(&ip_net, ip_bytes, 4U);
    rec->has_sgw_ip = true;
    rec->sgw_ip = ip_net;
    rec->gtp_teid = ((uint32_t)teid_bytes[0] << 24U) |
                    ((uint32_t)teid_bytes[1] << 16U) |
                    ((uint32_t)teid_bytes[2] << 8U) |
                    (uint32_t)teid_bytes[3];
}

static sig_dec_err_t decode_aper_pdu_depth(sig_proto_t proto,
                                           const uint8_t *payload,
                                           size_t payload_len,
                                           sig_record_t *out_rec,
                                           unsigned depth);

static bool decode_s1ap_ie(uint16_t ie_id, const uint8_t *val, size_t len,
                           sig_record_t *rec, unsigned depth)
{
    aper_bitbuf_t bb;
    aper_init(&bb, val, len);

    switch (ie_id) {
    case S1AP_IE_MME_UE_ID: {
        uint64_t id = 0;
        if (!aper_read_var_uint(&bb, 2U, 4U, &id)) {
            return false;
        }
        rec->has_cn_ue_id = true;
        rec->cn_ue_id = id;
        return true;
    }
    case S1AP_IE_ENB_UE_ID: {
        uint64_t id = 0;
        if (!aper_read_var_uint(&bb, 2U, 3U, &id)) {
            return false;
        }
        rec->has_ran_ue_id = true;
        rec->ran_ue_id = id;
        return true;
    }
    case S1AP_IE_UE_S1AP_IDS: {
        uint64_t ext = 0, choice = 0;
        if (!aper_read_bits(&bb, 1U, &ext) || !aper_read_bits(&bb, 1U, &choice)) {
            return false;
        }
        if (choice == 0U) { /* uE-S1AP-ID-pair */
            uint64_t pair_ext = 0, pair_opt = 0, mme_id = 0, enb_id = 0;
            if (!aper_read_bits(&bb, 1U, &pair_ext) || !aper_read_bits(&bb, 1U, &pair_opt) ||
                !aper_read_var_uint(&bb, 2U, 4U, &mme_id) ||
                !aper_read_var_uint(&bb, 2U, 3U, &enb_id)) {
                return false;
            }
            rec->has_cn_ue_id = true;
            rec->cn_ue_id = mme_id;
            rec->has_ran_ue_id = true;
            rec->ran_ue_id = enb_id;
            return true;
        }
        uint64_t mme_id = 0;
        if (!aper_read_var_uint(&bb, 2U, 4U, &mme_id)) {
            return false;
        }
        rec->has_cn_ue_id = true;
        rec->cn_ue_id = mme_id;
        return true;
    }
    case S1AP_IE_CAUSE:
        return decode_cause_ie(val, len, rec);
    case S1AP_IE_ERAB_LIST_CTXT:
        if (rec->procedure_code == 9 && rec->pdu_type == SIG_PDU_INITIATING_MSG) {
            decode_s1ap_erab_setup_list(val, len, true, rec);
        }
        return true;
    case S1AP_IE_ERAB_LIST_BEARER:
        if (rec->procedure_code == 5 && rec->pdu_type == SIG_PDU_INITIATING_MSG) {
            decode_s1ap_erab_setup_list(val, len, false, rec);
        }
        return true;
    case S1AP_IE_NAS_PDU:
        if (rec->procedure_code == 11 || rec->procedure_code == 12 ||
            rec->procedure_code == 13) {
            decode_nas_eps_pdu(val, len, rec);
        } else if (rec->procedure_code == S1AP_PROC_REROUTE_NAS_REQ && !rec->has_embedded_init_ue) {
            decode_nas_eps_pdu(val, len, rec);
            rec->has_embedded_init_ue = true;
        }
        return true;
    case S1AP_IE_MME_GROUP_ID: {
        if (len == 2U && rec->mme_source_prio < 3U) {
            rec->has_mme_group_id = true;
            rec->mme_group_id = (uint16_t)(((uint16_t)val[0] << 8U) | (uint16_t)val[1]);
            rec->mme_source_prio = 3U;
        }
        return true;
    }
    case S1AP_IE_ADDITIONAL_GUTI: {
        uint64_t ext = 0, opt = 0, g_ext = 0, g_opt = 0;
        uint8_t plmn[3] = {0}, grp[2] = {0}, mmec = 0;
        if (aper_read_bits(&bb, 1U, &ext) && aper_read_bits(&bb, 1U, &opt) &&
            aper_read_bits(&bb, 1U, &g_ext) && aper_read_bits(&bb, 1U, &g_opt) &&
            aper_read_bytes(&bb, plmn, 3U) && aper_read_bytes(&bb, grp, 2U) &&
            aper_read_bytes(&bb, &mmec, 1U)) {
            if (!rec->has_plmn) {
                (void)decode_tbcd_plmn(plmn, rec);
            }
            if (rec->mme_source_prio < 3U) {
                rec->has_mme_group_id = true;
                rec->mme_group_id = (uint16_t)(((uint16_t)grp[0] << 8U) | (uint16_t)grp[1]);
                rec->has_mme_code = true;
                rec->mme_code = mmec;
                rec->mme_source_prio = 3U;
            }
        }
        return true;
    }
    case S1AP_IE_S1AP_MESSAGE: {
        if (rec->procedure_code == S1AP_PROC_REROUTE_NAS_REQ && depth == 0U) {
            size_t inner_len = 0;
            if (aper_read_length(&bb, &inner_len)) {
                aper_align_octet(&bb);
                size_t off = bb.bit_pos >> 3U;
                if (inner_len > 0U && inner_len <= len - off) {
                    sig_record_t inner;
                    if (decode_aper_pdu_depth(SIG_PROTO_S1AP, val + off, inner_len,
                                              &inner, depth + 1U) == SIG_DEC_OK &&
                        inner.procedure_code == S1AP_PROC_INITIAL_UE_MSG) {
                        rec->has_embedded_init_ue = true;
                        rec->nas_msg_type = inner.nas_msg_type;
                        rec->nas_sec_type = inner.nas_sec_type;
                        if (!rec->has_plmn && inner.has_plmn) {
                            rec->has_plmn = true;
                            rec->mcc = inner.mcc;
                            rec->mnc = inner.mnc;
                            rec->mnc_digits = inner.mnc_digits;
                            memcpy(rec->plmn_str, inner.plmn_str, sizeof(rec->plmn_str));
                        }
                        if (!rec->has_tac && inner.has_tac) {
                            rec->has_tac = true;
                            rec->tac = inner.tac;
                        }
                        if (!rec->has_cell_id && inner.has_cell_id) {
                            rec->has_cell_id = true;
                            rec->cell_id = inner.cell_id;
                        }
                        if (!rec->has_mme_group_id && inner.has_mme_group_id) {
                            rec->has_mme_group_id = true;
                            rec->mme_group_id = inner.mme_group_id;
                            if (rec->mme_source_prio < inner.mme_source_prio) {
                                rec->mme_source_prio = inner.mme_source_prio;
                            }
                        }
                        if (!rec->has_mme_code && inner.has_mme_code) {
                            rec->has_mme_code = true;
                            rec->mme_code = inner.mme_code;
                            if (rec->mme_source_prio < inner.mme_source_prio) {
                                rec->mme_source_prio = inner.mme_source_prio;
                            }
                        }
                    }
                }
            }
        }
        return true;
    }
    case S1AP_IE_GLOBAL_ENB_ID: {
        uint64_t ext = 0, opt = 0, enb_ext = 0, enb_choice = 0, enb_id = 0;
        uint8_t plmn[3] = {0};
        if (!aper_read_bits(&bb, 1U, &ext) || !aper_read_bits(&bb, 1U, &opt) ||
            !aper_read_bytes(&bb, plmn, 3U) || !decode_tbcd_plmn(plmn, rec)) {
            return false;
        }
        if (!aper_read_bits(&bb, 1U, &enb_ext)) {
            return false;
        }
        if (enb_ext != 0U) {
            /* Extended ENB-ID choices (short/long-MacroENB-ID): safely skip */
            return true;
        }
        if (!aper_read_bits(&bb, 1U, &enb_choice)) {
            return false;
        }
        size_t id_bits = (enb_choice == 0U) ? 20U : 28U;
        aper_align_octet(&bb);
        if (!aper_read_bits(&bb, id_bits, &enb_id)) {
            return false;
        }
        rec->has_ran_node_id = true;
        rec->ran_node_id = (uint32_t)enb_id;
        return true;
    }
    case S1AP_IE_ENB_NAME:
        return decode_printable_name(val, len, rec->ran_node_name);
    case S1AP_IE_TAI: {
        uint64_t ext = 0, opt = 0;
        uint8_t plmn[3] = {0}, tac[2] = {0};
        if (!aper_read_bits(&bb, 1U, &ext) || !aper_read_bits(&bb, 1U, &opt) ||
            !aper_read_bytes(&bb, plmn, 3U) || !decode_tbcd_plmn(plmn, rec) ||
            !aper_read_bytes(&bb, tac, 2U)) {
            return false;
        }
        rec->has_tac = true;
        rec->tac = ((uint32_t)tac[0] << 8U) | (uint32_t)tac[1];
        return true;
    }
    case S1AP_IE_EUTRAN_CGI: {
        uint64_t ext = 0, opt = 0, cid = 0;
        uint8_t plmn[3] = {0};
        if (!aper_read_bits(&bb, 1U, &ext) || !aper_read_bits(&bb, 1U, &opt) ||
            !aper_read_bytes(&bb, plmn, 3U) || !decode_tbcd_plmn(plmn, rec)) {
            return false;
        }
        aper_align_octet(&bb);
        if (!aper_read_bits(&bb, 28U, &cid)) {
            return false;
        }
        rec->has_cell_id = true;
        rec->cell_id = cid;
        return true;
    }
    case S1AP_IE_SUPPORTED_TAS: {
        uint64_t count_minus_1 = 0, ext = 0, opt = 0, plmn_cnt = 0;
        uint8_t tac[2] = {0}, plmn[3] = {0};
        if (!aper_read_bits(&bb, 8U, &count_minus_1) ||
            !aper_read_bits(&bb, 1U, &ext) || !aper_read_bits(&bb, 1U, &opt) ||
            !aper_read_bytes(&bb, tac, 2U) ||
            !aper_read_bits(&bb, 3U, &plmn_cnt) ||
            !aper_read_bytes(&bb, plmn, 3U) || !decode_tbcd_plmn(plmn, rec)) {
            return false;
        }
        rec->has_tac = true;
        rec->tac = ((uint32_t)tac[0] << 8U) | (uint32_t)tac[1];
        return true;
    }
    case S1AP_IE_SERVED_GUMMEIS: {
        uint64_t item_cnt_m1 = 0, ext = 0, opt = 0, plmn_cnt_m1 = 0, grp_cnt_m1 = 0, mmec_cnt_m1 = 0;
        uint8_t plmn[3] = {0}, grp[2] = {0}, mmec = 0;
        if (!aper_read_bits(&bb, 3U, &item_cnt_m1) ||
            !aper_read_bits(&bb, 1U, &ext) || !aper_read_bits(&bb, 1U, &opt) ||
            !aper_read_bits(&bb, 5U, &plmn_cnt_m1)) {
            return false;
        }
        for (uint64_t i = 0; i <= plmn_cnt_m1; i++) {
            if (!aper_read_bytes(&bb, plmn, 3U)) {
                return false;
            }
            if (i == 0U && !rec->has_plmn) {
                (void)decode_tbcd_plmn(plmn, rec);
            }
        }
        if (!aper_read_bits(&bb, 16U, &grp_cnt_m1) || grp_cnt_m1 > 64U) {
            return false;
        }
        for (uint64_t i = 0; i <= grp_cnt_m1; i++) {
            uint8_t tmp[2] = {0};
            if (!aper_read_bytes(&bb, tmp, 2U)) {
                return false;
            }
            if (i == 0U) {
                grp[0] = tmp[0];
                grp[1] = tmp[1];
            }
        }
        if (!aper_read_bits(&bb, 8U, &mmec_cnt_m1) || !aper_read_bytes(&bb, &mmec, 1U)) {
            return false;
        }
        rec->has_mme_group_id = true;
        rec->mme_group_id = (uint16_t)(((uint16_t)grp[0] << 8U) | (uint16_t)grp[1]);
        rec->has_mme_code = true;
        rec->mme_code = mmec;
        rec->mme_source_prio = 4U;
        return true;
    }
    case S1AP_IE_GUMMEI_ID: {
        uint64_t ext = 0, opt = 0;
        uint8_t plmn[3] = {0}, grp[2] = {0}, mmec = 0;
        if (!aper_read_bits(&bb, 1U, &ext) || !aper_read_bits(&bb, 1U, &opt) ||
            !aper_read_bytes(&bb, plmn, 3U) || !aper_read_bytes(&bb, grp, 2U) ||
            !aper_read_bytes(&bb, &mmec, 1U)) {
            return false;
        }
        if (!rec->has_plmn) {
            (void)decode_tbcd_plmn(plmn, rec);
        }
        if (rec->mme_source_prio < 2U) {
            rec->has_mme_group_id = true;
            rec->mme_group_id = (uint16_t)(((uint16_t)grp[0] << 8U) | (uint16_t)grp[1]);
            rec->has_mme_code = true;
            rec->mme_code = mmec;
            rec->mme_source_prio = 2U;
        }
        return true;
    }
    case S1AP_IE_S_TMSI: {
        uint64_t ext = 0, opt = 0, mmec_val = 0;
        uint8_t mtmsi[4] = {0};
        /* ITU-T X.691 Section 16.5: OCTET STRING (SIZE(1)) is NOT octet-aligned */
        if (!aper_read_bits(&bb, 1U, &ext) || !aper_read_bits(&bb, 1U, &opt) ||
            !aper_read_bits(&bb, 8U, &mmec_val) || !aper_read_bytes(&bb, mtmsi, 4U)) {
            return false;
        }
        if (rec->mme_source_prio < 1U) {
            rec->has_mme_code = true;
            rec->mme_code = (uint8_t)mmec_val;
            rec->mme_source_prio = 1U;
        }
        return true;
    }
    case S1AP_IE_UE_PAGING_ID: {
        uint64_t c_ext = 0, choice = 0, s_ext = 0, s_opt = 0, mmec_val = 0;
        uint8_t mtmsi[4] = {0};
        if (!aper_read_bits(&bb, 1U, &c_ext) || !aper_read_bits(&bb, 1U, &choice)) {
            return false;
        }
        if (choice != 0U) { /* 0 = s-TMSI, 1 = iMSI */
            return true;
        }
        if (!aper_read_bits(&bb, 1U, &s_ext) || !aper_read_bits(&bb, 1U, &s_opt) ||
            !aper_read_bits(&bb, 8U, &mmec_val) || !aper_read_bytes(&bb, mtmsi, 4U)) {
            return false;
        }
        if (rec->mme_source_prio < 1U) {
            rec->has_mme_code = true;
            rec->mme_code = (uint8_t)mmec_val;
            rec->mme_source_prio = 1U;
        }
        return true;
    }
    default:
        return true;
    }
}

static bool decode_ngap_ie(uint16_t ie_id, const uint8_t *val, size_t len, sig_record_t *rec)
{
    aper_bitbuf_t bb;
    aper_init(&bb, val, len);

    switch (ie_id) {
    case NGAP_IE_AMF_UE_ID: {
        uint64_t id = 0;
        if (!aper_read_var_uint(&bb, 3U, 5U, &id)) {
            return false;
        }
        rec->has_cn_ue_id = true;
        rec->cn_ue_id = id;
        return true;
    }
    case NGAP_IE_RAN_UE_ID: {
        uint64_t id = 0;
        if (!aper_read_var_uint(&bb, 2U, 4U, &id)) {
            return false;
        }
        rec->has_ran_ue_id = true;
        rec->ran_ue_id = id;
        return true;
    }
    case NGAP_IE_UE_NGAP_IDS: {
        uint64_t ext = 0, choice = 0;
        if (!aper_read_bits(&bb, 1U, &ext) || !aper_read_bits(&bb, 1U, &choice)) {
            return false;
        }
        if (choice == 0U) { /* uE-NGAP-ID-pair */
            uint64_t p_ext = 0, p_opt = 0, amf_id = 0, ran_id = 0;
            if (!aper_read_bits(&bb, 1U, &p_ext) || !aper_read_bits(&bb, 1U, &p_opt) ||
                !aper_read_var_uint(&bb, 3U, 5U, &amf_id) ||
                !aper_read_var_uint(&bb, 2U, 4U, &ran_id)) {
                return false;
            }
            rec->has_cn_ue_id = true;
            rec->cn_ue_id = amf_id;
            rec->has_ran_ue_id = true;
            rec->ran_ue_id = ran_id;
            return true;
        }
        uint64_t amf_id = 0;
        if (!aper_read_var_uint(&bb, 3U, 5U, &amf_id)) {
            return false;
        }
        rec->has_cn_ue_id = true;
        rec->cn_ue_id = amf_id;
        return true;
    }
    case NGAP_IE_CAUSE:
        return decode_cause_ie(val, len, rec);
    case NGAP_IE_NAS_PDU:
        if (rec->procedure_code == NGAP_PROC_INITIAL_UE_MSG ||
            rec->procedure_code == 4 || rec->procedure_code == 46) {
            decode_nas_5gs_pdu(val, len, rec);
        }
        return true;
    case NGAP_IE_GLOBAL_RAN_ID: {
        uint64_t ext = 0, choice = 0, g_ext = 0, g_opt = 0, id_ext = 0, id_len_off = 0, gnb_id = 0;
        uint8_t plmn[3] = {0};
        if (!aper_read_bits(&bb, 1U, &ext) || !aper_read_bits(&bb, 2U, &choice)) {
            return false;
        }
        if (choice != 0U) { /* globalGNB-ID = 0 */
            return true;
        }
        if (!aper_read_bits(&bb, 1U, &g_ext) || !aper_read_bits(&bb, 1U, &g_opt) ||
            !aper_read_bytes(&bb, plmn, 3U) || !decode_tbcd_plmn(plmn, rec)) {
            return false;
        }
        /* gNB-ID BIT STRING (SIZE(22..32)): 1 choice ext + 4-bit (len - 22) */
        if (!aper_read_bits(&bb, 1U, &id_ext) || !aper_read_bits(&bb, 4U, &id_len_off) ||
            id_len_off > 10U) {
            return false;
        }
        aper_align_octet(&bb);
        if (!aper_read_bits(&bb, (size_t)(22U + id_len_off), &gnb_id)) {
            return false;
        }
        rec->has_ran_node_id = true;
        rec->ran_node_id = (uint32_t)gnb_id;
        return true;
    }
    case NGAP_IE_RAN_NODE_NAME:
        return decode_printable_name(val, len, rec->ran_node_name);
    case NGAP_IE_SUPPORTED_TA_LIST: {
        uint64_t count_minus_1 = 0, ext = 0, opt = 0, b_cnt = 0, b_ext = 0, b_opt = 0;
        uint8_t tac[3] = {0}, plmn[3] = {0};
        if (!aper_read_bits(&bb, 8U, &count_minus_1) ||
            !aper_read_bits(&bb, 1U, &ext) || !aper_read_bits(&bb, 1U, &opt) ||
            !aper_read_bytes(&bb, tac, 3U) ||
            !aper_read_bits(&bb, 4U, &b_cnt) ||
            !aper_read_bits(&bb, 1U, &b_ext) || !aper_read_bits(&bb, 1U, &b_opt) ||
            !aper_read_bytes(&bb, plmn, 3U) || !decode_tbcd_plmn(plmn, rec)) {
            return false;
        }
        rec->has_tac = true;
        rec->tac = ((uint32_t)tac[0] << 16U) | ((uint32_t)tac[1] << 8U) | (uint32_t)tac[2];
        return true;
    }
    case NGAP_IE_USER_LOC_INFO: {
        uint64_t ext = 0, choice = 0, nr_ext = 0, nr_opt = 0;
        uint64_t cgi_ext = 0, cgi_opt = 0, cid = 0, tai_ext = 0, tai_opt = 0;
        uint8_t plmn[3] = {0}, tac[3] = {0};
        if (!aper_read_bits(&bb, 1U, &ext) || !aper_read_bits(&bb, 2U, &choice)) {
            return false;
        }
        if (choice != 1U) { /* userLocationInformationNR = 1 */
            return true;
        }
        if (!aper_read_bits(&bb, 1U, &nr_ext) || !aper_read_bits(&bb, 2U, &nr_opt) ||
            !aper_read_bits(&bb, 1U, &cgi_ext) || !aper_read_bits(&bb, 1U, &cgi_opt) ||
            !aper_read_bytes(&bb, plmn, 3U) || !decode_tbcd_plmn(plmn, rec)) {
            return false;
        }
        aper_align_octet(&bb);
        if (!aper_read_bits(&bb, 36U, &cid)) {
            return false;
        }
        rec->has_cell_id = true;
        rec->cell_id = cid;

        if (!aper_read_bits(&bb, 1U, &tai_ext) || !aper_read_bits(&bb, 1U, &tai_opt) ||
            !aper_read_bytes(&bb, plmn, 3U) || !aper_read_bytes(&bb, tac, 3U)) {
            return false;
        }
        rec->has_tac = true;
        rec->tac = ((uint32_t)tac[0] << 16U) | ((uint32_t)tac[1] << 8U) | (uint32_t)tac[2];
        return true;
    }
    case NGAP_IE_SERVED_GUAMI_LIST: {
        uint64_t cnt_m1 = 0, item_ext = 0, item_opt = 0;
        uint64_t g_ext = 0, g_opt = 0, reg_id = 0, set_id = 0, ptr = 0;
        uint8_t plmn[3] = {0};
        if (!aper_read_bits(&bb, 8U, &cnt_m1) ||
            !aper_read_bits(&bb, 1U, &item_ext) || !aper_read_bits(&bb, 2U, &item_opt) ||
            !aper_read_bits(&bb, 1U, &g_ext) || !aper_read_bits(&bb, 1U, &g_opt) ||
            !aper_read_bytes(&bb, plmn, 3U) ||
            !aper_read_bits(&bb, 8U, &reg_id) ||
            !aper_read_bits(&bb, 10U, &set_id) ||
            !aper_read_bits(&bb, 6U, &ptr)) {
            return false;
        }
        if (!rec->has_plmn) {
            (void)decode_tbcd_plmn(plmn, rec);
        }
        rec->has_mme_group_id = true;
        rec->mme_group_id = (uint16_t)set_id;
        rec->has_mme_code = true;
        rec->mme_code = (uint8_t)ptr;
        rec->mme_source_prio = 4U;
        return true;
    }
    case NGAP_IE_GUAMI: {
        uint64_t g_ext = 0, g_opt = 0, reg_id = 0, set_id = 0, ptr = 0;
        uint8_t plmn[3] = {0};
        if (!aper_read_bits(&bb, 1U, &g_ext) || !aper_read_bits(&bb, 1U, &g_opt) ||
            !aper_read_bytes(&bb, plmn, 3U) ||
            !aper_read_bits(&bb, 8U, &reg_id) ||
            !aper_read_bits(&bb, 10U, &set_id) ||
            !aper_read_bits(&bb, 6U, &ptr)) {
            return false;
        }
        if (!rec->has_plmn) {
            (void)decode_tbcd_plmn(plmn, rec);
        }
        if (rec->mme_source_prio < 2U) {
            rec->has_mme_group_id = true;
            rec->mme_group_id = (uint16_t)set_id;
            rec->has_mme_code = true;
            rec->mme_code = (uint8_t)ptr;
            rec->mme_source_prio = 2U;
        }
        return true;
    }
    case NGAP_IE_FIVEG_S_TMSI: {
        uint64_t ext = 0, opt = 0, set_id = 0, ptr = 0;
        uint8_t tmsi[4] = {0};
        if (!aper_read_bits(&bb, 1U, &ext) || !aper_read_bits(&bb, 1U, &opt) ||
            !aper_read_bits(&bb, 10U, &set_id) || !aper_read_bits(&bb, 6U, &ptr) ||
            !aper_read_bytes(&bb, tmsi, 4U)) {
            return false;
        }
        if (rec->mme_source_prio < 1U) {
            rec->has_mme_group_id = true;
            rec->mme_group_id = (uint16_t)set_id;
            rec->has_mme_code = true;
            rec->mme_code = (uint8_t)ptr;
            rec->mme_source_prio = 1U;
        }
        return true;
    }
    default:
        return true;
    }
}

static sig_dec_err_t decode_aper_pdu_depth(sig_proto_t proto,
                                           const uint8_t *payload,
                                           size_t payload_len,
                                           sig_record_t *out_rec,
                                           unsigned depth)
{
    if (!payload || !out_rec) {
        return SIG_DEC_ERR_INVALID_ARG;
    }
    memset(out_rec, 0, sizeof(*out_rec));
    out_rec->proto = proto;

    if (payload_len < 4U) {
        return SIG_DEC_ERR_TRUNCATED;
    }

    aper_bitbuf_t bb;
    aper_init(&bb, payload, payload_len);

    uint64_t pdu_ext = 0, pdu_choice = 0, proc_code = 0, crit = 0;
    if (!aper_read_bits(&bb, 1U, &pdu_ext) || pdu_ext != 0U ||
        !aper_read_bits(&bb, 2U, &pdu_choice) || pdu_choice > 2U) {
        return SIG_DEC_ERR_MALFORMED_IE;
    }
    aper_align_octet(&bb);
    if (!aper_read_bits(&bb, 8U, &proc_code) || !aper_read_bits(&bb, 2U, &crit)) {
        return SIG_DEC_ERR_TRUNCATED;
    }

    out_rec->pdu_type = (sig_pdu_type_t)pdu_choice;
    out_rec->procedure_code = (int32_t)proc_code;
    out_rec->is_known_proc = (proto == SIG_PROTO_S1AP)
                                 ? classify_s1ap_proc(out_rec)
                                 : classify_ngap_proc(out_rec);

    size_t val_len = 0;
    if (!aper_read_length(&bb, &val_len)) {
        return SIG_DEC_ERR_APER_LEN;
    }
    aper_align_octet(&bb);
    size_t val_off = bb.bit_pos >> 3U;
    if (val_len > payload_len - val_off) {
        return SIG_DEC_ERR_APER_LEN;
    }

    /* Unknown ProcedureCode: record metadata without decoding inner IEs */
    if (!out_rec->is_known_proc) {
        return SIG_DEC_OK;
    }

    aper_bitbuf_t vbb;
    aper_init(&vbb, payload + val_off, val_len);

    uint64_t seq_ext = 0, ie_count = 0;
    bool soft_erab = (proto == SIG_PROTO_S1AP && out_rec->procedure_code == 5);
    if (!aper_read_bits(&vbb, 1U, &seq_ext)) {
        return soft_erab ? SIG_DEC_OK : SIG_DEC_ERR_TRUNCATED;
    }
    aper_align_octet(&vbb);
    if (!aper_read_bits(&vbb, 16U, &ie_count)) {
        return soft_erab ? SIG_DEC_OK : SIG_DEC_ERR_TRUNCATED;
    }
    if (ie_count > APER_MAX_IES) {
        return soft_erab ? SIG_DEC_OK : SIG_DEC_ERR_APER_LEN;
    }

    for (uint64_t i = 0; i < ie_count; i++) {
        uint64_t ie_id = 0, ie_crit = 0;
        size_t ie_len = 0;
        aper_align_octet(&vbb);
        if (!aper_read_bits(&vbb, 16U, &ie_id) || !aper_read_bits(&vbb, 2U, &ie_crit)) {
            if (proto == SIG_PROTO_S1AP && out_rec->procedure_code == 5) {
                break;
            }
            return SIG_DEC_ERR_TRUNCATED;
        }
        if (!aper_read_length(&vbb, &ie_len)) {
            if (proto == SIG_PROTO_S1AP && out_rec->procedure_code == 5) {
                break;
            }
            return SIG_DEC_ERR_APER_LEN;
        }
        aper_align_octet(&vbb);
        size_t ie_off = vbb.bit_pos >> 3U;
        if (ie_len > vbb.len_bytes - ie_off) {
            if (proto == SIG_PROTO_S1AP && out_rec->procedure_code == 5) {
                break;
            }
            return SIG_DEC_ERR_TRUNCATED;
        }

        const uint8_t *ie_val = vbb.buf + ie_off;
        bool ok = (proto == SIG_PROTO_S1AP)
                      ? decode_s1ap_ie((uint16_t)ie_id, ie_val, ie_len, out_rec, depth)
                      : decode_ngap_ie((uint16_t)ie_id, ie_val, ie_len, out_rec);
        if (!ok && !(proto == SIG_PROTO_S1AP && out_rec->procedure_code == 5)) {
            return SIG_DEC_ERR_MALFORMED_IE;
        }
        vbb.bit_pos = (ie_off + ie_len) * 8U;
    }

    return SIG_DEC_OK;
}

static sig_dec_err_t decode_aper_pdu_common(sig_proto_t proto,
                                            const uint8_t *payload,
                                            size_t payload_len,
                                            sig_record_t *out_rec)
{
    return decode_aper_pdu_depth(proto, payload, payload_len, out_rec, 0U);
}

#else
/* Optional full asn1c backend hook (enabled via -DUSE_ASN1C_BACKEND=1) */
extern sig_dec_err_t sig_asn1c_decode_s1ap(const uint8_t *payload, size_t len, sig_record_t *out_rec);
extern sig_dec_err_t sig_asn1c_decode_ngap(const uint8_t *payload, size_t len, sig_record_t *out_rec);
#endif

sig_dec_err_t s1ap_decode(const uint8_t *payload,
                          size_t payload_len,
                          sig_record_t *out_rec)
{
#ifdef USE_ASN1C_BACKEND
    return sig_asn1c_decode_s1ap(payload, payload_len, out_rec);
#else
    return decode_aper_pdu_common(SIG_PROTO_S1AP, payload, payload_len, out_rec);
#endif
}

sig_dec_err_t ngap_decode(const uint8_t *payload,
                          size_t payload_len,
                          sig_record_t *out_rec)
{
#ifdef USE_ASN1C_BACKEND
    return sig_asn1c_decode_ngap(payload, payload_len, out_rec);
#else
    return decode_aper_pdu_common(SIG_PROTO_NGAP, payload, payload_len, out_rec);
#endif
}

sig_dec_err_t decoder_extract_topo(uint32_t ppid,
                                   const uint8_t *payload,
                                   size_t payload_len,
                                   sig_record_t *out_rec)
{
    if (!payload || !out_rec) {
        return SIG_DEC_ERR_INVALID_ARG;
    }
    if (ppid == SIG_PPID_S1AP) {
        return s1ap_decode(payload, payload_len, out_rec);
    }
    if (ppid == SIG_PPID_NGAP) {
        return ngap_decode(payload, payload_len, out_rec);
    }
    memset(out_rec, 0, sizeof(*out_rec));
    return SIG_DEC_ERR_UNSUPPORTED_PPID;
}
