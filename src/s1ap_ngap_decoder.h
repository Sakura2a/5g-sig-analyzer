#ifndef SIG_S1AP_NGAP_DECODER_H
#define SIG_S1AP_NGAP_DECODER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SIG_PPID_S1AP   18U
#define SIG_PPID_NGAP   60U

/* 3GPP TS 36.413 S1AP Procedure Codes */
#define S1AP_PROC_INITIAL_UE_MSG         12
#define S1AP_PROC_ERROR_INDICATION       15
#define S1AP_PROC_S1_SETUP               17
#define S1AP_PROC_UE_CONTEXT_RELEASE     23
#define S1AP_PROC_REROUTE_NAS_REQ        52

/* 3GPP TS 38.413 NGAP Procedure Codes */
#define NGAP_PROC_ERROR_INDICATION       9
#define NGAP_PROC_INITIAL_UE_MSG         15
#define NGAP_PROC_NG_SETUP               21
#define NGAP_PROC_REROUTE_NAS_REQ        36
#define NGAP_PROC_UE_CONTEXT_RELEASE     41

typedef enum {
    SIG_PROTO_UNKNOWN = 0,
    SIG_PROTO_S1AP    = 18,
    SIG_PROTO_NGAP    = 60
} sig_proto_t;

typedef enum {
    SIG_PDU_INITIATING_MSG       = 0,
    SIG_PDU_SUCCESSFUL_OUTCOME   = 1,
    SIG_PDU_UNSUCCESSFUL_OUTCOME = 2,
    SIG_PDU_UNKNOWN              = 3
} sig_pdu_type_t;

typedef enum {
    SIG_CAUSE_NONE          = 0,
    SIG_CAUSE_RADIO_NETWORK = 1,
    SIG_CAUSE_TRANSPORT     = 2,
    SIG_CAUSE_NAS           = 3,
    SIG_CAUSE_PROTOCOL      = 4,
    SIG_CAUSE_MISC          = 5
} sig_cause_group_t;

typedef enum {
    SIG_NAS_NONE        = 0,
    SIG_NAS_ATTACH_REQ  = 1,
    SIG_NAS_SERVICE_REQ = 2,
    SIG_NAS_TAU_REQ     = 3,
    SIG_NAS_OTHER       = 4,
    SIG_NAS_ATTACH_ACC  = 5,
    SIG_NAS_ATTACH_REJ  = 6,
    SIG_NAS_TAU_ACC     = 7,
    SIG_NAS_TAU_REJ     = 8,
    SIG_NAS_SERVICE_REJ = 9,
    SIG_NAS_5G_REG_REQ  = 10,
    SIG_NAS_5G_REG_ACC  = 11,
    SIG_NAS_5G_REG_REJ  = 12,
    SIG_NAS_5G_SVC_REQ  = 13,
    SIG_NAS_5G_SVC_ACC  = 14,
    SIG_NAS_5G_SVC_REJ  = 15
} sig_nas_msg_t;

typedef enum {
    SIG_NAS_SEC_UNKNOWN        = 0,
    SIG_NAS_SEC_PLAIN          = 1, /* Security Header Type 0 */
    SIG_NAS_SEC_INT_ONLY       = 2, /* Security Header Type 1/3 (integrity protected, unciphered) */
    SIG_NAS_SEC_INT_AND_CIPHER = 3  /* Security Header Type 2/4 (integrity protected + ciphered) */
} sig_nas_sec_t;

typedef enum {
    SIG_DEC_OK                   =  0,
    SIG_DEC_ERR_INVALID_ARG      = -1,
    SIG_DEC_ERR_UNSUPPORTED_PPID = -2,
    SIG_DEC_ERR_TRUNCATED        = -3,
    SIG_DEC_ERR_APER_LEN         = -4,
    SIG_DEC_ERR_MALFORMED_IE     = -5,
    SIG_DEC_ERR_BACKEND_FAIL     = -6
} sig_dec_err_t;

typedef struct {
    sig_proto_t       proto;
    sig_pdu_type_t    pdu_type;
    int32_t           procedure_code;
    bool              is_known_proc;
    char              proc_name[48];

    /* PLMN (MCC/MNC from 3-byte TBCD) */
    bool              has_plmn;
    uint16_t          mcc;
    uint16_t          mnc;
    uint8_t           mnc_digits;
    char              plmn_str[16];

    /* TAC (S1AP 16-bit / NGAP 24-bit) */
    bool              has_tac;
    uint32_t          tac;

    /* Cell ID (E-UTRAN 28-bit / NR 36-bit) */
    bool              has_cell_id;
    uint64_t          cell_id;

    /* Global eNB ID / Global gNB ID */
    bool              has_ran_node_id;
    uint32_t          ran_node_id;
    char              ran_node_name[64];

    /* UE Context Identifiers */
    bool              has_ran_ue_id;
    uint64_t          ran_ue_id;     /* eNB-UE-S1AP-ID / RAN-UE-NGAP-ID */
    bool              has_cn_ue_id;
    uint64_t          cn_ue_id;      /* MME-UE-S1AP-ID / AMF-UE-NGAP-ID */

    /* MME/AMF Group ID & Code (GUMMEI / ServedGUMMEIs / S-TMSI / GUAMI) */
    bool              has_mme_group_id;
    uint16_t          mme_group_id;
    bool              has_mme_code;
    uint8_t           mme_code;
    uint8_t           mme_source_prio; /* 3=ServedGUMMEIs/GUAMIList, 2=GUMMEI/GUAMI, 1=S-TMSI */

    /* Cause (for topo_export fault_summary) */
    bool              has_cause;
    sig_cause_group_t cause_group;
    uint16_t          cause_value;
    char              cause_name[48];

    /* Inner NAS message type & security header (3GPP TS 24.301 / TS 24.501) */
    sig_nas_msg_t     nas_msg_type;
    sig_nas_sec_t     nas_sec_type;
    bool              has_nas_cause;
    uint8_t           nas_cause;
    bool              has_embedded_init_ue; /* RerouteNASRequest wrapping InitialUEMessage */

    /* User-plane SGW Transport Layer Address + GTP-TEID (S1AP IE 24 / IE 16) */
    bool              has_sgw_ip;
    uint32_t          sgw_ip;               /* Network byte order IPv4 */
    uint32_t          gtp_teid;             /* Host byte order 32-bit TEID */
} sig_record_t;

sig_dec_err_t s1ap_decode(const uint8_t *payload,
                          size_t payload_len,
                          sig_record_t *out_rec);

sig_dec_err_t ngap_decode(const uint8_t *payload,
                          size_t payload_len,
                          sig_record_t *out_rec);

sig_dec_err_t decoder_extract_topo(uint32_t ppid,
                                   const uint8_t *payload,
                                   size_t payload_len,
                                   sig_record_t *out_rec);

#ifdef __cplusplus
}
#endif

#endif /* SIG_S1AP_NGAP_DECODER_H */
