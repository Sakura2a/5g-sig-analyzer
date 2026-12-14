#include "sctp_parser.h"

#include <stdlib.h>
#include <string.h>

typedef struct {
    uint32_t ip_a;
    uint32_t ip_b;
    uint16_t port_a;
    uint16_t port_b;
} sctp_norm_key_t;

static uint16_t read_be16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8U) | (uint16_t)p[1]);
}

static uint32_t read_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24U) |
           ((uint32_t)p[1] << 16U) |
           ((uint32_t)p[2] << 8U)  |
           ((uint32_t)p[3]);
}

static uint16_t min_u16(uint16_t a, uint16_t b)
{
    return (a < b) ? a : b;
}

static void update_negotiated_streams(sctp_assoc_t *assoc)
{
    if (assoc->has_init && assoc->has_init_ack) {
        assoc->negotiated_os  = min_u16(assoc->init_os, assoc->ack_mis);
        assoc->negotiated_mis = min_u16(assoc->init_mis, assoc->ack_os);
    } else if (assoc->has_init) {
        assoc->negotiated_os  = assoc->init_os;
        assoc->negotiated_mis = assoc->init_mis;
    } else if (assoc->has_init_ack) {
        assoc->negotiated_os  = assoc->ack_os;
        assoc->negotiated_mis = assoc->ack_mis;
    }
}

static void normalize_tuple(uint32_t src_ip,
                            uint32_t dst_ip,
                            uint16_t src_port,
                            uint16_t dst_port,
                            sctp_norm_key_t *out_key)
{
    if (src_ip < dst_ip || (src_ip == dst_ip && src_port <= dst_port)) {
        out_key->ip_a = src_ip;
        out_key->ip_b = dst_ip;
        out_key->port_a = src_port;
        out_key->port_b = dst_port;
    } else {
        out_key->ip_a = dst_ip;
        out_key->ip_b = src_ip;
        out_key->port_a = dst_port;
        out_key->port_b = src_port;
    }
}

static uint64_t hash_norm_key(const sctp_norm_key_t *k)
{
    uint64_t h = 14695981039346656037ULL;
    const uint8_t bytes[12] = {
        (uint8_t)(k->ip_a & 0xffU),
        (uint8_t)((k->ip_a >> 8U) & 0xffU),
        (uint8_t)((k->ip_a >> 16U) & 0xffU),
        (uint8_t)((k->ip_a >> 24U) & 0xffU),
        (uint8_t)(k->ip_b & 0xffU),
        (uint8_t)((k->ip_b >> 8U) & 0xffU),
        (uint8_t)((k->ip_b >> 16U) & 0xffU),
        (uint8_t)((k->ip_b >> 24U) & 0xffU),
        (uint8_t)(k->port_a & 0xffU),
        (uint8_t)((k->port_a >> 8U) & 0xffU),
        (uint8_t)(k->port_b & 0xffU),
        (uint8_t)((k->port_b >> 8U) & 0xffU)
    };
    for (size_t i = 0; i < sizeof(bytes); i++) {
        h ^= (uint64_t)bytes[i];
        h *= 1099511628211ULL;
    }
    return h;
}

static bool key_matches_assoc(const sctp_assoc_t *a, const sctp_norm_key_t *k)
{
    return a->in_use &&
           a->ip_a == k->ip_a &&
           a->ip_b == k->ip_b &&
           a->port_a == k->port_a &&
           a->port_b == k->port_b;
}

static sctp_ulp_proto_t classify_ppid(uint32_t ppid)
{
    if (ppid == SCTP_PPID_S1AP) {
        return SCTP_ULP_S1AP;
    }
    if (ppid == SCTP_PPID_NGAP) {
        return SCTP_ULP_NGAP;
    }
    return SCTP_ULP_OTHER;
}

sctp_err_t sctp_table_init(sctp_assoc_table_t *table, size_t capacity)
{
    if (!table) {
        return SCTP_ERR_INVALID_ARG;
    }
    memset(table, 0, sizeof(*table));

    size_t cap = (capacity == 0U) ? SCTP_DEFAULT_TABLE_CAP : capacity;
    table->buckets = calloc(cap, sizeof(*table->buckets));
    if (!table->buckets) {
        return SCTP_ERR_NO_MEMORY;
    }
    table->capacity = cap;
    table->count = 0;
    table->next_assoc_id = 1U;
    return SCTP_OK;
}

void sctp_table_free(sctp_assoc_table_t *table)
{
    if (!table) {
        return;
    }
    free(table->buckets);
    memset(table, 0, sizeof(*table));
}

static bool ip_list_contains(const uint32_t *ips, size_t cnt, uint32_t ip);
static bool ports_match_norm(const sctp_assoc_t *a, uint16_t sp, uint16_t dp);

static bool endpoints_match_assoc(const sctp_assoc_t *a,
                                  uint32_t src_ip,
                                  uint32_t dst_ip,
                                  uint16_t src_port,
                                  uint16_t dst_port)
{
    if (!ports_match_norm(a, src_port, dst_port)) {
        return false;
    }
    if (a->port_a != a->port_b) {
        if (src_port == a->port_a && dst_port == a->port_b) {
            return ip_list_contains(a->ep_a_ips, a->ep_a_ip_count, src_ip) &&
                   ip_list_contains(a->ep_b_ips, a->ep_b_ip_count, dst_ip);
        }
        return ip_list_contains(a->ep_b_ips, a->ep_b_ip_count, src_ip) &&
               ip_list_contains(a->ep_a_ips, a->ep_a_ip_count, dst_ip);
    }
    return (ip_list_contains(a->ep_a_ips, a->ep_a_ip_count, src_ip) &&
            ip_list_contains(a->ep_b_ips, a->ep_b_ip_count, dst_ip)) ||
           (ip_list_contains(a->ep_b_ips, a->ep_b_ip_count, src_ip) &&
            ip_list_contains(a->ep_a_ips, a->ep_a_ip_count, dst_ip));
}

sctp_assoc_t *sctp_assoc_find(sctp_assoc_table_t *table,
                              uint32_t src_ip,
                              uint32_t dst_ip,
                              uint16_t src_port,
                              uint16_t dst_port)
{
    if (!table || !table->buckets || table->capacity == 0U) {
        return NULL;
    }

    for (size_t i = 0; i < table->capacity; i++) {
        sctp_assoc_t *slot = &table->buckets[i];
        if (slot->in_use && endpoints_match_assoc(slot, src_ip, dst_ip, src_port, dst_port)) {
            return slot;
        }
    }
    return NULL;
}

/* Offline fixed-capacity open-addressing insert; returns SCTP_ERR_TABLE_FULL when full. */
sctp_err_t sctp_assoc_add(sctp_assoc_table_t *table,
                          uint32_t src_ip,
                          uint32_t dst_ip,
                          uint16_t src_port,
                          uint16_t dst_port,
                          sctp_assoc_t **out_assoc)
{
    if (out_assoc) {
        *out_assoc = NULL;
    }
    if (!table || !table->buckets || table->capacity == 0U) {
        return SCTP_ERR_INVALID_ARG;
    }

    sctp_norm_key_t key;
    normalize_tuple(src_ip, dst_ip, src_port, dst_port, &key);
    size_t start = (size_t)(hash_norm_key(&key) % table->capacity);

    for (size_t i = 0; i < table->capacity; i++) {
        size_t idx = (start + i) % table->capacity;
        sctp_assoc_t *slot = &table->buckets[idx];
        if (slot->in_use) {
            if (key_matches_assoc(slot, &key)) {
                if (out_assoc) {
                    *out_assoc = slot;
                }
                return SCTP_OK;
            }
            continue;
        }

        memset(slot, 0, sizeof(*slot));
        slot->in_use = true;
        slot->assoc_id = table->next_assoc_id++;
        slot->ip_a = key.ip_a;
        slot->ip_b = key.ip_b;
        slot->ep_a_ips[0] = key.ip_a;
        slot->ep_a_ip_count = 1U;
        slot->ep_b_ips[0] = key.ip_b;
        slot->ep_b_ip_count = 1U;
        slot->port_a = key.port_a;
        slot->port_b = key.port_b;
        slot->state = SCTP_STATE_UNKNOWN;
        table->count++;

        if (out_assoc) {
            *out_assoc = slot;
        }
        return SCTP_OK;
    }

    return SCTP_ERR_TABLE_FULL;
}

static bool ports_match_norm(const sctp_assoc_t *a, uint16_t sp, uint16_t dp)
{
    return (a->port_a == sp && a->port_b == dp) ||
           (a->port_a == dp && a->port_b == sp);
}

static bool assoc_has_vtag(const sctp_assoc_t *a, uint32_t vtag)
{
    if (vtag == 0U) {
        return false;
    }
    return a->vtag_fwd == vtag || a->vtag_rev == vtag ||
           a->init_vtag == vtag || a->ack_vtag == vtag;
}

static void assoc_record_vtag(sctp_assoc_t *a, uint32_t vtag)
{
    if (!a || vtag == 0U || a->vtag_fwd == vtag || a->vtag_rev == vtag) {
        return;
    }
    if (a->vtag_fwd == 0U) {
        a->vtag_fwd = vtag;
    } else if (a->vtag_rev == 0U) {
        a->vtag_rev = vtag;
    }
}

static bool ip_list_contains(const uint32_t *ips, size_t cnt, uint32_t ip)
{
    for (size_t i = 0; i < cnt; i++) {
        if (ips[i] == ip) {
            return true;
        }
    }
    return false;
}

static void ip_list_add(uint32_t *ips, size_t *cnt, uint32_t ip)
{
    if (ip_list_contains(ips, *cnt, ip)) {
        return;
    }
    if (*cnt < SCTP_ASSOC_MAX_IPS) {
        ips[(*cnt)++] = ip;
    }
}

static void assoc_record_endpoints(sctp_assoc_t *a,
                                   uint32_t src_ip,
                                   uint32_t dst_ip,
                                   uint16_t src_port,
                                   uint16_t dst_port)
{
    if (!a) {
        return;
    }
    if (a->port_a != a->port_b) {
        if (src_port == a->port_a && dst_port == a->port_b) {
            ip_list_add(a->ep_a_ips, &a->ep_a_ip_count, src_ip);
            ip_list_add(a->ep_b_ips, &a->ep_b_ip_count, dst_ip);
        } else if (src_port == a->port_b && dst_port == a->port_a) {
            ip_list_add(a->ep_b_ips, &a->ep_b_ip_count, src_ip);
            ip_list_add(a->ep_a_ips, &a->ep_a_ip_count, dst_ip);
        }
    } else {
        /* Symmetric ports (e.g. 38412 <-> 38412): match by whichever side already knows an IP */
        if (ip_list_contains(a->ep_a_ips, a->ep_a_ip_count, src_ip) ||
            ip_list_contains(a->ep_b_ips, a->ep_b_ip_count, dst_ip)) {
            ip_list_add(a->ep_a_ips, &a->ep_a_ip_count, src_ip);
            ip_list_add(a->ep_b_ips, &a->ep_b_ip_count, dst_ip);
        } else if (ip_list_contains(a->ep_b_ips, a->ep_b_ip_count, src_ip) ||
                   ip_list_contains(a->ep_a_ips, a->ep_a_ip_count, dst_ip)) {
            ip_list_add(a->ep_b_ips, &a->ep_b_ip_count, src_ip);
            ip_list_add(a->ep_a_ips, &a->ep_a_ip_count, dst_ip);
        }
    }
}

static void update_negotiated_streams(sctp_assoc_t *assoc);

static void merge_assoc_into(sctp_assoc_table_t *table,
                             sctp_assoc_t *dst,
                             sctp_assoc_t *src)
{
    if (!table || !dst || !src || dst == src || !src->in_use) {
        return;
    }

    /* Align endpoint A/B sides when merging */
    bool same_side = (dst->port_a == src->port_a && dst->port_b == src->port_b);
    if (dst->port_a == dst->port_b) {
        /* Symmetric ports: check if src->ep_a overlaps dst->ep_b */
        bool a_in_b = false;
        for (size_t i = 0; i < src->ep_a_ip_count; i++) {
            if (ip_list_contains(dst->ep_b_ips, dst->ep_b_ip_count, src->ep_a_ips[i])) {
                a_in_b = true;
                break;
            }
        }
        same_side = !a_in_b;
    }

    if (same_side) {
        for (size_t i = 0; i < src->ep_a_ip_count; i++) {
            ip_list_add(dst->ep_a_ips, &dst->ep_a_ip_count, src->ep_a_ips[i]);
        }
        for (size_t i = 0; i < src->ep_b_ip_count; i++) {
            ip_list_add(dst->ep_b_ips, &dst->ep_b_ip_count, src->ep_b_ips[i]);
        }
    } else {
        for (size_t i = 0; i < src->ep_a_ip_count; i++) {
            ip_list_add(dst->ep_b_ips, &dst->ep_b_ip_count, src->ep_a_ips[i]);
        }
        for (size_t i = 0; i < src->ep_b_ip_count; i++) {
            ip_list_add(dst->ep_a_ips, &dst->ep_a_ip_count, src->ep_b_ips[i]);
        }
    }

    assoc_record_vtag(dst, src->vtag_fwd);
    assoc_record_vtag(dst, src->vtag_rev);
    if (src->has_init && !dst->has_init) {
        dst->has_init = true;
        dst->init_vtag = src->init_vtag;
        dst->init_os = src->init_os;
        dst->init_mis = src->init_mis;
    }
    if (src->has_init_ack && !dst->has_init_ack) {
        dst->has_init_ack = true;
        dst->ack_vtag = src->ack_vtag;
        dst->ack_os = src->ack_os;
        dst->ack_mis = src->ack_mis;
    }
    update_negotiated_streams(dst);
    if (src->state > dst->state) {
        dst->state = src->state;
    }
    if (dst->ulp_proto == SCTP_ULP_OTHER && src->ulp_proto != SCTP_ULP_OTHER) {
        dst->ulp_proto = src->ulp_proto;
    }
    if (src->has_mme_group_id &&
        (!dst->has_mme_group_id || src->mme_source_prio > dst->mme_source_prio)) {
        dst->has_mme_group_id = true;
        dst->mme_group_id = src->mme_group_id;
    }
    if (src->has_mme_code &&
        (!dst->has_mme_code || src->mme_source_prio > dst->mme_source_prio)) {
        dst->has_mme_code = true;
        dst->mme_code = src->mme_code;
    }
    if (src->mme_source_prio > dst->mme_source_prio) {
        dst->mme_source_prio = src->mme_source_prio;
    }
    if (!dst->has_sgw_ip && src->has_sgw_ip) {
        dst->has_sgw_ip = true;
        dst->sgw_ip = src->sgw_ip;
        dst->gtp_teid = src->gtp_teid;
    }

    dst->pkt_count        += src->pkt_count;
    dst->data_chunks      += src->data_chunks;
    dst->sack_chunks      += src->sack_chunks;
    dst->heartbeat_chunks += src->heartbeat_chunks;
    dst->abort_chunks     += src->abort_chunks;
    dst->shutdown_chunks  += src->shutdown_chunks;
    dst->error_chunks     += src->error_chunks;
    dst->sig_ul_pkts      += src->sig_ul_pkts;
    dst->sig_dl_pkts      += src->sig_dl_pkts;
    dst->sig_err_pkts     += src->sig_err_pkts;
    dst->paging_pkts      += src->paging_pkts;

    for (size_t i = 0; i < src->cell_id_count; i++) {
        bool dup = false;
        for (size_t k = 0; k < dst->cell_id_count; k++) {
            if (dst->cell_ids[k] == src->cell_ids[i]) {
                dup = true;
                break;
            }
        }
        if (!dup && dst->cell_id_count < SCTP_ASSOC_MAX_CELLS) {
            dst->cell_ids[dst->cell_id_count++] = src->cell_ids[i];
        }
    }

    src->in_use = false;
    if (table->count > 0U) {
        table->count--;
    }
}

static sctp_assoc_t *find_other_assoc_by_vtag_and_ports(sctp_assoc_table_t *table,
                                                        const sctp_assoc_t *self,
                                                        uint16_t src_port,
                                                        uint16_t dst_port,
                                                        uint32_t vtag)
{
    if (!table || !table->buckets || vtag == 0U) {
        return NULL;
    }
    for (size_t i = 0; i < table->capacity; i++) {
        sctp_assoc_t *slot = &table->buckets[i];
        if (slot->in_use && slot != self &&
            ports_match_norm(slot, src_port, dst_port) &&
            assoc_has_vtag(slot, vtag)) {
            return slot;
        }
    }
    return NULL;
}

static sctp_assoc_t *find_assoc_by_vtag_and_ports(sctp_assoc_table_t *table,
                                                  uint16_t src_port,
                                                  uint16_t dst_port,
                                                  uint32_t vtag)
{
    if (!table || !table->buckets || vtag == 0U) {
        return NULL;
    }
    for (size_t i = 0; i < table->capacity; i++) {
        sctp_assoc_t *slot = &table->buckets[i];
        if (slot->in_use &&
            ports_match_norm(slot, src_port, dst_port) &&
            assoc_has_vtag(slot, vtag)) {
            return slot;
        }
    }
    return NULL;
}

sctp_err_t sctp_parse(const pcap_frame_info_t *frame,
                      sctp_assoc_table_t *table,
                      sctp_packet_info_t *out_pkt,
                      sctp_assoc_t **out_assoc)
{
    if (!frame || !out_pkt) {
        return SCTP_ERR_INVALID_ARG;
    }
    if (out_assoc) {
        *out_assoc = NULL;
    }
    memset(out_pkt, 0, sizeof(*out_pkt));

    if (!frame->sctp_buf || frame->sctp_len <= SCTP_COMMON_HDR_LEN) {
        return SCTP_ERR_TRUNCATED;
    }

    const uint8_t *buf = frame->sctp_buf;
    size_t len = frame->sctp_len;

    out_pkt->src_port = read_be16(buf + 0);
    out_pkt->dst_port = read_be16(buf + 2);
    out_pkt->vtag     = read_be32(buf + 4);
    out_pkt->checksum = read_be32(buf + 8);

    /* Filter non-S1AP/NGAP ports before validating or creating any association */
    bool is_s1ap_port = (out_pkt->src_port == SCTP_PORT_S1AP || out_pkt->dst_port == SCTP_PORT_S1AP);
    bool is_ngap_port = (out_pkt->src_port == SCTP_PORT_NGAP || out_pkt->dst_port == SCTP_PORT_NGAP);
    if (!is_s1ap_port && !is_ngap_port) {
        if (table) {
            table->other_sctp_pkts++;
        }
        return SCTP_ERR_FILTERED;
    }

    /* First pass: strictly validate all chunk boundaries & PPID filter before mutating assoc table */
    bool has_data_chunk = false;
    bool has_sig_ppid   = false;
    size_t offset = SCTP_COMMON_HDR_LEN;
    while (offset < len) {
        size_t rem = len - offset;
        if (rem < SCTP_CHUNK_HDR_LEN) {
            return SCTP_ERR_BAD_CHUNK_LEN;
        }
        uint8_t ctype = buf[offset];
        uint16_t clen = read_be16(buf + offset + 2);
        if (clen < SCTP_CHUNK_HDR_LEN || (size_t)clen > rem) {
            return SCTP_ERR_BAD_CHUNK_LEN;
        }

        if (ctype == SCTP_CHUNK_DATA) {
            if (clen < SCTP_DATA_CHUNK_MIN_LEN) {
                return SCTP_ERR_BAD_CHUNK_LEN;
            }
            has_data_chunk = true;
            uint32_t ppid = read_be32(buf + offset + 12);
            if ((is_s1ap_port && ppid == SCTP_PPID_S1AP) ||
                (is_ngap_port && ppid == SCTP_PPID_NGAP)) {
                has_sig_ppid = true;
            }
        }
        if ((ctype == SCTP_CHUNK_INIT || ctype == SCTP_CHUNK_INIT_ACK) &&
            clen < SCTP_INIT_CHUNK_MIN_LEN) {
            return SCTP_ERR_BAD_CHUNK_LEN;
        }
        if (ctype == SCTP_CHUNK_SACK && clen < SCTP_SACK_CHUNK_MIN_LEN) {
            return SCTP_ERR_BAD_CHUNK_LEN;
        }
        if (ctype == SCTP_CHUNK_SHUTDOWN && clen < SCTP_SHUTDOWN_MIN_LEN) {
            return SCTP_ERR_BAD_CHUNK_LEN;
        }

        size_t padded = ((size_t)clen + 3U) & ~3U;
        if ((size_t)clen == rem) {
            break;
        }
        if (padded > rem) {
            return SCTP_ERR_BAD_CHUNK_LEN;
        }
        offset += padded;
    }

    if (has_data_chunk && !has_sig_ppid) {
        if (table) {
            table->other_sctp_pkts++;
        }
        return SCTP_ERR_FILTERED;
    }

    sctp_assoc_t *assoc = NULL;
    if (table) {
        sctp_assoc_t *by_vtag = NULL;
        if (out_pkt->vtag != 0U) {
            by_vtag = find_assoc_by_vtag_and_ports(table,
                                                   out_pkt->src_port,
                                                   out_pkt->dst_port,
                                                   out_pkt->vtag);
        }
        sctp_assoc_t *by_ip = sctp_assoc_find(table, frame->src_ip, frame->dst_ip,
                                              out_pkt->src_port, out_pkt->dst_port);
        if (by_vtag && by_ip && by_vtag != by_ip) {
            /* Same association discovered via both VTag and secondary/primary IP: merge */
            merge_assoc_into(table, by_ip, by_vtag);
            assoc = by_ip;
        } else if (by_vtag) {
            assoc = by_vtag;
        } else if (by_ip) {
            assoc = by_ip;
        } else {
            sctp_err_t rc = sctp_assoc_add(table,
                                           frame->src_ip,
                                           frame->dst_ip,
                                           out_pkt->src_port,
                                           out_pkt->dst_port,
                                           &assoc);
            if (rc != SCTP_OK) {
                return rc;
            }
        }
        assoc_record_endpoints(assoc, frame->src_ip, frame->dst_ip,
                               out_pkt->src_port, out_pkt->dst_port);
        assoc_record_vtag(assoc, out_pkt->vtag);
        assoc->pkt_count++;
    }

    /* Second pass: extract chunks and update association state */
    offset = SCTP_COMMON_HDR_LEN;
    while (offset < len) {
        size_t rem = len - offset;
        const uint8_t *chunk = buf + offset;
        uint8_t ctype  = chunk[0];
        uint8_t cflags = chunk[1];
        uint16_t clen  = read_be16(chunk + 2);

        out_pkt->total_chunks++;

        switch (ctype) {
        case SCTP_CHUNK_INIT: {
            uint32_t init_tag = read_be32(chunk + 4);
            uint16_t os       = read_be16(chunk + 12);
            uint16_t mis      = read_be16(chunk + 14);
            if (assoc) {
                assoc->init_vtag = init_tag;
                assoc->has_init = true;
                assoc->init_os = os;
                assoc->init_mis = mis;
                update_negotiated_streams(assoc);
                if (assoc->has_init_ack) {
                    assoc->state = SCTP_STATE_ESTABLISHED;
                } else if (assoc->state < SCTP_STATE_INIT_SEEN) {
                    assoc->state = SCTP_STATE_INIT_SEEN;
                }
                sctp_assoc_t *dup = find_other_assoc_by_vtag_and_ports(
                    table, assoc, out_pkt->src_port, out_pkt->dst_port, init_tag);
                if (dup) {
                    merge_assoc_into(table, assoc, dup);
                }
            }
            break;
        }
        case SCTP_CHUNK_INIT_ACK: {
            uint32_t ack_tag = read_be32(chunk + 4);
            uint16_t ack_os  = read_be16(chunk + 12);
            uint16_t ack_mis = read_be16(chunk + 14);
            if (assoc) {
                assoc->ack_vtag = ack_tag;
                assoc->has_init_ack = true;
                assoc->ack_os = ack_os;
                assoc->ack_mis = ack_mis;
                update_negotiated_streams(assoc);
                assoc->state = SCTP_STATE_ESTABLISHED;
                sctp_assoc_t *dup = find_other_assoc_by_vtag_and_ports(
                    table, assoc, out_pkt->src_port, out_pkt->dst_port, ack_tag);
                if (dup) {
                    merge_assoc_into(table, assoc, dup);
                }
            }
            break;
        }
        case SCTP_CHUNK_DATA: {
            uint32_t tsn        = read_be32(chunk + 4);
            uint16_t stream_id  = read_be16(chunk + 8);
            uint16_t stream_seq = read_be16(chunk + 10);
            uint32_t ppid       = read_be32(chunk + 12);
            sctp_ulp_proto_t proto = classify_ppid(ppid);

            if (out_pkt->data_chunk_num < SCTP_MAX_CHUNKS_PER_PKT) {
                sctp_data_desc_t *d = &out_pkt->data_chunks[out_pkt->data_chunk_num++];
                d->tsn = tsn;
                d->stream_id = stream_id;
                d->stream_seq = stream_seq;
                d->ppid = ppid;
                d->flags = cflags;
                d->ulp_proto = proto;
                d->ulp_len = (size_t)clen - SCTP_DATA_CHUNK_MIN_LEN;
                d->ulp_payload = (d->ulp_len > 0U) ? (chunk + SCTP_DATA_CHUNK_MIN_LEN) : NULL;
            } else {
                out_pkt->data_truncated = true;
            }
            if (assoc) {
                assoc->data_chunks++;
                if (assoc->state < SCTP_STATE_DATA_ACTIVE) {
                    assoc->state = SCTP_STATE_DATA_ACTIVE;
                }
                if (proto != SCTP_ULP_OTHER) {
                    assoc->ulp_proto = proto;
                }
            }
            break;
        }
        case SCTP_CHUNK_SACK:
            if (assoc) {
                assoc->sack_chunks++;
            }
            break;
        case SCTP_CHUNK_HEARTBEAT:
            if (assoc) {
                assoc->heartbeat_chunks++;
            }
            break;
        case SCTP_CHUNK_ABORT:
            if (assoc) {
                assoc->abort_chunks++;
                assoc->state = SCTP_STATE_ABORTED;
            }
            break;
        case SCTP_CHUNK_SHUTDOWN:
            if (assoc) {
                assoc->shutdown_chunks++;
                assoc->state = SCTP_STATE_CLOSED;
            }
            break;
        case SCTP_CHUNK_ERROR:
            if (assoc) {
                assoc->error_chunks++;
            }
            break;
        default:
            /* Skip other RFC 4960 chunk types without error */
            break;
        }

        if ((size_t)clen == rem) {
            break;
        }
        offset += ((size_t)clen + 3U) & ~3U;
    }

    if (out_assoc) {
        *out_assoc = assoc;
    }
    return SCTP_OK;
}
