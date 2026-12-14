#include "frag_cache.h"

#include <stdlib.h>
#include <string.h>

typedef struct {
    uint32_t src_ip;
    uint32_t dst_ip;
    uint16_t ip_id;
    uint8_t  proto;
} frag_key_t;

typedef struct {
    uint16_t offset;
    uint16_t len;
} frag_piece_t;

struct frag_entry {
    frag_key_t         key;
    uint32_t           first_ts_sec;
    bool               got_last;
    size_t             total_len;
    size_t             piece_count;
    frag_piece_t       pieces[FRAG_MAX_PIECES];
    uint8_t           *buf;
    size_t             buf_cap;
    uint32_t           frag_pkts;
    struct frag_entry *prev;
    struct frag_entry *next;
};

static bool key_equal(const frag_key_t *a, const frag_key_t *b)
{
    return a->src_ip == b->src_ip &&
           a->dst_ip == b->dst_ip &&
           a->ip_id == b->ip_id &&
           a->proto == b->proto;
}

static void list_unlink(frag_cache_t *cache, frag_entry_t *e)
{
    if (e->prev) {
        e->prev->next = e->next;
    } else {
        cache->head = e->next;
    }
    if (e->next) {
        e->next->prev = e->prev;
    } else {
        cache->tail = e->prev;
    }
    e->prev = NULL;
    e->next = NULL;
    if (cache->entry_count > 0U) {
        cache->entry_count--;
    }
}

static void list_push_head(frag_cache_t *cache, frag_entry_t *e)
{
    e->prev = NULL;
    e->next = cache->head;
    if (cache->head) {
        cache->head->prev = e;
    } else {
        cache->tail = e;
    }
    cache->head = e;
    cache->entry_count++;
}

static void entry_destroy(frag_entry_t *e)
{
    if (!e) {
        return;
    }
    free(e->buf);
    free(e);
}

static void evict_expired(frag_cache_t *cache, uint32_t now_sec)
{
    frag_entry_t *cur = cache->tail;
    while (cur) {
        frag_entry_t *prev = cur->prev;
        if (now_sec > cur->first_ts_sec &&
            (now_sec - cur->first_ts_sec) > cache->timeout_sec) {
            list_unlink(cache, cur);
            cache->stats.frag_unreassembled += cur->frag_pkts;
            cache->stats.expired_sessions++;
            entry_destroy(cur);
        }
        cur = prev;
    }
}

static bool entry_is_complete(const frag_entry_t *e)
{
    if (!e->got_last || e->total_len == 0U || e->piece_count == 0U) {
        return false;
    }

    frag_piece_t sorted[FRAG_MAX_PIECES];
    memcpy(sorted, e->pieces, e->piece_count * sizeof(frag_piece_t));

    for (size_t i = 1; i < e->piece_count; i++) {
        frag_piece_t tmp = sorted[i];
        size_t j = i;
        while (j > 0U && sorted[j - 1U].offset > tmp.offset) {
            sorted[j] = sorted[j - 1U];
            j--;
        }
        sorted[j] = tmp;
    }

    size_t covered = 0;
    for (size_t i = 0; i < e->piece_count; i++) {
        if ((size_t)sorted[i].offset > covered) {
            return false;
        }
        size_t end = (size_t)sorted[i].offset + (size_t)sorted[i].len;
        if (end > covered) {
            covered = end;
        }
    }
    return covered >= e->total_len;
}

frag_err_t frag_cache_init(frag_cache_t *cache,
                           uint32_t timeout_sec,
                           size_t max_entries)
{
    if (!cache) {
        return FRAG_ERR_INVALID_ARG;
    }
    memset(cache, 0, sizeof(*cache));
    cache->timeout_sec = (timeout_sec == 0U) ? FRAG_DEFAULT_TIMEOUT_SEC : timeout_sec;
    cache->max_entries = (max_entries == 0U) ? FRAG_DEFAULT_MAX_ENTRIES : max_entries;
    return FRAG_PENDING;
}

void frag_cache_flush(frag_cache_t *cache)
{
    if (!cache) {
        return;
    }
    frag_entry_t *cur = cache->head;
    while (cur) {
        frag_entry_t *next = cur->next;
        cache->stats.frag_unreassembled += cur->frag_pkts;
        cache->stats.expired_sessions++;
        entry_destroy(cur);
        cur = next;
    }
    cache->head = NULL;
    cache->tail = NULL;
    cache->entry_count = 0;
}

void frag_cache_free(frag_cache_t *cache)
{
    if (!cache) {
        return;
    }
    frag_cache_flush(cache);
    memset(cache, 0, sizeof(*cache));
}

frag_err_t frag_cache_push(frag_cache_t *cache,
                           const pcap_frame_info_t *frag_frame,
                           pcap_frame_info_t *out_complete,
                           uint8_t **out_buf)
{
    if (!cache || !frag_frame || !out_complete || !out_buf) {
        return FRAG_ERR_INVALID_ARG;
    }
    *out_buf = NULL;
    cache->stats.frag_in_pkts++;

    if (!frag_frame->sctp_buf || frag_frame->sctp_len == 0U) {
        cache->stats.frag_unreassembled++;
        return FRAG_ERR_OVERFLOW;
    }

    size_t off = (size_t)frag_frame->ip_frag_offset;
    size_t len = frag_frame->sctp_len;
    if (off + len > FRAG_MAX_PAYLOAD_LEN) {
        cache->stats.frag_unreassembled++;
        return FRAG_ERR_OVERFLOW;
    }

    evict_expired(cache, frag_frame->ts_sec);

    frag_key_t key = {
        .src_ip = frag_frame->src_ip,
        .dst_ip = frag_frame->dst_ip,
        .ip_id  = frag_frame->ip_id,
        .proto  = frag_frame->ip_proto
    };

    frag_entry_t *entry = cache->head;
    while (entry) {
        if (key_equal(&entry->key, &key)) {
            break;
        }
        entry = entry->next;
    }

    if (!entry) {
        if (cache->entry_count >= cache->max_entries && cache->tail) {
            frag_entry_t *victim = cache->tail;
            list_unlink(cache, victim);
            cache->stats.frag_unreassembled += victim->frag_pkts;
            cache->stats.expired_sessions++;
            entry_destroy(victim);
        }
        entry = calloc(1, sizeof(*entry));
        if (!entry) {
            cache->stats.frag_unreassembled++;
            return FRAG_ERR_NO_MEMORY;
        }
        entry->key = key;
        entry->first_ts_sec = frag_frame->ts_sec;
        list_push_head(cache, entry);
    } else if (entry != cache->head) {
        list_unlink(cache, entry);
        list_push_head(cache, entry);
    }

    size_t end_pos = off + len;
    if (entry->got_last && end_pos > entry->total_len) {
        list_unlink(cache, entry);
        cache->stats.frag_unreassembled += entry->frag_pkts + 1U;
        entry_destroy(entry);
        return FRAG_ERR_OVERFLOW;
    }
    if (end_pos > entry->buf_cap) {
        size_t new_cap = (end_pos < 2048U) ? 2048U : end_pos;
        if (new_cap > FRAG_MAX_PAYLOAD_LEN) {
            new_cap = FRAG_MAX_PAYLOAD_LEN;
        }
        uint8_t *nb = realloc(entry->buf, new_cap);
        if (!nb) {
            cache->stats.frag_unreassembled++;
            return FRAG_ERR_NO_MEMORY;
        }
        if (new_cap > entry->buf_cap) {
            memset(nb + entry->buf_cap, 0, new_cap - entry->buf_cap);
        }
        entry->buf = nb;
        entry->buf_cap = new_cap;
    }

    memcpy(entry->buf + off, frag_frame->sctp_buf, len);
    entry->frag_pkts++;

    if (!frag_frame->ip_mf) {
        entry->got_last = true;
        entry->total_len = end_pos;
    }

    if (entry->piece_count < FRAG_MAX_PIECES) {
        entry->pieces[entry->piece_count].offset = (uint16_t)off;
        entry->pieces[entry->piece_count].len = (uint16_t)len;
        entry->piece_count++;
    } else {
        list_unlink(cache, entry);
        cache->stats.frag_unreassembled += entry->frag_pkts;
        entry_destroy(entry);
        return FRAG_ERR_OVERFLOW;
    }

    if (!entry_is_complete(entry)) {
        return FRAG_PENDING;
    }

    /* Reassembly complete: transfer buffer ownership to caller */
    *out_complete = *frag_frame;
    out_complete->ip_mf = false;
    out_complete->ip_frag_offset = 0;
    out_complete->sctp_buf = entry->buf;
    out_complete->sctp_len = entry->total_len;
    *out_buf = entry->buf;

    cache->stats.frag_reassembled += entry->frag_pkts;
    cache->stats.reassembled_datagrams++;

    entry->buf = NULL; /* Ownership transferred */
    list_unlink(cache, entry);
    entry_destroy(entry);
    return FRAG_COMPLETE;
}

const frag_stats_t *frag_cache_stats(const frag_cache_t *cache)
{
    return cache ? &cache->stats : NULL;
}
