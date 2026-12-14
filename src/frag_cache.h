#ifndef SIG_FRAG_CACHE_H
#define SIG_FRAG_CACHE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pcap_reader.h"

#ifdef __cplusplus
extern "C" {
#endif

#define FRAG_DEFAULT_TIMEOUT_SEC 15U
#define FRAG_DEFAULT_MAX_ENTRIES 1024U
#define FRAG_MAX_PAYLOAD_LEN     65535U
#define FRAG_MAX_PIECES          64U

typedef enum {
    FRAG_COMPLETE        =  1,
    FRAG_PENDING         =  0,
    FRAG_ERR_INVALID_ARG = -1,
    FRAG_ERR_OVERFLOW    = -2,
    FRAG_ERR_NO_MEMORY   = -3
} frag_err_t;

typedef struct {
    uint64_t frag_in_pkts;
    uint64_t frag_reassembled;
    uint64_t frag_unreassembled;
    uint64_t reassembled_datagrams;
    uint64_t expired_sessions;
} frag_stats_t;

typedef struct frag_entry frag_entry_t;

typedef struct {
    frag_entry_t *head;
    frag_entry_t *tail;
    size_t        entry_count;
    size_t        max_entries;
    uint32_t      timeout_sec;
    frag_stats_t  stats;
} frag_cache_t;

frag_err_t frag_cache_init(frag_cache_t *cache,
                           uint32_t timeout_sec,
                           size_t max_entries);

void frag_cache_free(frag_cache_t *cache);

frag_err_t frag_cache_push(frag_cache_t *cache,
                           const pcap_frame_info_t *frag_frame,
                           pcap_frame_info_t *out_complete,
                           uint8_t **out_buf);

void frag_cache_flush(frag_cache_t *cache);

const frag_stats_t *frag_cache_stats(const frag_cache_t *cache);

#ifdef __cplusplus
}
#endif

#endif /* SIG_FRAG_CACHE_H */
