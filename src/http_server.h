#ifndef SIG_HTTP_SERVER_H
#define SIG_HTTP_SERVER_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    HTTP_OK              =  0,
    HTTP_ERR_INVALID_ARG = -1,
    HTTP_ERR_SOCKET      = -2,
    HTTP_ERR_BIND        = -3,
    HTTP_ERR_LISTEN      = -4,
    HTTP_ERR_BUF_SMALL   = -5
} http_err_t;

http_err_t http_build_response(const char *req_buf,
                               size_t req_len,
                               const char *topo_json,
                               const char *stats_json,
                               char *resp_buf,
                               size_t resp_cap,
                               size_t *out_len);

http_err_t http_server_start(uint16_t port,
                             const char *topo_json,
                             const char *stats_json);

#ifdef __cplusplus
}
#endif

#endif /* SIG_HTTP_SERVER_H */
