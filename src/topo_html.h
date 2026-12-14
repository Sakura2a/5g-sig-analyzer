#ifndef SIG_TOPO_HTML_H
#define SIG_TOPO_HTML_H

#include "sctp_parser.h"
#include "topo_export.h"

#ifdef __cplusplus
extern "C" {
#endif

topo_err_t topo_export_html(const topo_ctx_t *ctx,
                            const sctp_assoc_table_t *assoc_table,
                            const char *html_path);

topo_err_t topo_export_detail_html(const topo_ctx_t *ctx,
                                   const sctp_assoc_table_t *assoc_table,
                                   const char *detail_html_path,
                                   const char *main_html_href);

#ifdef __cplusplus
}
#endif

#endif /* SIG_TOPO_HTML_H */
