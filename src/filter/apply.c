#include "bedrock_internal.h"

#include <stdlib.h>

bedrock_status_t bedrock_set_filter(bedrock_session_t *session,
                                    const char *filter_expr,
                                    char *errbuf,
                                    size_t errbuf_size) {
    if (session == NULL || session->handle == NULL) {
        bedrock_write_err(errbuf, errbuf_size, "session must not be NULL");
        return BEDROCK_ERR_INVALID_ARG;
    }
    if (filter_expr == NULL) {
        bedrock_write_err(errbuf, errbuf_size, "filter_expr must not be NULL");
        return BEDROCK_ERR_INVALID_ARG;
    }

    /* Best-effort netmask lookup for live captures; offline files don't need it. */
    bpf_u_int32 net = 0;
    bpf_u_int32 mask = PCAP_NETMASK_UNKNOWN;
    if (!session->is_offline) {
        char lookup_err[PCAP_ERRBUF_SIZE];
        if (pcap_lookupnet(session->iface_name, &net, &mask, lookup_err) == -1) {
            mask = PCAP_NETMASK_UNKNOWN;
        }
    }

    /* Copy the new filter string first so failures leave active_filter intact. */
    char *new_filter = NULL;
    if (filter_expr[0] != '\0') {
        new_filter = bedrock_dup_string(filter_expr);
        if (new_filter == NULL) {
            bedrock_write_err(errbuf, errbuf_size, "failed to copy filter expression");
            return BEDROCK_ERR_NOMEM;
        }
    }

    struct bpf_program prog;
    bedrock_status_t st = bedrock_compile_bpf(session->handle, filter_expr, mask,
                                              &prog, errbuf, errbuf_size);
    if (st != BEDROCK_OK) {
        free(new_filter);
        return st;
    }

    if (pcap_setfilter(session->handle, &prog) == -1) {
        bedrock_write_err(errbuf, errbuf_size, pcap_geterr(session->handle));
        pcap_freecode(&prog);
        free(new_filter);
        return BEDROCK_ERR_FILTER;
    }

    pcap_freecode(&prog);
    free(session->active_filter);
    session->active_filter = new_filter;
    return BEDROCK_OK;
}
