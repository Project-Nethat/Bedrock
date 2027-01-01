#include "bedrock_internal.h"

#include <stdlib.h>

/* Compiles and attaches a BPF filter to an open session. Pass "" to clear
   the active filter and accept all packets. On failure, any previously active
   filter remains installed and unchanged. */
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

    /* Live interfaces may need a netmask for broadcast filters (e.g. "ip broadcast");
       offline files and interfaces without IPv4 addresses safely use PCAP_NETMASK_UNKNOWN. */
    bpf_u_int32 net = 0;
    bpf_u_int32 mask = PCAP_NETMASK_UNKNOWN;
    if (!session->is_offline) {
        char lookup_err[PCAP_ERRBUF_SIZE];
        if (pcap_lookupnet(session->iface_name, &net, &mask, lookup_err) == -1) {
            mask = PCAP_NETMASK_UNKNOWN;
        }
    }

    /* Duplicate the new string BEFORE touching libpcap so OOM or compile errors
       never corrupt session->active_filter. */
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

    /* Install the compiled BPF bytecode into the kernel/offline reader. */
    if (pcap_setfilter(session->handle, &prog) == -1) {
        bedrock_write_err(errbuf, errbuf_size, pcap_geterr(session->handle));
        pcap_freecode(&prog);
        free(new_filter);
        return BEDROCK_ERR_FILTER;
    }

    /* libpcap copies the program internally, so always free our temporary copy. */
    pcap_freecode(&prog);
    free(session->active_filter);
    session->active_filter = new_filter;
    return BEDROCK_OK;
}
