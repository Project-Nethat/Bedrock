#include "bedrock_internal.h"

/* Shared helper that compiles a BPF filter expression (e.g. "tcp port 80")
   against the given libpcap handle. Passing optimize=1 enables libpcap's
   built-in BPF optimizer. Caller must release out_prog with pcap_freecode(). */
bedrock_status_t bedrock_compile_bpf(pcap_t *handle,
                                     const char *filter_expr,
                                     bpf_u_int32 netmask,
                                     struct bpf_program *out_prog,
                                     char *errbuf,
                                     size_t errbuf_size) {
    if (pcap_compile(handle, out_prog, filter_expr, 1, netmask) == -1) {
        bedrock_write_err(errbuf, errbuf_size, pcap_geterr(handle));
        return BEDROCK_ERR_FILTER;
    }
    return BEDROCK_OK;
}
