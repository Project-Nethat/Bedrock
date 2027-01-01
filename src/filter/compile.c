#include "bedrock_internal.h"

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
