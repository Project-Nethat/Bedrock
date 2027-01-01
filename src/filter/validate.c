#include "bedrock_internal.h"

/* Checks BPF filter syntax WITHOUT opening a real network interface or needing
   root privileges (CAP_NET_RAW). Uses libpcap's dummy Ethernet handle. */
bedrock_status_t bedrock_validate_filter(const char *filter_expr,
                                         char *errbuf,
                                         size_t errbuf_size) {
    if (filter_expr == NULL) {
        bedrock_write_err(errbuf, errbuf_size, "filter_expr must not be NULL");
        return BEDROCK_ERR_INVALID_ARG;
    }

    /* Create an in-memory dummy handle purely to satisfy pcap_compile(). */
    pcap_t *dead = pcap_open_dead(DLT_EN10MB, BEDROCK_DEFAULT_SNAPLEN);
    if (dead == NULL) {
        bedrock_write_err(errbuf, errbuf_size, "failed to create dummy pcap handle");
        return BEDROCK_ERR_PCAP;
    }

    struct bpf_program prog;
    bedrock_status_t st = bedrock_compile_bpf(dead, filter_expr, PCAP_NETMASK_UNKNOWN,
                                              &prog, errbuf, errbuf_size);
    if (st == BEDROCK_OK) {
        pcap_freecode(&prog);
    }

    pcap_close(dead);
    return st;
}
