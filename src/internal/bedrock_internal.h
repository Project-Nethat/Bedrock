#ifndef BEDROCK_INTERNAL_H
#define BEDROCK_INTERNAL_H

#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "bedrock.h"

#include <pcap/pcap.h>
#include <stddef.h>
#include <sys/socket.h>

#define BEDROCK_DEFAULT_SNAPLEN     65535
#define BEDROCK_DEFAULT_PROMISCUOUS 1
#define BEDROCK_DEFAULT_TIMEOUT_MS  1000

struct bedrock_session {
    pcap_t *handle;
    char *iface_name;
    char *active_filter;
    int datalink;
    int is_offline;
};

struct bedrock_writer {
    pcap_dumper_t *dumper;
};

/* internal/error.c */
void bedrock_write_err(char *errbuf, size_t errbuf_size, const char *msg);

/* internal/string.c */
char *bedrock_dup_string(const char *src);

/* interfaces/format_addr.c */
int bedrock_format_sockaddr(const struct sockaddr *sa, char *buf, size_t buflen);

/* filter/compile.c */
bedrock_status_t bedrock_compile_bpf(pcap_t *handle,
                                     const char *filter_expr,
                                     bpf_u_int32 netmask,
                                     struct bpf_program *out_prog,
                                     char *errbuf,
                                     size_t errbuf_size);

/* capture/packet.c */
void bedrock_fill_packet(const struct pcap_pkthdr *hdr,
                         const u_char *bytes,
                         bedrock_packet_t *out);

#endif /* BEDROCK_INTERNAL_H */
