#ifndef BEDROCK_INTERNAL_H
#define BEDROCK_INTERNAL_H

/* Expose BSD/POSIX types (u_char, u_int, u_short) required by <pcap/pcap.h>
   when compiling with strict ISO C flags (-std=c11). */
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "bedrock.h"

#include <pcap/pcap.h>
#include <stdatomic.h>
#include <stddef.h>
#include <sys/socket.h>

/* Default live-capture settings returned by bedrock_config_default(). */
#define BEDROCK_DEFAULT_SNAPLEN     65535 /* Full Ethernet/Wi-Fi frame size */
#define BEDROCK_DEFAULT_PROMISCUOUS 1     /* Capture all traffic visible on link */
#define BEDROCK_DEFAULT_TIMEOUT_MS  1000  /* 1s read buffer timeout for responsive stop */

/* Concrete definition of the opaque bedrock_session_t handle.
   Keeping it here prevents callers from depending on libpcap headers. */
struct bedrock_session {
    pcap_t *handle;      /* Underlying libpcap live or offline handle */
    char *iface_name;    /* Heap-owned interface name or .pcap file path */
    char *active_filter; /* Heap-owned copy of active BPF filter (NULL = none) */
    int datalink;               /* Cached libpcap link-layer type (e.g. DLT_EN10MB) */
    int is_offline;             /* 1 when opened via bedrock_open_file(), 0 for live NIC */
    int timeout_ms;             /* Configured read timeout in milliseconds */
    atomic_int stop_requested;  /* Set by bedrock_stop() to interrupt poll() in bedrock_next() */
};

/* Concrete definition of the opaque bedrock_writer_t handle. */
struct bedrock_writer {
    pcap_dumper_t *dumper; /* libpcap output handle bound to a session's datalink */
};

/* internal/error.c — safe error-message formatting helper */
void bedrock_write_err(char *errbuf, size_t errbuf_size, const char *msg);

/* internal/string.c — portable heap string duplication helper */
char *bedrock_dup_string(const char *src);

/* interfaces/format_addr.c — IPv4/IPv6 sockaddr to printable string */
int bedrock_format_sockaddr(const struct sockaddr *sa, char *buf, size_t buflen);

/* filter/compile.c — shared BPF compilation helper for apply & validate */
bedrock_status_t bedrock_compile_bpf(pcap_t *handle,
                                     const char *filter_expr,
                                     bpf_u_int32 netmask,
                                     struct bpf_program *out_prog,
                                     char *errbuf,
                                     size_t errbuf_size);

/* capture/packet.c — converts libpcap header + bytes to bedrock_packet_t */
void bedrock_fill_packet(const struct pcap_pkthdr *hdr,
                         const u_char *bytes,
                         bedrock_packet_t *out);

#endif /* BEDROCK_INTERNAL_H */
