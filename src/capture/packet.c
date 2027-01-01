#include "bedrock_internal.h"

/* Converts libpcap's packet metadata and borrowed byte pointer into Bedrock's
   platform-neutral bedrock_packet_t struct. `out->data` is NOT copied; it stays
   valid only for the duration of the callback or until the next read/close. */
void bedrock_fill_packet(const struct pcap_pkthdr *hdr,
                         const u_char *bytes,
                         bedrock_packet_t *out) {
    /* Flatten (seconds, microseconds) into one 64-bit microsecond timestamp. */
    out->timestamp_us = (uint64_t)hdr->ts.tv_sec * 1000000ULL +
                        (uint64_t)hdr->ts.tv_usec;
    out->captured_len = (uint32_t)hdr->caplen; /* Bytes actually present in `bytes` */
    out->wire_len = (uint32_t)hdr->len;        /* Original length on the wire */
    out->data = (const uint8_t *)bytes;
}
