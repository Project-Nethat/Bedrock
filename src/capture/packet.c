#include "bedrock_internal.h"

void bedrock_fill_packet(const struct pcap_pkthdr *hdr,
                         const u_char *bytes,
                         bedrock_packet_t *out) {
    out->timestamp_us = (uint64_t)hdr->ts.tv_sec * 1000000ULL +
                        (uint64_t)hdr->ts.tv_usec;
    out->captured_len = (uint32_t)hdr->caplen;
    out->wire_len = (uint32_t)hdr->len;
    out->data = (const uint8_t *)bytes;
}
