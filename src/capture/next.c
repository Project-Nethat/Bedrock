#include "bedrock_internal.h"

bedrock_status_t bedrock_next(bedrock_session_t *session,
                              bedrock_packet_t *out_packet,
                              char *errbuf,
                              size_t errbuf_size) {
    if (session == NULL || session->handle == NULL) {
        bedrock_write_err(errbuf, errbuf_size, "session must not be NULL");
        return BEDROCK_ERR_INVALID_ARG;
    }
    if (out_packet == NULL) {
        bedrock_write_err(errbuf, errbuf_size, "out_packet must not be NULL");
        return BEDROCK_ERR_INVALID_ARG;
    }

    out_packet->timestamp_us = 0;
    out_packet->captured_len = 0;
    out_packet->wire_len = 0;
    out_packet->data = NULL;

    struct pcap_pkthdr *hdr = NULL;
    const u_char *bytes = NULL;
    int rc = pcap_next_ex(session->handle, &hdr, &bytes);

    if (rc == 1) {
        bedrock_fill_packet(hdr, bytes, out_packet);
        return BEDROCK_OK;
    }
    if (rc == 0) {
        return BEDROCK_TIMEOUT;
    }
    if (rc == PCAP_ERROR_BREAK) {
        return BEDROCK_EOF;
    }

    bedrock_write_err(errbuf, errbuf_size, pcap_geterr(session->handle));
    return BEDROCK_ERR_PCAP;
}
