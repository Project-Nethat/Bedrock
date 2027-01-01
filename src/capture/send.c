#include "bedrock_internal.h"

#include <stdio.h>

/* Transmits a raw link-layer packet frame onto a live interface using
   libpcap's pcap_inject(). Works on Ethernet, loopback, dummy, veth, and
   Wi-Fi monitor-mode interfaces (when permissions allow). */
bedrock_status_t bedrock_send(bedrock_session_t *session,
                              const uint8_t *data,
                              size_t len,
                              char *errbuf,
                              size_t errbuf_size) {
    if (session == NULL || session->handle == NULL) {
        bedrock_write_err(errbuf, errbuf_size, "session must not be NULL");
        return BEDROCK_ERR_INVALID_ARG;
    }
    if (session->is_offline) {
        bedrock_write_err(errbuf, errbuf_size, "cannot inject packets onto an offline .pcap session");
        return BEDROCK_ERR_INVALID_ARG;
    }
    if (data == NULL || len == 0) {
        bedrock_write_err(errbuf, errbuf_size, "packet data must not be NULL or empty");
        return BEDROCK_ERR_INVALID_ARG;
    }

    int sent = pcap_inject(session->handle, data, len);
    if (sent == PCAP_ERROR || sent < 0) {
        bedrock_write_err(errbuf, errbuf_size, pcap_geterr(session->handle));
        return BEDROCK_ERR_PCAP;
    }
    if ((size_t)sent != len) {
        char msg[128];
        snprintf(msg, sizeof(msg), "short packet inject: sent %d of %zu bytes", sent, len);
        bedrock_write_err(errbuf, errbuf_size, msg);
        return BEDROCK_ERR_PCAP;
    }

    return BEDROCK_OK;
}
