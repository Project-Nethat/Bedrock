#include "bedrock_internal.h"

#ifdef __linux__
#include <errno.h>
#include <poll.h>
#endif

/* Pull-style alternative to bedrock_capture(): reads exactly one packet.
   Returns BEDROCK_OK on packet, BEDROCK_TIMEOUT if the read timer expired,
   BEDROCK_EOF when stopped via bedrock_stop(), or a negative error code. */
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

    /* Zero output fields so callers don't see stale data on timeout/EOF/error. */
    out_packet->timestamp_us = 0;
    out_packet->captured_len = 0;
    out_packet->wire_len = 0;
    out_packet->data = NULL;

    if (atomic_load(&session->stop_requested) != 0) {
        return BEDROCK_EOF;
    }

#ifdef __linux__
    /* On Linux, poll() the selectable fd in short 100 ms slices before calling
       pcap_next_ex(). Devices like bluetooth0 block inside recvmsg() and ignore
       pcap_breakloop(), so this guarantees bedrock_stop() wakes within 100 ms. */
    if (!session->is_offline) {
        int fd = pcap_get_selectable_fd(session->handle);
        if (fd >= 0) {
            int remaining = (session->timeout_ms > 0) ? session->timeout_ms : 1000;
            while (remaining > 0) {
                if (atomic_load(&session->stop_requested) != 0) {
                    return BEDROCK_EOF;
                }
                int slice = (remaining > 100) ? 100 : remaining;
                struct pollfd pfd;
                pfd.fd = fd;
                pfd.events = POLLIN;
                pfd.revents = 0;
                int prc = poll(&pfd, 1, slice);
                if (prc > 0) {
                    break; /* Ready to read without blocking */
                }
                if (prc < 0) {
                    if (errno == EINTR) continue;
                    break; /* Fall through to pcap_next_ex for error reporting */
                }
                remaining -= slice;
            }
            if (atomic_load(&session->stop_requested) != 0) {
                return BEDROCK_EOF;
            }
            if (remaining <= 0) {
                return BEDROCK_TIMEOUT;
            }
        }
    }
#endif

    struct pcap_pkthdr *hdr = NULL;
    const u_char *bytes = NULL;
    int rc = pcap_next_ex(session->handle, &hdr, &bytes);

    if (rc == 1) {
        bedrock_fill_packet(hdr, bytes, out_packet);
        return BEDROCK_OK;
    }
    if (rc == 0) {
        return BEDROCK_TIMEOUT; /* No packet arrived within timeout_ms */
    }
    /* pcap_next_ex() returns PCAP_ERROR_BREAK when bedrock_stop() was called
       or when an offline .pcap file reaches EOF (depending on libpcap version). */
    if (rc == PCAP_ERROR_BREAK) {
        return BEDROCK_EOF;
    }

    bedrock_write_err(errbuf, errbuf_size, pcap_geterr(session->handle));
    return BEDROCK_ERR_PCAP;
}
