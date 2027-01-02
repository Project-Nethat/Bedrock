#include "bedrock_internal.h"

/* Carries the caller's callback + user pointer across libpcap's C handler API. */
typedef struct capture_ctx {
    bedrock_packet_cb callback;
    void *user_data;
} capture_ctx_t;

/* Adapter matching libpcap's pcap_handler signature. Converts each raw packet
   into bedrock_packet_t and forwards it to the caller's callback. */
static void pcap_dispatch_adapter(u_char *user,
                                  const struct pcap_pkthdr *hdr,
                                  const u_char *bytes) {
    capture_ctx_t *ctx = (capture_ctx_t *)user;
    bedrock_packet_t pkt;
    bedrock_fill_packet(hdr, bytes, &pkt);
    ctx->callback(&pkt, ctx->user_data);
}

/* Starts a blocking packet capture loop on session.
   Pass max_packets <= 0 to run continuously until EOF or bedrock_stop(). */
bedrock_status_t bedrock_capture(bedrock_session_t *session,
                                 int max_packets,
                                 bedrock_packet_cb callback,
                                 void *user_data,
                                 char *errbuf,
                                 size_t errbuf_size) {
    if (session == NULL || session->handle == NULL) {
        bedrock_write_err(errbuf, errbuf_size, "session must not be NULL");
        return BEDROCK_ERR_INVALID_ARG;
    }
    if (callback == NULL) {
        bedrock_write_err(errbuf, errbuf_size, "callback must not be NULL");
        return BEDROCK_ERR_INVALID_ARG;
    }

    capture_ctx_t ctx;
    ctx.callback = callback;
    ctx.user_data = user_data;

    /* In libpcap, count == 0 means "loop indefinitely until break or EOF". */
    int count = (max_packets <= 0) ? 0 : max_packets;
    int rc = pcap_loop(session->handle, count, pcap_dispatch_adapter, (u_char *)&ctx);

    /* Both natural completion (0) and graceful bedrock_stop() (PCAP_ERROR_BREAK) succeed. */
    if (rc == 0 || rc == PCAP_ERROR_BREAK) {
        return BEDROCK_OK;
    }

    bedrock_write_err(errbuf, errbuf_size, pcap_geterr(session->handle));
    return BEDROCK_ERR_PCAP;
}

/* Signals an active bedrock_capture() or bedrock_next() call to stop promptly.
   Safe to invoke from a POSIX signal handler or another thread, and safe on NULL. */
void bedrock_stop(bedrock_session_t *session) {
    if (session == NULL || session->handle == NULL) {
        return;
    }
    atomic_store(&session->stop_requested, 1);
    pcap_breakloop(session->handle);
}
