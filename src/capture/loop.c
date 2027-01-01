#include "bedrock_internal.h"

typedef struct capture_ctx {
    bedrock_packet_cb callback;
    void *user_data;
} capture_ctx_t;

static void pcap_dispatch_adapter(u_char *user,
                                  const struct pcap_pkthdr *hdr,
                                  const u_char *bytes) {
    capture_ctx_t *ctx = (capture_ctx_t *)user;
    bedrock_packet_t pkt;
    bedrock_fill_packet(hdr, bytes, &pkt);
    ctx->callback(&pkt, ctx->user_data);
}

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

    int count = (max_packets <= 0) ? 0 : max_packets;
    int rc = pcap_loop(session->handle, count, pcap_dispatch_adapter, (u_char *)&ctx);
    if (rc == 0 || rc == PCAP_ERROR_BREAK) {
        return BEDROCK_OK;
    }

    bedrock_write_err(errbuf, errbuf_size, pcap_geterr(session->handle));
    return BEDROCK_ERR_PCAP;
}

void bedrock_stop(bedrock_session_t *session) {
    if (session == NULL || session->handle == NULL) {
        return;
    }
    pcap_breakloop(session->handle);
}
