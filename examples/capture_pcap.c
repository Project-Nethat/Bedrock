/* Minimal standalone example: open a live interface (or .pcap with --file),
   apply an optional BPF filter, print packet headers, and optionally save to .pcap. */

#include "bedrock.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct app_ctx {
    int count;
    bedrock_writer_t *writer;
} app_ctx_t;

static void on_packet(const bedrock_packet_t *pkt, void *user_data) {
    app_ctx_t *ctx = (app_ctx_t *)user_data;
    ctx->count++;
    printf("[%d] ts=%llu us  cap=%u  wire=%u\n",
           ctx->count,
           (unsigned long long)pkt->timestamp_us,
           pkt->captured_len,
           pkt->wire_len);

    if (ctx->writer != NULL) {
        char err[BEDROCK_ERRBUF_SIZE];
        if (bedrock_writer_write(ctx->writer, pkt, err, sizeof(err)) != BEDROCK_OK) {
            fprintf(stderr, "write error: %s\n", err);
        }
    }
}

int main(int argc, char **argv) {
    if (argc < 2) {
        printf("Usage:\n"
               "  %s <iface> [max_packets] [bpf_filter] [out.pcap]\n"
               "  %s --file <in.pcap> [max_packets] [bpf_filter] [out.pcap]\n",
               argv[0], argv[0]);
        return 1;
    }

    int is_file = (strcmp(argv[1], "--file") == 0);
    int arg_idx = is_file ? 2 : 1;
    if (arg_idx >= argc) {
        fprintf(stderr, "Error: missing source name.\n");
        return 1;
    }

    const char *source = argv[arg_idx];
    int max_pkts = (argc > arg_idx + 1) ? atoi(argv[arg_idx + 1]) : 5;
    const char *filter = (argc > arg_idx + 2) ? argv[arg_idx + 2] : "";
    const char *out_path = (argc > arg_idx + 3) ? argv[arg_idx + 3] : NULL;

    char err[BEDROCK_ERRBUF_SIZE];
    bedrock_session_t *session = NULL;
    bedrock_status_t st = is_file
        ? bedrock_open_file(source, &session, err, sizeof(err))
        : bedrock_open(source, NULL, &session, err, sizeof(err));
    if (st != BEDROCK_OK) {
        fprintf(stderr, "open failed (%s): %s\n", bedrock_strerror(st), err);
        return 1;
    }

    printf("Opened %s (datalink=%s)\n", source, bedrock_session_datalink_name(session));

    if (filter[0] != '\0') {
        st = bedrock_set_filter(session, filter, err, sizeof(err));
        if (st != BEDROCK_OK) {
            fprintf(stderr, "filter failed (%s): %s\n", bedrock_strerror(st), err);
            bedrock_close(session);
            return 1;
        }
    }

    app_ctx_t ctx = {0, NULL};
    if (out_path != NULL) {
        st = bedrock_writer_open(session, out_path, &ctx.writer, err, sizeof(err));
        if (st != BEDROCK_OK) {
            fprintf(stderr, "writer failed (%s): %s\n", bedrock_strerror(st), err);
            bedrock_close(session);
            return 1;
        }
    }

    st = bedrock_capture(session, max_pkts, on_packet, &ctx, err, sizeof(err));
    if (st != BEDROCK_OK) {
        fprintf(stderr, "capture error (%s): %s\n", bedrock_strerror(st), err);
    }

    printf("Done. Captured %d packet(s).\n", ctx.count);
    bedrock_writer_close(ctx.writer);
    bedrock_close(session);
    return (st == BEDROCK_OK) ? 0 : 1;
}
