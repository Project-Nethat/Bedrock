#include "bedrock.h"

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* Minimal classic PCAP file headers (little-endian). */
typedef struct pcap_file_hdr {
    uint32_t magic_number;
    uint16_t version_major;
    uint16_t version_minor;
    int32_t  thiszone;
    uint32_t sigfigs;
    uint32_t snaplen;
    uint32_t network; /* 1 = DLT_EN10MB (Ethernet) */
} pcap_file_hdr_t;

typedef struct pcap_rec_hdr {
    uint32_t ts_sec;
    uint32_t ts_usec;
    uint32_t incl_len;
    uint32_t orig_len;
} pcap_rec_hdr_t;

static void write_synthetic_frame(FILE *fp,
                                  uint32_t ts_sec,
                                  uint32_t ts_usec,
                                  uint8_t ip_proto,
                                  uint16_t dst_port,
                                  const char *payload) {
    size_t payload_len = strlen(payload);
    size_t l4_len = (ip_proto == 17) ? 8 : 20; /* UDP=8, TCP=20 */
    size_t ip_len = 20 + l4_len + payload_len;
    size_t frame_len = 14 + ip_len;

    uint8_t frame[256];
    memset(frame, 0, sizeof(frame));
    assert(frame_len <= sizeof(frame));

    /* Ethernet header (14 bytes): EtherType = IPv4 (0x0800) */
    frame[12] = 0x08;
    frame[13] = 0x00;

    /* IPv4 header (20 bytes) */
    uint8_t *ip = frame + 14;
    ip[0] = 0x45; /* Version 4, IHL 5 (20 bytes) */
    ip[2] = (uint8_t)((ip_len >> 8) & 0xff);
    ip[3] = (uint8_t)(ip_len & 0xff);
    ip[8] = 64;       /* TTL */
    ip[9] = ip_proto; /* 6 = TCP, 17 = UDP */
    ip[12] = 127; ip[13] = 0; ip[14] = 0; ip[15] = 1; /* 127.0.0.1 */
    ip[16] = 127; ip[17] = 0; ip[18] = 0; ip[19] = 1; /* 127.0.0.1 */

    /* L4 header */
    uint8_t *l4 = ip + 20;
    l4[0] = 0xc0; l4[1] = 0x00; /* src port 49152 */
    l4[2] = (uint8_t)((dst_port >> 8) & 0xff);
    l4[3] = (uint8_t)(dst_port & 0xff);

    if (ip_proto == 17) {
        size_t udp_len = 8 + payload_len;
        l4[4] = (uint8_t)((udp_len >> 8) & 0xff);
        l4[5] = (uint8_t)(udp_len & 0xff);
    } else {
        l4[12] = 0x50; /* TCP data offset = 5 (20 bytes) */
    }

    memcpy(l4 + l4_len, payload, payload_len);

    pcap_rec_hdr_t rec;
    rec.ts_sec = ts_sec;
    rec.ts_usec = ts_usec;
    rec.incl_len = (uint32_t)frame_len;
    rec.orig_len = (uint32_t)frame_len;

    assert(fwrite(&rec, sizeof(rec), 1, fp) == 1);
    assert(fwrite(frame, frame_len, 1, fp) == 1);
}

static void create_sample_pcap(const char *path) {
    FILE *fp = fopen(path, "wb");
    assert(fp != NULL);

    pcap_file_hdr_t hdr;
    hdr.magic_number = 0xa1b2c3d4u;
    hdr.version_major = 2;
    hdr.version_minor = 4;
    hdr.thiszone = 0;
    hdr.sigfigs = 0;
    hdr.snaplen = 65535;
    hdr.network = 1; /* DLT_EN10MB */
    assert(fwrite(&hdr, sizeof(hdr), 1, fp) == 1);

    /* 2 TCP packets (port 80, port 443) + 1 UDP packet (port 53) */
    write_synthetic_frame(fp, 1700000001u, 250000u, 6, 80, "GET /");
    write_synthetic_frame(fp, 1700000002u, 500000u, 17, 53, "dns?");
    write_synthetic_frame(fp, 1700000003u, 750000u, 6, 443, "tls");

    assert(fclose(fp) == 0);
}

typedef struct count_ctx {
    int count;
    bedrock_session_t *stop_session;
    int stop_after;
} count_ctx_t;

static void count_cb(const bedrock_packet_t *pkt, void *user_data) {
    count_ctx_t *ctx = (count_ctx_t *)user_data;
    assert(pkt != NULL && pkt->data != NULL && pkt->captured_len == pkt->wire_len);
    ctx->count++;
    if (ctx->stop_session != NULL && ctx->count >= ctx->stop_after) {
        bedrock_stop(ctx->stop_session);
    }
}

static void test_interfaces(void) {
    bedrock_iface_list_t list;
    char errbuf[BEDROCK_ERRBUF_SIZE];
    assert(bedrock_list_interfaces(&list, errbuf, sizeof(errbuf)) == BEDROCK_OK);
    assert(bedrock_list_interfaces(NULL, errbuf, sizeof(errbuf)) == BEDROCK_ERR_INVALID_ARG);
    bedrock_free_interfaces(&list);
    bedrock_free_interfaces(&list); /* Double-free must be a safe no-op */
    assert(list.items == NULL && list.count == 0);
    printf("[PASS] test_interfaces\n");
}

static void test_invalid_args(void) {
    char errbuf[BEDROCK_ERRBUF_SIZE];
    bedrock_session_t *session = NULL;
    assert(bedrock_open("", NULL, &session, errbuf, sizeof(errbuf)) == BEDROCK_ERR_INVALID_ARG);
    assert(bedrock_open_file("/tmp/bedrock_definitely_missing.pcap",
                             &session, errbuf, sizeof(errbuf)) == BEDROCK_ERR_NOT_FOUND);
    assert(bedrock_validate_filter("tcp port 80", errbuf, sizeof(errbuf)) == BEDROCK_OK);
    assert(bedrock_validate_filter("bad filter syntax", errbuf, sizeof(errbuf)) == BEDROCK_ERR_FILTER);
    printf("[PASS] test_invalid_args\n");
}

static void test_offline_capture_filter_and_roundtrip(void) {
    const char *src_path = "build/test_sample.pcap";
    const char *dst_path = "build/test_filtered.pcap";
    char errbuf[BEDROCK_ERRBUF_SIZE];
    bedrock_session_t *session = NULL;

    create_sample_pcap(src_path);

    /* 1. Full read via bedrock_capture() */
    assert(bedrock_open_file(src_path, &session, errbuf, sizeof(errbuf)) == BEDROCK_OK);
    assert(strcmp(bedrock_session_iface(session), src_path) == 0);
    assert(strcmp(bedrock_session_datalink_name(session), "EN10MB") == 0);

    count_ctx_t ctx = {0, NULL, 0};
    assert(bedrock_capture(session, 0, count_cb, &ctx, errbuf, sizeof(errbuf)) == BEDROCK_OK);
    assert(ctx.count == 3);
    bedrock_close(session);

    /* 2. Mid-stream stop via bedrock_stop() */
    assert(bedrock_open_file(src_path, &session, errbuf, sizeof(errbuf)) == BEDROCK_OK);
    count_ctx_t stop_ctx = {0, session, 2};
    assert(bedrock_capture(session, 0, count_cb, &stop_ctx, errbuf, sizeof(errbuf)) == BEDROCK_OK);
    assert(stop_ctx.count == 2);
    bedrock_close(session);

    /* 3. BPF filtering ("tcp") + invalid filter preserves active filter + write filtered output */
    assert(bedrock_open_file(src_path, &session, errbuf, sizeof(errbuf)) == BEDROCK_OK);
    assert(bedrock_set_filter(session, "tcp", errbuf, sizeof(errbuf)) == BEDROCK_OK);
    assert(strcmp(bedrock_session_filter(session), "tcp") == 0);
    assert(bedrock_set_filter(session, "invalid(((filter", errbuf, sizeof(errbuf)) == BEDROCK_ERR_FILTER);
    assert(strcmp(bedrock_session_filter(session), "tcp") == 0);

    bedrock_writer_t *writer = NULL;
    assert(bedrock_writer_open(session, dst_path, &writer, errbuf, sizeof(errbuf)) == BEDROCK_OK);

    bedrock_packet_t pkt;
    int written = 0;
    bedrock_status_t st;
    while ((st = bedrock_next(session, &pkt, errbuf, sizeof(errbuf))) == BEDROCK_OK) {
        assert(bedrock_writer_write(writer, &pkt, errbuf, sizeof(errbuf)) == BEDROCK_OK);
        written++;
    }
    assert(st == BEDROCK_EOF);
    assert(written == 2);

    bedrock_writer_close(writer);
    bedrock_close(session);

    /* 4. Re-open written file and verify exact timestamps & count */
    assert(bedrock_open_file(dst_path, &session, errbuf, sizeof(errbuf)) == BEDROCK_OK);
    assert(bedrock_next(session, &pkt, errbuf, sizeof(errbuf)) == BEDROCK_OK);
    assert(pkt.timestamp_us == 1700000001250000ULL);
    assert(bedrock_next(session, &pkt, errbuf, sizeof(errbuf)) == BEDROCK_OK);
    assert(pkt.timestamp_us == 1700000003750000ULL);
    assert(bedrock_next(session, &pkt, errbuf, sizeof(errbuf)) == BEDROCK_EOF);
    bedrock_close(session);

    /* 5. Clear filter with "" matches all 3 packets again */
    assert(bedrock_open_file(src_path, &session, errbuf, sizeof(errbuf)) == BEDROCK_OK);
    assert(bedrock_set_filter(session, "udp port 53", errbuf, sizeof(errbuf)) == BEDROCK_OK);
    assert(bedrock_set_filter(session, "", errbuf, sizeof(errbuf)) == BEDROCK_OK);
    assert(bedrock_session_filter(session) == NULL);

    count_ctx_t clear_ctx = {0, NULL, 0};
    assert(bedrock_capture(session, 0, count_cb, &clear_ctx, errbuf, sizeof(errbuf)) == BEDROCK_OK);
    assert(clear_ctx.count == 3);
    bedrock_close(session);

    remove(src_path);
    remove(dst_path);
    printf("[PASS] test_offline_capture_filter_and_roundtrip\n");
}

static void test_rfkill(void) {
    char errbuf[BEDROCK_ERRBUF_SIZE];
    bedrock_rfkill_list_t list;

    assert(bedrock_list_rfkill(NULL, errbuf, sizeof(errbuf)) == BEDROCK_ERR_INVALID_ARG);
    bedrock_status_t st = bedrock_list_rfkill(&list, errbuf, sizeof(errbuf));
    assert(st == BEDROCK_OK || st == BEDROCK_ERR_UNSUPPORTED);
    bedrock_free_rfkill(&list);
    bedrock_free_rfkill(NULL);

    assert(bedrock_set_rfkill(NULL, 0, errbuf, sizeof(errbuf)) == BEDROCK_ERR_INVALID_ARG);
    assert(bedrock_set_rfkill("", 0, errbuf, sizeof(errbuf)) == BEDROCK_ERR_INVALID_ARG);
    assert(bedrock_set_rfkill("invalid_target_xyz", 0, errbuf, sizeof(errbuf)) == BEDROCK_ERR_INVALID_ARG);
    printf("[PASS] test_rfkill\n");
}

int main(void) {
    test_interfaces();
    test_invalid_args();
    test_offline_capture_filter_and_roundtrip();
    test_rfkill();
    printf("All Bedrock tests passed!\n");
    return 0;
}
