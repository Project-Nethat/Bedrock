#define _DEFAULT_SOURCE

#include "bedrock.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <pcap/pcap.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>

#define BEDROCK_DEFAULT_SNAPLEN     65535
#define BEDROCK_DEFAULT_PROMISCUOUS 1
#define BEDROCK_DEFAULT_TIMEOUT_MS  1000

struct bedrock_session {
    pcap_t *handle;
    char *iface_name;
    char *active_filter;
    int datalink;
    int is_offline;
};

struct bedrock_writer {
    pcap_dumper_t *dumper;
};

static void write_err(char *errbuf, size_t errbuf_size, const char *msg) {
    if (errbuf == NULL || errbuf_size == 0) {
        return;
    }
    snprintf(errbuf, errbuf_size, "%s", (msg != NULL) ? msg : "unknown error");
}

static char *dup_string(const char *src) {
    if (src == NULL) {
        return NULL;
    }
    size_t len = strlen(src) + 1;
    char *copy = malloc(len);
    if (copy == NULL) {
        return NULL;
    }
    memcpy(copy, src, len);
    return copy;
}

static int format_sockaddr(const struct sockaddr *sa, char *buf, size_t buflen) {
    if (sa == NULL || buf == NULL || buflen == 0) {
        return 0;
    }

    if (sa->sa_family == AF_INET) {
        const struct sockaddr_in *in = (const struct sockaddr_in *)sa;
        return inet_ntop(AF_INET, &in->sin_addr, buf, (socklen_t)buflen) != NULL;
    }

    if (sa->sa_family == AF_INET6) {
        const struct sockaddr_in6 *in6 = (const struct sockaddr_in6 *)sa;
        return inet_ntop(AF_INET6, &in6->sin6_addr, buf, (socklen_t)buflen) != NULL;
    }

    /* Ignore non-IP addresses (e.g. link-layer AF_PACKET entries). */
    return 0;
}

static bedrock_status_t collect_addresses(const pcap_addr_t *addr_list,
                                          char ***out_addrs,
                                          size_t *out_count) {
    char tmp[INET6_ADDRSTRLEN];
    size_t count = 0;

    /* Pass 1: count valid IPv4/IPv6 addresses. */
    for (const pcap_addr_t *a = addr_list; a != NULL; a = a->next) {
        if (format_sockaddr(a->addr, tmp, sizeof(tmp))) {
            count++;
        }
    }

    if (count == 0) {
        *out_addrs = NULL;
        *out_count = 0;
        return BEDROCK_OK;
    }

    char **addrs = calloc(count, sizeof(*addrs));
    if (addrs == NULL) {
        return BEDROCK_ERR_NOMEM;
    }

    /* Pass 2: format and copy each address string. */
    size_t idx = 0;
    for (const pcap_addr_t *a = addr_list; a != NULL; a = a->next) {
        if (!format_sockaddr(a->addr, tmp, sizeof(tmp))) {
            continue;
        }
        addrs[idx] = dup_string(tmp);
        if (addrs[idx] == NULL) {
            for (size_t i = 0; i < idx; i++) {
                free(addrs[i]);
            }
            free(addrs);
            return BEDROCK_ERR_NOMEM;
        }
        idx++;
    }

    *out_addrs = addrs;
    *out_count = count;
    return BEDROCK_OK;
}

const char *bedrock_strerror(bedrock_status_t status) {
    switch (status) {
        case BEDROCK_EOF:
            return "end of stream";
        case BEDROCK_TIMEOUT:
            return "timeout";
        case BEDROCK_OK:
            return "ok";
        case BEDROCK_ERR_INVALID_ARG:
            return "invalid argument";
        case BEDROCK_ERR_NOMEM:
            return "out of memory";
        case BEDROCK_ERR_PCAP:
            return "libpcap error";
        case BEDROCK_ERR_NOT_FOUND:
            return "resource not found";
        case BEDROCK_ERR_PERMISSION:
            return "permission denied";
        case BEDROCK_ERR_FILTER:
            return "invalid filter expression";
        default:
            return "unknown error";
    }
}

bedrock_status_t bedrock_list_interfaces(bedrock_iface_list_t *out_list,
                                         char *errbuf,
                                         size_t errbuf_size) {
    if (out_list == NULL) {
        write_err(errbuf, errbuf_size, "out_list must not be NULL");
        return BEDROCK_ERR_INVALID_ARG;
    }

    out_list->items = NULL;
    out_list->count = 0;

    pcap_if_t *alldevs = NULL;
    char pcap_errbuf[PCAP_ERRBUF_SIZE];

    if (pcap_findalldevs(&alldevs, pcap_errbuf) == -1) {
        write_err(errbuf, errbuf_size, pcap_errbuf);
        return BEDROCK_ERR_PCAP;
    }

    size_t count = 0;
    for (const pcap_if_t *d = alldevs; d != NULL; d = d->next) {
        count++;
    }

    if (count == 0) {
        pcap_freealldevs(alldevs);
        return BEDROCK_OK;
    }

    bedrock_iface_t *items = calloc(count, sizeof(*items));
    if (items == NULL) {
        pcap_freealldevs(alldevs);
        write_err(errbuf, errbuf_size, "failed to allocate interface array");
        return BEDROCK_ERR_NOMEM;
    }

    out_list->items = items;
    out_list->count = count;

    size_t idx = 0;
    for (const pcap_if_t *d = alldevs; d != NULL; d = d->next, idx++) {
        items[idx].name = dup_string(d->name);
        if (items[idx].name == NULL) {
            pcap_freealldevs(alldevs);
            bedrock_free_interfaces(out_list);
            write_err(errbuf, errbuf_size, "failed to copy interface name");
            return BEDROCK_ERR_NOMEM;
        }

        if (d->description != NULL) {
            items[idx].description = dup_string(d->description);
            if (items[idx].description == NULL) {
                pcap_freealldevs(alldevs);
                bedrock_free_interfaces(out_list);
                write_err(errbuf, errbuf_size, "failed to copy interface description");
                return BEDROCK_ERR_NOMEM;
            }
        }

        items[idx].is_loopback = (d->flags & PCAP_IF_LOOPBACK) != 0;
        items[idx].is_up = (d->flags & PCAP_IF_UP) != 0;
        items[idx].is_running = (d->flags & PCAP_IF_RUNNING) != 0;

        bedrock_status_t st = collect_addresses(d->addresses,
                                                &items[idx].addresses,
                                                &items[idx].address_count);
        if (st != BEDROCK_OK) {
            pcap_freealldevs(alldevs);
            bedrock_free_interfaces(out_list);
            write_err(errbuf, errbuf_size, "failed to copy interface addresses");
            return st;
        }
    }

    pcap_freealldevs(alldevs);
    return BEDROCK_OK;
}

void bedrock_free_interfaces(bedrock_iface_list_t *list) {
    if (list == NULL) {
        return;
    }

    for (size_t i = 0; i < list->count; i++) {
        free(list->items[i].name);
        free(list->items[i].description);
        for (size_t j = 0; j < list->items[i].address_count; j++) {
            free(list->items[i].addresses[j]);
        }
        free(list->items[i].addresses);
    }

    free(list->items);
    list->items = NULL;
    list->count = 0;
}

bedrock_config_t bedrock_config_default(void) {
    bedrock_config_t cfg;
    cfg.snaplen = BEDROCK_DEFAULT_SNAPLEN;
    cfg.promiscuous = BEDROCK_DEFAULT_PROMISCUOUS;
    cfg.timeout_ms = BEDROCK_DEFAULT_TIMEOUT_MS;
    return cfg;
}

static bedrock_status_t map_activate_error(int rc) {
    switch (rc) {
        case PCAP_ERROR_NO_SUCH_DEVICE:
            return BEDROCK_ERR_NOT_FOUND;
        case PCAP_ERROR_PERM_DENIED:
            return BEDROCK_ERR_PERMISSION;
        default:
            return BEDROCK_ERR_PCAP;
    }
}

bedrock_status_t bedrock_open(const char *iface_name,
                              const bedrock_config_t *config,
                              bedrock_session_t **out_session,
                              char *errbuf,
                              size_t errbuf_size) {
    if (out_session == NULL) {
        write_err(errbuf, errbuf_size, "out_session must not be NULL");
        return BEDROCK_ERR_INVALID_ARG;
    }
    *out_session = NULL;

    if (iface_name == NULL || iface_name[0] == '\0') {
        write_err(errbuf, errbuf_size, "iface_name must not be empty");
        return BEDROCK_ERR_INVALID_ARG;
    }

    bedrock_config_t cfg = (config != NULL) ? *config : bedrock_config_default();
    if (cfg.snaplen <= 0) {
        write_err(errbuf, errbuf_size, "snaplen must be positive");
        return BEDROCK_ERR_INVALID_ARG;
    }
    if (cfg.timeout_ms < 0) {
        write_err(errbuf, errbuf_size, "timeout_ms must be non-negative");
        return BEDROCK_ERR_INVALID_ARG;
    }

    bedrock_session_t *session = calloc(1, sizeof(*session));
    if (session == NULL) {
        write_err(errbuf, errbuf_size, "failed to allocate capture session");
        return BEDROCK_ERR_NOMEM;
    }

    session->iface_name = dup_string(iface_name);
    if (session->iface_name == NULL) {
        free(session);
        write_err(errbuf, errbuf_size, "failed to copy interface name");
        return BEDROCK_ERR_NOMEM;
    }

    char pcap_errbuf[PCAP_ERRBUF_SIZE];
    pcap_t *handle = pcap_create(iface_name, pcap_errbuf);
    if (handle == NULL) {
        write_err(errbuf, errbuf_size, pcap_errbuf);
        free(session->iface_name);
        free(session);
        return BEDROCK_ERR_PCAP;
    }

    if (pcap_set_snaplen(handle, cfg.snaplen) != 0 ||
        pcap_set_promisc(handle, cfg.promiscuous != 0) != 0 ||
        pcap_set_timeout(handle, cfg.timeout_ms) != 0) {
        write_err(errbuf, errbuf_size, pcap_geterr(handle));
        pcap_close(handle);
        free(session->iface_name);
        free(session);
        return BEDROCK_ERR_PCAP;
    }

    int rc = pcap_activate(handle);
    if (rc < 0) {
        write_err(errbuf, errbuf_size, pcap_statustostr(rc));
        pcap_close(handle);
        free(session->iface_name);
        free(session);
        return map_activate_error(rc);
    }

    session->handle = handle;
    session->datalink = pcap_datalink(handle);
    *out_session = session;
    return BEDROCK_OK;
}

void bedrock_close(bedrock_session_t *session) {
    if (session == NULL) {
        return;
    }
    if (session->handle != NULL) {
        pcap_close(session->handle);
    }
    free(session->active_filter);
    free(session->iface_name);
    free(session);
}

const char *bedrock_session_iface(const bedrock_session_t *session) {
    if (session == NULL) {
        return NULL;
    }
    return session->iface_name;
}

const char *bedrock_session_datalink_name(const bedrock_session_t *session) {
    if (session == NULL) {
        return NULL;
    }
    const char *name = pcap_datalink_val_to_name(session->datalink);
    return (name != NULL) ? name : "unknown";
}

const char *bedrock_session_filter(const bedrock_session_t *session) {
    if (session == NULL) {
        return NULL;
    }
    return session->active_filter;
}

static bedrock_status_t compile_bpf(pcap_t *handle,
                                    const char *filter_expr,
                                    bpf_u_int32 netmask,
                                    struct bpf_program *out_prog,
                                    char *errbuf,
                                    size_t errbuf_size) {
    if (pcap_compile(handle, out_prog, filter_expr, 1, netmask) == -1) {
        write_err(errbuf, errbuf_size, pcap_geterr(handle));
        return BEDROCK_ERR_FILTER;
    }
    return BEDROCK_OK;
}

bedrock_status_t bedrock_set_filter(bedrock_session_t *session,
                                    const char *filter_expr,
                                    char *errbuf,
                                    size_t errbuf_size) {
    if (session == NULL || session->handle == NULL) {
        write_err(errbuf, errbuf_size, "session must not be NULL");
        return BEDROCK_ERR_INVALID_ARG;
    }
    if (filter_expr == NULL) {
        write_err(errbuf, errbuf_size, "filter_expr must not be NULL");
        return BEDROCK_ERR_INVALID_ARG;
    }

    /* Best-effort netmask lookup for live captures; offline files don't need it. */
    bpf_u_int32 net = 0;
    bpf_u_int32 mask = PCAP_NETMASK_UNKNOWN;
    if (!session->is_offline) {
        char lookup_err[PCAP_ERRBUF_SIZE];
        if (pcap_lookupnet(session->iface_name, &net, &mask, lookup_err) == -1) {
            mask = PCAP_NETMASK_UNKNOWN;
        }
    }

    /* Copy the new filter string first so failures leave active_filter intact. */
    char *new_filter = NULL;
    if (filter_expr[0] != '\0') {
        new_filter = dup_string(filter_expr);
        if (new_filter == NULL) {
            write_err(errbuf, errbuf_size, "failed to copy filter expression");
            return BEDROCK_ERR_NOMEM;
        }
    }

    struct bpf_program prog;
    bedrock_status_t st = compile_bpf(session->handle, filter_expr, mask,
                                      &prog, errbuf, errbuf_size);
    if (st != BEDROCK_OK) {
        free(new_filter);
        return st;
    }

    if (pcap_setfilter(session->handle, &prog) == -1) {
        write_err(errbuf, errbuf_size, pcap_geterr(session->handle));
        pcap_freecode(&prog);
        free(new_filter);
        return BEDROCK_ERR_FILTER;
    }

    pcap_freecode(&prog);
    free(session->active_filter);
    session->active_filter = new_filter;
    return BEDROCK_OK;
}

bedrock_status_t bedrock_validate_filter(const char *filter_expr,
                                         char *errbuf,
                                         size_t errbuf_size) {
    if (filter_expr == NULL) {
        write_err(errbuf, errbuf_size, "filter_expr must not be NULL");
        return BEDROCK_ERR_INVALID_ARG;
    }

    pcap_t *dead = pcap_open_dead(DLT_EN10MB, BEDROCK_DEFAULT_SNAPLEN);
    if (dead == NULL) {
        write_err(errbuf, errbuf_size, "failed to create dummy pcap handle");
        return BEDROCK_ERR_PCAP;
    }

    struct bpf_program prog;
    bedrock_status_t st = compile_bpf(dead, filter_expr, PCAP_NETMASK_UNKNOWN,
                                      &prog, errbuf, errbuf_size);
    if (st == BEDROCK_OK) {
        pcap_freecode(&prog);
    }

    pcap_close(dead);
    return st;
}

typedef struct capture_ctx {
    bedrock_packet_cb callback;
    void *user_data;
} capture_ctx_t;

static void fill_packet(const struct pcap_pkthdr *hdr,
                        const u_char *bytes,
                        bedrock_packet_t *out) {
    out->timestamp_us = (uint64_t)hdr->ts.tv_sec * 1000000ULL +
                        (uint64_t)hdr->ts.tv_usec;
    out->captured_len = (uint32_t)hdr->caplen;
    out->wire_len = (uint32_t)hdr->len;
    out->data = (const uint8_t *)bytes;
}

static void pcap_dispatch_adapter(u_char *user,
                                  const struct pcap_pkthdr *hdr,
                                  const u_char *bytes) {
    capture_ctx_t *ctx = (capture_ctx_t *)user;
    bedrock_packet_t pkt;
    fill_packet(hdr, bytes, &pkt);
    ctx->callback(&pkt, ctx->user_data);
}

bedrock_status_t bedrock_capture(bedrock_session_t *session,
                                 int max_packets,
                                 bedrock_packet_cb callback,
                                 void *user_data,
                                 char *errbuf,
                                 size_t errbuf_size) {
    if (session == NULL || session->handle == NULL) {
        write_err(errbuf, errbuf_size, "session must not be NULL");
        return BEDROCK_ERR_INVALID_ARG;
    }
    if (callback == NULL) {
        write_err(errbuf, errbuf_size, "callback must not be NULL");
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

    write_err(errbuf, errbuf_size, pcap_geterr(session->handle));
    return BEDROCK_ERR_PCAP;
}

void bedrock_stop(bedrock_session_t *session) {
    if (session == NULL || session->handle == NULL) {
        return;
    }
    pcap_breakloop(session->handle);
}

bedrock_status_t bedrock_next(bedrock_session_t *session,
                              bedrock_packet_t *out_packet,
                              char *errbuf,
                              size_t errbuf_size) {
    if (session == NULL || session->handle == NULL) {
        write_err(errbuf, errbuf_size, "session must not be NULL");
        return BEDROCK_ERR_INVALID_ARG;
    }
    if (out_packet == NULL) {
        write_err(errbuf, errbuf_size, "out_packet must not be NULL");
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
        fill_packet(hdr, bytes, out_packet);
        return BEDROCK_OK;
    }
    if (rc == 0) {
        return BEDROCK_TIMEOUT;
    }
    if (rc == PCAP_ERROR_BREAK) {
        return BEDROCK_EOF;
    }

    write_err(errbuf, errbuf_size, pcap_geterr(session->handle));
    return BEDROCK_ERR_PCAP;
}

bedrock_status_t bedrock_open_file(const char *path,
                                   bedrock_session_t **out_session,
                                   char *errbuf,
                                   size_t errbuf_size) {
    if (out_session == NULL) {
        write_err(errbuf, errbuf_size, "out_session must not be NULL");
        return BEDROCK_ERR_INVALID_ARG;
    }
    *out_session = NULL;

    if (path == NULL || path[0] == '\0') {
        write_err(errbuf, errbuf_size, "path must not be empty");
        return BEDROCK_ERR_INVALID_ARG;
    }

    bedrock_session_t *session = calloc(1, sizeof(*session));
    if (session == NULL) {
        write_err(errbuf, errbuf_size, "failed to allocate capture session");
        return BEDROCK_ERR_NOMEM;
    }

    session->iface_name = dup_string(path);
    if (session->iface_name == NULL) {
        free(session);
        write_err(errbuf, errbuf_size, "failed to copy file path");
        return BEDROCK_ERR_NOMEM;
    }

    errno = 0;
    char pcap_errbuf[PCAP_ERRBUF_SIZE];
    pcap_t *handle = pcap_open_offline(path, pcap_errbuf);
    if (handle == NULL) {
        int saved_errno = errno;
        write_err(errbuf, errbuf_size, pcap_errbuf);
        free(session->iface_name);
        free(session);
        if (saved_errno == ENOENT) {
            return BEDROCK_ERR_NOT_FOUND;
        }
        if (saved_errno == EACCES || saved_errno == EPERM) {
            return BEDROCK_ERR_PERMISSION;
        }
        return BEDROCK_ERR_PCAP;
    }

    session->handle = handle;
    session->datalink = pcap_datalink(handle);
    session->is_offline = 1;
    *out_session = session;
    return BEDROCK_OK;
}

bedrock_status_t bedrock_writer_open(bedrock_session_t *session,
                                     const char *path,
                                     bedrock_writer_t **out_writer,
                                     char *errbuf,
                                     size_t errbuf_size) {
    if (out_writer == NULL) {
        write_err(errbuf, errbuf_size, "out_writer must not be NULL");
        return BEDROCK_ERR_INVALID_ARG;
    }
    *out_writer = NULL;

    if (session == NULL || session->handle == NULL) {
        write_err(errbuf, errbuf_size, "session must not be NULL");
        return BEDROCK_ERR_INVALID_ARG;
    }
    if (path == NULL || path[0] == '\0') {
        write_err(errbuf, errbuf_size, "path must not be empty");
        return BEDROCK_ERR_INVALID_ARG;
    }

    bedrock_writer_t *writer = calloc(1, sizeof(*writer));
    if (writer == NULL) {
        write_err(errbuf, errbuf_size, "failed to allocate writer");
        return BEDROCK_ERR_NOMEM;
    }

    pcap_dumper_t *dumper = pcap_dump_open(session->handle, path);
    if (dumper == NULL) {
        write_err(errbuf, errbuf_size, pcap_geterr(session->handle));
        free(writer);
        return BEDROCK_ERR_PCAP;
    }

    writer->dumper = dumper;
    *out_writer = writer;
    return BEDROCK_OK;
}

bedrock_status_t bedrock_writer_write(bedrock_writer_t *writer,
                                      const bedrock_packet_t *packet,
                                      char *errbuf,
                                      size_t errbuf_size) {
    if (writer == NULL || writer->dumper == NULL) {
        write_err(errbuf, errbuf_size, "writer must not be NULL");
        return BEDROCK_ERR_INVALID_ARG;
    }
    if (packet == NULL || (packet->captured_len > 0 && packet->data == NULL)) {
        write_err(errbuf, errbuf_size, "packet must not be NULL");
        return BEDROCK_ERR_INVALID_ARG;
    }

    struct pcap_pkthdr hdr;
    hdr.ts.tv_sec = (time_t)(packet->timestamp_us / 1000000ULL);
    hdr.ts.tv_usec = (suseconds_t)(packet->timestamp_us % 1000000ULL);
    hdr.caplen = packet->captured_len;
    hdr.len = packet->wire_len;

    pcap_dump((u_char *)writer->dumper, &hdr, packet->data);

    FILE *fp = pcap_dump_file(writer->dumper);
    if (fp != NULL && ferror(fp)) {
        write_err(errbuf, errbuf_size, "failed to write packet to file");
        return BEDROCK_ERR_PCAP;
    }

    return BEDROCK_OK;
}

void bedrock_writer_close(bedrock_writer_t *writer) {
    if (writer == NULL) {
        return;
    }
    if (writer->dumper != NULL) {
        pcap_dump_close(writer->dumper);
    }
    free(writer);
}
