#define _DEFAULT_SOURCE

#include "bedrock.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <pcap/pcap.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

#define BEDROCK_DEFAULT_SNAPLEN     65535
#define BEDROCK_DEFAULT_PROMISCUOUS 1
#define BEDROCK_DEFAULT_TIMEOUT_MS  1000

struct bedrock_session {
    pcap_t *handle;
    char *iface_name;
    int datalink;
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
