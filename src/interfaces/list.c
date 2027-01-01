#define _DEFAULT_SOURCE

#include "bedrock_internal.h"

#include <netinet/in.h>
#include <stdlib.h>

static bedrock_status_t collect_addresses(const pcap_addr_t *addr_list,
                                          char ***out_addrs,
                                          size_t *out_count) {
    char tmp[INET6_ADDRSTRLEN];
    size_t count = 0;

    /* Pass 1: count valid IPv4/IPv6 addresses. */
    for (const pcap_addr_t *a = addr_list; a != NULL; a = a->next) {
        if (bedrock_format_sockaddr(a->addr, tmp, sizeof(tmp))) {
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
        if (!bedrock_format_sockaddr(a->addr, tmp, sizeof(tmp))) {
            continue;
        }
        addrs[idx] = bedrock_dup_string(tmp);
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

bedrock_status_t bedrock_list_interfaces(bedrock_iface_list_t *out_list,
                                         char *errbuf,
                                         size_t errbuf_size) {
    if (out_list == NULL) {
        bedrock_write_err(errbuf, errbuf_size, "out_list must not be NULL");
        return BEDROCK_ERR_INVALID_ARG;
    }

    out_list->items = NULL;
    out_list->count = 0;

    pcap_if_t *alldevs = NULL;
    char pcap_errbuf[PCAP_ERRBUF_SIZE];

    if (pcap_findalldevs(&alldevs, pcap_errbuf) == -1) {
        bedrock_write_err(errbuf, errbuf_size, pcap_errbuf);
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
        bedrock_write_err(errbuf, errbuf_size, "failed to allocate interface array");
        return BEDROCK_ERR_NOMEM;
    }

    out_list->items = items;
    out_list->count = count;

    size_t idx = 0;
    for (const pcap_if_t *d = alldevs; d != NULL; d = d->next, idx++) {
        items[idx].name = bedrock_dup_string(d->name);
        if (items[idx].name == NULL) {
            pcap_freealldevs(alldevs);
            bedrock_free_interfaces(out_list);
            bedrock_write_err(errbuf, errbuf_size, "failed to copy interface name");
            return BEDROCK_ERR_NOMEM;
        }

        if (d->description != NULL) {
            items[idx].description = bedrock_dup_string(d->description);
            if (items[idx].description == NULL) {
                pcap_freealldevs(alldevs);
                bedrock_free_interfaces(out_list);
                bedrock_write_err(errbuf, errbuf_size, "failed to copy interface description");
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
            bedrock_write_err(errbuf, errbuf_size, "failed to copy interface addresses");
            return st;
        }
    }

    pcap_freealldevs(alldevs);
    return BEDROCK_OK;
}
