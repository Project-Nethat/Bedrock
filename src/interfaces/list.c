#include "bedrock_internal.h"

#include <netinet/in.h>
#include <stdlib.h>

/* Converts libpcap's linked list of addresses for one interface into an owned
   flat array of formatted IPv4/IPv6 strings. Uses two passes so we allocate the
   exact array size once (avoiding repeated realloc calls). */
static bedrock_status_t collect_addresses(const pcap_addr_t *addr_list,
                                          char ***out_addrs,
                                          size_t *out_count) {
    char tmp[INET6_ADDRSTRLEN];
    size_t count = 0;

    /* Pass 1: count only IPv4/IPv6 addresses we know how to format. */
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

    /* Pass 2: format each address and store an independent heap copy. */
    size_t idx = 0;
    for (const pcap_addr_t *a = addr_list; a != NULL; a = a->next) {
        if (!bedrock_format_sockaddr(a->addr, tmp, sizeof(tmp))) {
            continue;
        }
        addrs[idx] = bedrock_dup_string(tmp);
        if (addrs[idx] == NULL) {
            /* Roll back every string allocated so far before returning error. */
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

/* Queries libpcap for all capture-capable interfaces and copies them into a
   caller-owned bedrock_iface_list_t. On any failure, partial memory is freed
   and out_list is reset to empty so callers never leak resources. */
bedrock_status_t bedrock_list_interfaces(bedrock_iface_list_t *out_list,
                                         char *errbuf,
                                         size_t errbuf_size) {
    if (out_list == NULL) {
        bedrock_write_err(errbuf, errbuf_size, "out_list must not be NULL");
        return BEDROCK_ERR_INVALID_ARG;
    }

    /* Initialize output up front so failure exits leave a clean empty state. */
    out_list->items = NULL;
    out_list->count = 0;

    pcap_if_t *alldevs = NULL;
    char pcap_errbuf[PCAP_ERRBUF_SIZE];

    if (pcap_findalldevs(&alldevs, pcap_errbuf) == -1) {
        bedrock_write_err(errbuf, errbuf_size, pcap_errbuf);
        return BEDROCK_ERR_PCAP;
    }

    /* Count discovered interfaces so we can allocate a single contiguous array. */
    size_t count = 0;
    for (const pcap_if_t *d = alldevs; d != NULL; d = d->next) {
        count++;
    }

    if (count == 0) {
        pcap_freealldevs(alldevs);
        return BEDROCK_OK;
    }

    /* calloc zeroes every struct field so partial cleanup via free() is always safe. */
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

        /* Descriptions are optional (frequently NULL on Linux). */
        if (d->description != NULL) {
            items[idx].description = bedrock_dup_string(d->description);
            if (items[idx].description == NULL) {
                pcap_freealldevs(alldevs);
                bedrock_free_interfaces(out_list);
                bedrock_write_err(errbuf, errbuf_size, "failed to copy interface description");
                return BEDROCK_ERR_NOMEM;
            }
        }

        /* Convert bitmask flags into clean 0/1 booleans. */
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

    /* Always release libpcap's internal linked list now that we own copies. */
    pcap_freealldevs(alldevs);
    return BEDROCK_OK;
}
