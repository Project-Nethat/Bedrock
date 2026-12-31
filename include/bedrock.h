#ifndef BEDROCK_H
#define BEDROCK_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Default buffer size recommended for human-readable error strings.
 */
#define BEDROCK_ERRBUF_SIZE 256

/**
 * Return codes used across the Bedrock public API.
 */
typedef enum bedrock_status {
    BEDROCK_OK = 0,
    BEDROCK_ERR_INVALID_ARG = -1,
    BEDROCK_ERR_NOMEM = -2,
    BEDROCK_ERR_PCAP = -3,
    BEDROCK_ERR_NOT_FOUND = -4
} bedrock_status_t;

/**
 * Describes a single network interface discovered by libpcap.
 */
typedef struct bedrock_iface {
    char *name;            /* System interface name, e.g. "lo", "wlan0" */
    char *description;     /* Optional human-readable description, or NULL */
    char **addresses;      /* Array of formatted IPv4/IPv6 address strings */
    size_t address_count;  /* Number of entries in `addresses` */
    int is_loopback;       /* Non-zero if loopback interface */
    int is_up;             /* Non-zero if interface is administratively up */
    int is_running;        /* Non-zero if interface is running / connected */
} bedrock_iface_t;

/**
 * Owned list of discovered network interfaces.
 * Always release with bedrock_free_interfaces().
 */
typedef struct bedrock_iface_list {
    bedrock_iface_t *items;
    size_t count;
} bedrock_iface_list_t;

/**
 * Returns a static human-readable label for a Bedrock status code.
 */
const char *bedrock_strerror(bedrock_status_t status);

/**
 * Discovers all capture-capable network interfaces via libpcap.
 *
 * On success, `out_list` owns all allocated memory and must later be freed
 * with bedrock_free_interfaces(). On failure, `out_list` is left empty.
 *
 * `errbuf` is optional (may be NULL if `errbuf_size` is 0). When provided,
 * it receives a detailed error message on failure.
 */
bedrock_status_t bedrock_list_interfaces(bedrock_iface_list_t *out_list,
                                         char *errbuf,
                                         size_t errbuf_size);

/**
 * Frees all memory owned by `list` and resets it to an empty state.
 * Safe to call on NULL or an already-freed list.
 */
void bedrock_free_interfaces(bedrock_iface_list_t *list);

#ifdef __cplusplus
}
#endif

#endif /* BEDROCK_H */
