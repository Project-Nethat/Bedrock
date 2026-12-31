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
    BEDROCK_ERR_NOT_FOUND = -4,
    BEDROCK_ERR_PERMISSION = -5,
    BEDROCK_ERR_FILTER = -6
} bedrock_status_t;

/**
 * Opaque handle representing an open packet capture session.
 * Create with bedrock_open() and release with bedrock_close().
 */
typedef struct bedrock_session bedrock_session_t;

/**
 * Configuration options for opening a live capture session.
 * Start from bedrock_config_default() and override only what you need.
 */
typedef struct bedrock_config {
    int snaplen;     /* Max bytes captured per packet (default: 65535) */
    int promiscuous; /* Non-zero to enable promiscuous mode (default: 1) */
    int timeout_ms;  /* Read timeout in milliseconds (default: 1000) */
} bedrock_config_t;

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

/**
 * Returns default live-capture configuration values.
 */
bedrock_config_t bedrock_config_default(void);

/**
 * Opens a live capture session on the named network interface.
 *
 * `config` is optional; pass NULL to use bedrock_config_default().
 * On success, `*out_session` receives an owned handle that must later be
 * released with bedrock_close(). On failure, `*out_session` is set to NULL.
 */
bedrock_status_t bedrock_open(const char *iface_name,
                              const bedrock_config_t *config,
                              bedrock_session_t **out_session,
                              char *errbuf,
                              size_t errbuf_size);

/**
 * Closes a capture session and releases all associated resources.
 * Safe to call on NULL.
 */
void bedrock_close(bedrock_session_t *session);

/**
 * Returns the interface name bound to `session`, or NULL if `session` is NULL.
 */
const char *bedrock_session_iface(const bedrock_session_t *session);

/**
 * Returns the libpcap datalink name (e.g. "EN10MB") for `session`,
 * or "unknown" if unavailable (or NULL if `session` is NULL).
 */
const char *bedrock_session_datalink_name(const bedrock_session_t *session);

/**
 * Returns the currently active BPF filter string on `session`,
 * or NULL if no filter is set (or if `session` is NULL).
 */
const char *bedrock_session_filter(const bedrock_session_t *session);

/**
 * Compiles and applies a BPF filter expression (e.g. "tcp port 80") to an
 * open capture session.
 *
 * Pass "" (empty string) to clear the active filter and match all packets.
 * On failure, the previously active filter (if any) remains unchanged and
 * `errbuf` receives the libpcap syntax/error description.
 */
bedrock_status_t bedrock_set_filter(bedrock_session_t *session,
                                    const char *filter_expr,
                                    char *errbuf,
                                    size_t errbuf_size);

/**
 * Validates BPF filter syntax without requiring an open capture session or
 * root privileges (uses an Ethernet/EN10MB dummy handle internally).
 *
 * Returns BEDROCK_OK if valid, or BEDROCK_ERR_FILTER with details in `errbuf`.
 */
bedrock_status_t bedrock_validate_filter(const char *filter_expr,
                                         char *errbuf,
                                         size_t errbuf_size);

#ifdef __cplusplus
}
#endif

#endif /* BEDROCK_H */
