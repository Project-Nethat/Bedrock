#ifndef BEDROCK_H
#define BEDROCK_H

#include <stddef.h>
#include <stdint.h>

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
    BEDROCK_EOF = 2,
    BEDROCK_TIMEOUT = 1,
    BEDROCK_OK = 0,
    BEDROCK_ERR_INVALID_ARG = -1,
    BEDROCK_ERR_NOMEM = -2,
    BEDROCK_ERR_PCAP = -3,
    BEDROCK_ERR_NOT_FOUND = -4,
    BEDROCK_ERR_PERMISSION = -5,
    BEDROCK_ERR_FILTER = -6,
    BEDROCK_ERR_UNSUPPORTED = -7
} bedrock_status_t;

/**
 * Opaque handle representing an open packet capture session.
 * Create with bedrock_open() and release with bedrock_close().
 */
typedef struct bedrock_session bedrock_session_t;

/**
 * Opaque handle for writing captured packets to a .pcap file.
 * Create with bedrock_writer_open() and release with bedrock_writer_close().
 */
typedef struct bedrock_writer bedrock_writer_t;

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
 * Metadata and borrowed raw bytes for a single captured packet.
 *
 * `data` is only valid for the duration of the callback (in bedrock_capture)
 * or until the next read/close call (in bedrock_next). Copy it if needed later.
 */
typedef struct bedrock_packet {
    uint64_t timestamp_us; /* Capture timestamp in microseconds since Unix epoch */
    uint32_t captured_len; /* Number of bytes available in `data` */
    uint32_t wire_len;     /* Original packet size on the wire */
    const uint8_t *data;   /* Borrowed pointer to raw packet bytes */
} bedrock_packet_t;

/**
 * Callback invoked for each packet received by bedrock_capture().
 */
typedef void (*bedrock_packet_cb)(const bedrock_packet_t *packet, void *user_data);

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

/**
 * Starts a blocking packet capture loop on `session`, invoking `callback`
 * for each matching packet.
 *
 * Pass `max_packets <= 0` to capture continuously until bedrock_stop() is
 * called. Returns BEDROCK_OK when `max_packets` is reached or when stopped
 * gracefully via bedrock_stop().
 */
bedrock_status_t bedrock_capture(bedrock_session_t *session,
                                 int max_packets,
                                 bedrock_packet_cb callback,
                                 void *user_data,
                                 char *errbuf,
                                 size_t errbuf_size);

/**
 * Signals an active bedrock_capture() loop (or bedrock_next()) to stop.
 * Safe to call from a signal handler or another thread, and safe on NULL.
 */
void bedrock_stop(bedrock_session_t *session);

/**
 * Pulls a single packet from `session`.
 *
 * Returns:
 *   - BEDROCK_OK      when a packet is written to `out_packet`
 *   - BEDROCK_TIMEOUT when the configured timeout expired with no packet
 *   - BEDROCK_EOF     when stopped via bedrock_stop() or end-of-file is reached
 *   - negative code   on error (details in `errbuf`)
 */
bedrock_status_t bedrock_next(bedrock_session_t *session,
                              bedrock_packet_t *out_packet,
                              char *errbuf,
                              size_t errbuf_size);

/**
 * Opens an existing .pcap file as a capture session.
 *
 * The returned handle works identically with bedrock_set_filter(),
 * bedrock_capture(), bedrock_next(), bedrock_stop(), and bedrock_close().
 */
bedrock_status_t bedrock_open_file(const char *path,
                                   bedrock_session_t **out_session,
                                   char *errbuf,
                                   size_t errbuf_size);

/**
 * Opens a .pcap writer bound to the datalink type and snaplen of `session`.
 * Always release with bedrock_writer_close() to flush and close the file.
 */
bedrock_status_t bedrock_writer_open(bedrock_session_t *session,
                                     const char *path,
                                     bedrock_writer_t **out_writer,
                                     char *errbuf,
                                     size_t errbuf_size);

/**
 * Appends a single packet to an open .pcap writer.
 */
bedrock_status_t bedrock_writer_write(bedrock_writer_t *writer,
                                      const bedrock_packet_t *packet,
                                      char *errbuf,
                                      size_t errbuf_size);

/**
 * Flushes and closes a .pcap writer. Safe to call on NULL.
 */
void bedrock_writer_close(bedrock_writer_t *writer);

/**
 * Injects (transmits) a raw link-layer frame onto a live capture session
 * using libpcap's pcap_inject().
 *
 * Returns BEDROCK_OK on success (when all `len` bytes are transmitted),
 * BEDROCK_ERR_INVALID_ARG for NULL/empty inputs or offline .pcap sessions,
 * or BEDROCK_ERR_PCAP if the underlying OS rejects the transmission.
 */
bedrock_status_t bedrock_send(bedrock_session_t *session,
                              const uint8_t *data,
                              size_t len,
                              char *errbuf,
                              size_t errbuf_size);

/**
 * Describes a single OS radio kill-switch (rfkill) device.
 */
typedef struct bedrock_rfkill_device {
    int id;             /* OS-assigned rfkill index (e.g. 0, 1, 2) */
    char *name;         /* Device name (e.g. "phy0", "hci0", "asus-wlan") */
    char *type;         /* Radio type (e.g. "wlan", "bluetooth", "wwan") */
    int soft_blocked;   /* Non-zero if soft-blocked by software */
    int hard_blocked;   /* Non-zero if hard-blocked by hardware switch */
} bedrock_rfkill_device_t;

/**
 * Owned list of discovered radio kill-switch devices.
 * Always release with bedrock_free_rfkill().
 */
typedef struct bedrock_rfkill_list {
    bedrock_rfkill_device_t *items;
    size_t count;
} bedrock_rfkill_list_t;

/**
 * Lists OS radio kill-switch (rfkill) devices.
 *
 * On Linux, reads `/sys/class/rfkill`. On platforms without a kernel rfkill
 * subsystem (such as Windows or macOS), returns BEDROCK_ERR_UNSUPPORTED and
 * leaves `out_list` empty.
 */
bedrock_status_t bedrock_list_rfkill(bedrock_rfkill_list_t *out_list,
                                     char *errbuf,
                                     size_t errbuf_size);

/**
 * Frees all memory owned by `list` and resets it to an empty state.
 * Safe to call on NULL or an already-freed list.
 */
void bedrock_free_rfkill(bedrock_rfkill_list_t *list);

/**
 * Blocks (`block != 0`) or unblocks (`block == 0`) a radio kill-switch target.
 *
 * `target` may be a numeric device index (e.g. "3"), "all", or a radio type
 * such as "wlan", "wifi", "bluetooth", "wwan", "uwb", "gps", "fm", or "nfc".
 *
 * Returns BEDROCK_OK on success, BEDROCK_ERR_INVALID_ARG for invalid targets,
 * BEDROCK_ERR_NOT_FOUND if no matching device exists, BEDROCK_ERR_PERMISSION
 * if lacking privileges, or BEDROCK_ERR_UNSUPPORTED on non-rfkill OSes.
 */
bedrock_status_t bedrock_set_rfkill(const char *target,
                                    int block,
                                    char *errbuf,
                                    size_t errbuf_size);

#ifdef __cplusplus
}
#endif

#endif /* BEDROCK_H */
