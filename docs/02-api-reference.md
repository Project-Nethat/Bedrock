# 02 — Complete API Reference (`include/bedrock.h`)

All public symbols start with `bedrock_` (or `BEDROCK_`). Every fallible function returns a `bedrock_status_t` and optionally writes details into `errbuf` (pass `NULL, 0` if you do not need error text).

---

## Constants & Status Codes

- `BEDROCK_ERRBUF_SIZE` (`256`) — recommended size for `char errbuf[BEDROCK_ERRBUF_SIZE]`.

| Status Code | Value | Meaning |
|---|---|---|
| `BEDROCK_EOF` | `2` | Stopped via `bedrock_stop()` or reached end of `.pcap` file |
| `BEDROCK_TIMEOUT` | `1` | `bedrock_next()` read timeout expired with no packet |
| `BEDROCK_OK` | `0` | Success |
| `BEDROCK_ERR_INVALID_ARG` | `-1` | `NULL` required pointer, empty name/path, or invalid config |
| `BEDROCK_ERR_NOMEM` | `-2` | Heap allocation failed |
| `BEDROCK_ERR_PCAP` | `-3` | Underlying `libpcap` error (check `errbuf`) |
| `BEDROCK_ERR_NOT_FOUND` | `-4` | Interface or `.pcap` file does not exist |
| `BEDROCK_ERR_PERMISSION` | `-5` | Missing `sudo` / `CAP_NET_RAW` (or file read permission) |
| `BEDROCK_ERR_FILTER` | `-6` | BPF filter syntax/attach error |

```c
const char *bedrock_strerror(bedrock_status_t status);
```

---

## Types

### `bedrock_config_t`
```c
typedef struct bedrock_config {
    int snaplen;     /* Max bytes captured per packet (default: 65535) */
    int promiscuous; /* Non-zero to enable promiscuous mode (default: 1) */
    int timeout_ms;  /* Read timeout in ms (default: 1000) */
} bedrock_config_t;
```

### `bedrock_packet_t`
```c
typedef struct bedrock_packet {
    uint64_t timestamp_us; /* Microseconds since Unix epoch */
    uint32_t captured_len; /* Bytes present in `data` */
    uint32_t wire_len;     /* Original frame length on the wire */
    const uint8_t *data;   /* Borrowed pointer (copy if needed later!) */
} bedrock_packet_t;
```

### `bedrock_iface_t` / `bedrock_iface_list_t`
```c
typedef struct bedrock_iface {
    char *name;           /* e.g. "lo", "wlan0" */
    char *description;    /* Optional description or NULL */
    char **addresses;     /* Formatted IPv4/IPv6 strings */
    size_t address_count;
    int is_loopback;
    int is_up;
    int is_running;
} bedrock_iface_t;

typedef struct bedrock_iface_list {
    bedrock_iface_t *items;
    size_t count;
} bedrock_iface_list_t;
```

### Callback Signature
```c
typedef void (*bedrock_packet_cb)(const bedrock_packet_t *packet, void *user_data);
```

---

## Functions

### Interfaces
- `bedrock_status_t bedrock_list_interfaces(bedrock_iface_list_t *out_list, char *errbuf, size_t errbuf_size);`
- `void bedrock_free_interfaces(bedrock_iface_list_t *list);` *(NULL & double-free safe)*

### Session Lifecycle
- `bedrock_config_t bedrock_config_default(void);`
- `bedrock_status_t bedrock_open(const char *iface_name, const bedrock_config_t *config, bedrock_session_t **out_session, char *errbuf, size_t errbuf_size);`
- `bedrock_status_t bedrock_open_file(const char *path, bedrock_session_t **out_session, char *errbuf, size_t errbuf_size);`
- `void bedrock_close(bedrock_session_t *session);` *(NULL safe)*

### Session Getters
- `const char *bedrock_session_iface(const bedrock_session_t *session);`
- `const char *bedrock_session_datalink_name(const bedrock_session_t *session);` *(e.g. `"EN10MB"`, `"IEEE802_11_RADIO"`)*
- `const char *bedrock_session_filter(const bedrock_session_t *session);` *(returns `NULL` if no filter is set)*

### BPF Filtering
- `bedrock_status_t bedrock_set_filter(bedrock_session_t *session, const char *filter_expr, char *errbuf, size_t errbuf_size);`  
  Pass `""` to clear the filter and match all packets.
- `bedrock_status_t bedrock_validate_filter(const char *filter_expr, char *errbuf, size_t errbuf_size);`  
  Checks syntax without an open interface or `sudo` (uses Ethernet `DLT_EN10MB`).

### Packet Capture
- `bedrock_status_t bedrock_capture(bedrock_session_t *session, int max_packets, bedrock_packet_cb callback, void *user_data, char *errbuf, size_t errbuf_size);`  
  Pass `max_packets <= 0` for continuous capture until `bedrock_stop()` or `.pcap` EOF.
- `void bedrock_stop(bedrock_session_t *session);` *(safe from signal handler / another thread)*
- `bedrock_status_t bedrock_next(bedrock_session_t *session, bedrock_packet_t *out_packet, char *errbuf, size_t errbuf_size);`  
  Returns `BEDROCK_OK`, `BEDROCK_TIMEOUT`, `BEDROCK_EOF`, or negative error.

### `.pcap` Writer
- `bedrock_status_t bedrock_writer_open(bedrock_session_t *session, const char *path, bedrock_writer_t **out_writer, char *errbuf, size_t errbuf_size);`
- `bedrock_status_t bedrock_writer_write(bedrock_writer_t *writer, const bedrock_packet_t *packet, char *errbuf, size_t errbuf_size);`
- `void bedrock_writer_close(bedrock_writer_t *writer);` *(NULL safe)*

---

## Pull-Mode Example (`bedrock_next` + writer)

```c
bedrock_packet_t pkt;
bedrock_status_t st;
while ((st = bedrock_next(session, &pkt, err, sizeof(err))) == BEDROCK_OK) {
    bedrock_writer_write(writer, &pkt, err, sizeof(err));
}
if (st != BEDROCK_EOF) {
    fprintf(stderr, "stopped with %s: %s\n", bedrock_strerror(st), err);
}
```
