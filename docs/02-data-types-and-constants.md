# 02 — Data Types, Structs & Constants

This guide documents **every single macro, enum value, opaque handle, callback typedef, and struct attribute** declared in [`include/bedrock.h`](../include/bedrock.h), with concrete examples.

---

## 1. Constants & Macros

### `BEDROCK_ERRBUF_SIZE`
```c
#define BEDROCK_ERRBUF_SIZE 256
```
- **Purpose:** Recommended size (in bytes) for caller-allocated error message buffers passed to Bedrock functions.
- **Usage:**
  ```c
  char errbuf[BEDROCK_ERRBUF_SIZE];
  ```
- **Note:** `errbuf` is always optional. If you do not want detailed text, pass `NULL` and `0`.

### Default Capture Constants (internal)
Used internally by [`bedrock_config_default()`](03-api-reference.md#4-bedrock_config_default):

| Constant | Value | Meaning |
|---|---|---|
| `BEDROCK_DEFAULT_SNAPLEN` | `65535` | Maximum bytes captured per packet (captures full Ethernet & Wi-Fi frames without truncation) |
| `BEDROCK_DEFAULT_PROMISCUOUS` | `1` | Enables promiscuous mode (`1` = see all traffic on the link, not just packets addressed to your MAC) |
| `BEDROCK_DEFAULT_TIMEOUT_MS` | `1000` | 1-second read timeout so `bedrock_next()` and `bedrock_stop()` stay responsive |

---

## 2. `bedrock_status_t` (Return Code Enum)

Every fallible Bedrock function returns one of these integer codes. Positive codes are non-error events; `0` is success; negative codes are errors.

```c
typedef enum bedrock_status {
    BEDROCK_EOF            =  2,
    BEDROCK_TIMEOUT        =  1,
    BEDROCK_OK             =  0,
    BEDROCK_ERR_INVALID_ARG = -1,
    BEDROCK_ERR_NOMEM      = -2,
    BEDROCK_ERR_PCAP       = -3,
    BEDROCK_ERR_NOT_FOUND  = -4,
    BEDROCK_ERR_PERMISSION = -5,
    BEDROCK_ERR_FILTER     = -6
} bedrock_status_t;
```

| Value | Int | `bedrock_strerror()` | When It Happens |
|---|---:|---|---|
| `BEDROCK_EOF` | `2` | `"end of stream"` | `bedrock_next()` reached EOF of a `.pcap` file or was stopped via `bedrock_stop()`. |
| `BEDROCK_TIMEOUT` | `1` | `"timeout"` | `bedrock_next()` waited `timeout_ms` ms with no matching packet arriving. |
| `BEDROCK_OK` | `0` | `"ok"` | Operation completed cleanly. |
| `BEDROCK_ERR_INVALID_ARG` | `-1` | `"invalid argument"` | A required pointer was `NULL`, a name/path was empty, `snaplen <= 0`, or `timeout_ms < 0`. |
| `BEDROCK_ERR_NOMEM` | `-2` | `"out of memory"` | `malloc()` / `calloc()` failed. |
| `BEDROCK_ERR_PCAP` | `-3` | `"libpcap error"` | General `libpcap` failure (corrupt `.pcap`, I/O error, etc.). Read `errbuf` for details. |
| `BEDROCK_ERR_NOT_FOUND` | `-4` | `"resource not found"` | Interface name does not exist (`PCAP_ERROR_NO_SUCH_DEVICE`) or `.pcap` file not found (`ENOENT`). |
| `BEDROCK_ERR_PERMISSION` | `-5` | `"permission denied"` | Missing `sudo`/`CAP_NET_RAW` for live capture, or OS denied read access to `.pcap` file. |
| `BEDROCK_ERR_FILTER` | `-6` | `"invalid filter expression"` | BPF syntax error in `pcap_compile()` or failure attaching filter with `pcap_setfilter()`. |

### Checking Errors Idiomatically
```c
char err[BEDROCK_ERRBUF_SIZE];
bedrock_session_t *session = NULL;
bedrock_status_t st = bedrock_open("wlan0", NULL, &session, err, sizeof(err));

if (st == BEDROCK_ERR_PERMISSION) {
    fprintf(stderr, "Hint: try running with sudo (%s)\n", err);
    return 1;
} else if (st == BEDROCK_ERR_NOT_FOUND) {
    fprintf(stderr, "No such interface: %s\n", err);
    return 1;
} else if (st != BEDROCK_OK) {
    fprintf(stderr, "Failed [%s]: %s\n", bedrock_strerror(st), err);
    return 1;
}
```

---

## 3. Opaque Handle Types

### `bedrock_session_t`
```c
typedef struct bedrock_session bedrock_session_t;
```
Represents an open live network interface capture **or** an open `.pcap` file replay.
- **Created by:** `bedrock_open()` or `bedrock_open_file()`
- **Destroyed by:** `bedrock_close()`
- **Inspect with:** `bedrock_session_iface()`, `bedrock_session_datalink_name()`, `bedrock_session_filter()`
- **Note:** Because it is opaque, always allocate through Bedrock and pass by pointer (`bedrock_session_t *`).

### `bedrock_writer_t`
```c
typedef struct bedrock_writer bedrock_writer_t;
```
Represents an open `.pcap` output file bound to a session's link-layer type and snaplen.
- **Created by:** `bedrock_writer_open()`
- **Used with:** `bedrock_writer_write()`
- **Destroyed by:** `bedrock_writer_close()` (always call this to flush buffered packets to disk!)

---

## 4. `bedrock_config_t` (Live Capture Options)

```c
typedef struct bedrock_config {
    int snaplen;
    int promiscuous;
    int timeout_ms;
} bedrock_config_t;
```

| Attribute | Type | Default | Valid Values | Meaning |
|---|---|---|---|---|
| `snaplen` | `int` | `65535` | `> 0` | Max bytes captured per packet. Lower values (e.g. `128`) save memory if you only need headers. |
| `promiscuous` | `int` | `1` | `0` or non-zero | `1` captures all frames visible on the interface; `0` captures only frames addressed to this host (or broadcast/multicast). |
| `timeout_ms` | `int` | `1000` | `>= 0` | Kernel read buffer timeout in milliseconds. Controls how often `bedrock_next()` returns `BEDROCK_TIMEOUT` when traffic is quiet. |

### Example: Header-only Non-Promiscuous Capture
```c
bedrock_config_t cfg = bedrock_config_default();
cfg.snaplen = 128;      /* Capture only first 128 bytes of each frame */
cfg.promiscuous = 0;    /* Only traffic for/from this machine */
cfg.timeout_ms = 250;   /* Wake up every 250ms if quiet */

bedrock_session_t *s = NULL;
bedrock_open("eth0", &cfg, &s, err, sizeof(err));
```

---

## 5. `bedrock_packet_t` (Captured Packet)

```c
typedef struct bedrock_packet {
    uint64_t timestamp_us;
    uint32_t captured_len;
    uint32_t wire_len;
    const uint8_t *data;
} bedrock_packet_t;
```

| Attribute | Type | Meaning |
|---|---|---|
| `timestamp_us` | `uint64_t` | Capture time flattened to **microseconds since Unix epoch** (`tv_sec * 1_000_000 + tv_usec`). Divide by `1000000ULL` for Unix seconds; modulo `1000000ULL` for microseconds. |
| `captured_len` | `uint32_t` | Exact number of bytes safely readable from `data[0 .. captured_len - 1]`. Always use this bound when parsing! |
| `wire_len` | `uint32_t` | Original packet length on the network wire. If `captured_len < wire_len`, the packet was truncated by `snaplen`. |
| `data` | `const uint8_t *` | **Borrowed** pointer to raw frame bytes (starting at Ethernet/Radiotap/etc.). Valid **only** during the callback or until the next `bedrock_next()` / `bedrock_close()`. |

### Example: Detecting Truncation & Copying Bytes Safely
```c
static void handle_packet(const bedrock_packet_t *pkt, void *user) {
    (void)user;
    uint64_t sec  = pkt->timestamp_us / 1000000ULL;
    uint64_t usec = pkt->timestamp_us % 1000000ULL;
    int truncated = (pkt->captured_len < pkt->wire_len);

    printf("t=%llu.%06llu  cap=%u  wire=%u  truncated=%s\n",
           (unsigned long long)sec, (unsigned long long)usec,
           pkt->captured_len, pkt->wire_len,
           truncated ? "yes" : "no");

    /* If you need to store pkt->data after returning, copy it! */
    if (pkt->captured_len > 0) {
        uint8_t *copy = malloc(pkt->captured_len);
        if (copy != NULL) {
            memcpy(copy, pkt->data, pkt->captured_len);
            /* ... use copy later, then free(copy) ... */
            free(copy);
        }
    }
}
```

---

## 6. `bedrock_packet_cb` (Capture Callback Typedef)

```c
typedef void (*bedrock_packet_cb)(const bedrock_packet_t *packet, void *user_data);
```
- `packet`: non-NULL pointer to the captured packet (valid only until the callback returns).
- `user_data`: whatever arbitrary pointer you passed into `bedrock_capture()` — use it to pass counters, writers, queues, or app structs without global variables!

---

## 7. `bedrock_iface_t` & `bedrock_iface_list_t`

```c
typedef struct bedrock_iface {
    char *name;
    char *description;
    char **addresses;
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

### `bedrock_iface_t` Attributes
| Attribute | Type | Nullable? | Meaning |
|---|---|---|---|
| `name` | `char *` | No | System adapter name passed to `bedrock_open()` (e.g. `"lo"`, `"eth0"`, `"wlan0"`). |
| `description` | `char *` | **Yes** | Optional human description from `libpcap` (often `NULL` on Linux). |
| `addresses` | `char **` | When `address_count == 0` | Array of formatted IPv4/IPv6 strings (e.g. `"127.0.0.1"`, `"::1"`). Link-layer MAC entries are automatically filtered out. |
| `address_count` | `size_t` | No | Number of entries in `addresses[]`. |
| `is_loopback` | `int` | No | `1` if loopback adapter (`PCAP_IF_LOOPBACK`), else `0`. |
| `is_up` | `int` | No | `1` if administratively enabled (`PCAP_IF_UP`), else `0`. |
| `is_running` | `int` | No | `1` if interface is active/connected (`PCAP_IF_RUNNING`), else `0`. |

### `bedrock_iface_list_t` Attributes
| Attribute | Type | Meaning |
|---|---|---|
| `items` | `bedrock_iface_t *` | Contiguous array of discovered interfaces (`NULL` if empty or after `bedrock_free_interfaces()`). |
| `count` | `size_t` | Number of interfaces in `items[]` (`0` if empty or freed). |

### Example: Finding the First Live Non-Loopback Interface
```c
bedrock_iface_list_t list;
if (bedrock_list_interfaces(&list, NULL, 0) == BEDROCK_OK) {
    const char *chosen = NULL;
    for (size_t i = 0; i < list.count; i++) {
        const bedrock_iface_t *ifc = &list.items[i];
        if (ifc->is_up && ifc->is_running && !ifc->is_loopback) {
            chosen = ifc->name;
            printf("Selected: %s (%zu IP(s))\n", ifc->name, ifc->address_count);
            break;
        }
    }
    bedrock_free_interfaces(&list); /* Always release! */
}
```
