# 03 — Complete API Reference

Exhaustive reference for **all 18 public functions** in [`include/bedrock.h`](../include/bedrock.h), including parameters, internal behavior, return values, edge cases, and a runnable C example for each.

---

## Errors

### 1. `bedrock_strerror()`
```c
const char *bedrock_strerror(bedrock_status_t status);
```
- **Source:** `src/internal/error.c`
- **Parameters:** `status` — any `bedrock_status_t` enum value.
- **Returns:** Static, NUL-terminated label (never `NULL`, never free it). Unknown integers return `"unknown error"`.
- **Example:**
  ```c
  bedrock_status_t st = BEDROCK_ERR_PERMISSION;
  printf("Status %d means: %s\n", (int)st, bedrock_strerror(st));
  /* Output: Status -5 means: permission denied */
  ```

---

## Interface Discovery

### 2. `bedrock_list_interfaces()`
```c
bedrock_status_t bedrock_list_interfaces(bedrock_iface_list_t *out_list,
                                         char *errbuf,
                                         size_t errbuf_size);
```
- **Source:** `src/interfaces/list.c` (uses `src/interfaces/format_addr.c`)
- **Parameters:**
  - `out_list` *(required)*: receives owned array of interfaces and IP strings.
  - `errbuf`, `errbuf_size` *(optional)*: detailed error string on failure.
- **Internals:**
  1. Initializes `out_list->items = NULL`, `out_list->count = 0`.
  2. Calls `pcap_findalldevs()`.
  3. Allocates a contiguous `calloc()` array of `bedrock_iface_t`.
  4. Copies `name`, optional `description`, boolean flags, and two-pass IPv4/IPv6 addresses via `inet_ntop()`.
  5. Calls `pcap_freealldevs()` and returns (rolling back partial allocations on any error).
- **Returns:** `BEDROCK_OK`, `BEDROCK_ERR_INVALID_ARG`, `BEDROCK_ERR_PCAP`, or `BEDROCK_ERR_NOMEM`.
- **Example:**
  ```c
  bedrock_iface_list_t list;
  char err[BEDROCK_ERRBUF_SIZE];
  if (bedrock_list_interfaces(&list, err, sizeof(err)) != BEDROCK_OK) {
      fprintf(stderr, "list failed: %s\n", err);
      return 1;
  }
  for (size_t i = 0; i < list.count; i++) {
      printf("%s (up=%d, loopback=%d)\n",
             list.items[i].name, list.items[i].is_up, list.items[i].is_loopback);
  }
  bedrock_free_interfaces(&list);
  ```

### 3. `bedrock_free_interfaces()`
```c
void bedrock_free_interfaces(bedrock_iface_list_t *list);
```
- **Source:** `src/interfaces/free.c`
- **Behavior:** Frees every `name`, `description`, `addresses[j]`, `addresses`, and `items`, then sets `items = NULL` and `count = 0`.
- **Safety:** Safe on `NULL` and safe to call twice on the same list.
- **Example:**
  ```c
  bedrock_free_interfaces(&list);
  bedrock_free_interfaces(&list); /* Safe no-op */
  ```

---

## Session Configuration & Lifecycle

### 4. `bedrock_config_default()`
```c
bedrock_config_t bedrock_config_default(void);
```
- **Source:** `src/session/config.c`
- **Returns:** `{ .snaplen = 65535, .promiscuous = 1, .timeout_ms = 1000 }`.
- **Example:**
  ```c
  bedrock_config_t cfg = bedrock_config_default();
  cfg.promiscuous = 0; /* Only capture this host's own traffic */
  ```

### 5. `bedrock_open()`
```c
bedrock_status_t bedrock_open(const char *iface_name,
                              const bedrock_config_t *config,
                              bedrock_session_t **out_session,
                              char *errbuf,
                              size_t errbuf_size);
```
- **Source:** `src/session/open_live.c`
- **Parameters:**
  - `iface_name` *(required)*: non-empty NIC name (e.g. `"lo"`, `"eth0"`, `"wlan0mon"`).
  - `config` *(optional)*: pass `NULL` to use `bedrock_config_default()`.
  - `out_session` *(required)*: set to `NULL` first; receives owned session handle on success.
  - `errbuf`, `errbuf_size` *(optional)*: human error text.
- **Internals:**
  1. Validates `out_session`, `iface_name`, `snaplen > 0`, `timeout_ms >= 0`.
  2. Uses libpcap's two-step API: `pcap_create()` → `pcap_set_snaplen/promisc/timeout()` → `pcap_activate()`.
  3. Maps `PCAP_ERROR_NO_SUCH_DEVICE` → `BEDROCK_ERR_NOT_FOUND` and `PCAP_ERROR_PERM_DENIED` → `BEDROCK_ERR_PERMISSION`.
  4. Caches `pcap_datalink(handle)`.
- **Returns:** `BEDROCK_OK`, `BEDROCK_ERR_INVALID_ARG`, `BEDROCK_ERR_NOMEM`, `BEDROCK_ERR_NOT_FOUND`, `BEDROCK_ERR_PERMISSION`, or `BEDROCK_ERR_PCAP`.
- **Example:**
  ```c
  char err[BEDROCK_ERRBUF_SIZE];
  bedrock_session_t *session = NULL;
  bedrock_status_t st = bedrock_open("lo", NULL, &session, err, sizeof(err));
  if (st != BEDROCK_OK) {
      fprintf(stderr, "%s: %s\n", bedrock_strerror(st), err);
      return 1;
  }
  /* ... use session ... */
  bedrock_close(session);
  ```

### 6. `bedrock_open_file()`
```c
bedrock_status_t bedrock_open_file(const char *path,
                                   bedrock_session_t **out_session,
                                   char *errbuf,
                                   size_t errbuf_size);
```
- **Source:** `src/session/open_file.c`
- **Parameters:**
  - `path` *(required)*: path to an existing classic `.pcap` file.
  - `out_session` *(required)*: receives owned session handle marked `is_offline = 1`.
- **Internals:** Clears `errno` before `pcap_open_offline()` so `ENOENT` maps to `BEDROCK_ERR_NOT_FOUND` and `EACCES`/`EPERM` map to `BEDROCK_ERR_PERMISSION`.
- **Permissions:** Requires **no `sudo`** (only normal file read permission).
- **Example:**
  ```c
  bedrock_session_t *s = NULL;
  char err[BEDROCK_ERRBUF_SIZE];
  if (bedrock_open_file("sample.pcap", &s, err, sizeof(err)) != BEDROCK_OK) {
      fprintf(stderr, "open_file failed: %s\n", err);
      return 1;
  }
  printf("Replaying %s (%s)\n", bedrock_session_iface(s), bedrock_session_datalink_name(s));
  bedrock_close(s);
  ```

### 7. `bedrock_close()`
```c
void bedrock_close(bedrock_session_t *session);
```
- **Source:** `src/session/close.c`
- **Behavior:** Calls `pcap_close()`, frees `active_filter`, `iface_name`, and `session`. Safe on `NULL`.
- **Example:**
  ```c
  bedrock_close(session);
  session = NULL;
  bedrock_close(session); /* Safe no-op */
  ```

---

## Session Metadata Getters

### 8. `bedrock_session_iface()`
```c
const char *bedrock_session_iface(const bedrock_session_t *session);
```
- **Returns:** NIC name (live) or file path (offline), or `NULL` if `session == NULL`.

### 9. `bedrock_session_datalink_name()`
```c
const char *bedrock_session_datalink_name(const bedrock_session_t *session);
```
- **Returns:** `libpcap` link-layer string such as `"EN10MB"` (Ethernet), `"IEEE802_11_RADIO"` (Wi-Fi Radiotap), `"LINUX_SLL"`, `"unknown"`, or `NULL` if `session == NULL`.

### 10. `bedrock_session_filter()`
```c
const char *bedrock_session_filter(const bedrock_session_t *session);
```
- **Returns:** Active BPF filter string, or `NULL` if no filter is active (or `session == NULL`).
- **Example for all three getters:**
  ```c
  printf("source=%s  link=%s  filter=%s\n",
         bedrock_session_iface(s),
         bedrock_session_datalink_name(s),
         bedrock_session_filter(s) ? bedrock_session_filter(s) : "<all>");
  ```

---

## BPF Filtering

### 11. `bedrock_set_filter()`
```c
bedrock_status_t bedrock_set_filter(bedrock_session_t *session,
                                    const char *filter_expr,
                                    char *errbuf,
                                    size_t errbuf_size);
```
- **Source:** `src/filter/apply.c` (uses `src/filter/compile.c`)
- **Parameters:**
  - `session` *(required)*: open live or offline session.
  - `filter_expr` *(required)*: BPF string (e.g. `"tcp port 443"`, `"udp and port 53"`, `"ether proto 0x888e"`). Pass `""` to clear the filter and match all packets.
- **Guarantee:** Compiles the new filter **before** touching `session->active_filter` — on failure, the old filter stays active and untouched.
- **Returns:** `BEDROCK_OK`, `BEDROCK_ERR_INVALID_ARG`, `BEDROCK_ERR_NOMEM`, or `BEDROCK_ERR_FILTER`.
- **Example:**
  ```c
  char err[BEDROCK_ERRBUF_SIZE];
  if (bedrock_set_filter(s, "tcp port 80 or tcp port 443", err, sizeof(err)) != BEDROCK_OK) {
      fprintf(stderr, "bad filter: %s\n", err);
  }
  /* Clear filter later: */
  bedrock_set_filter(s, "", err, sizeof(err));
  ```

### 12. `bedrock_validate_filter()`
```c
bedrock_status_t bedrock_validate_filter(const char *filter_expr,
                                         char *errbuf,
                                         size_t errbuf_size);
```
- **Source:** `src/filter/validate.c` (uses `src/filter/compile.c`)
- **Why it's special:** Uses `pcap_open_dead(DLT_EN10MB, 65535)` — requires **no open interface and no `sudo`**.
- **Returns:** `BEDROCK_OK`, `BEDROCK_ERR_INVALID_ARG`, `BEDROCK_ERR_PCAP`, or `BEDROCK_ERR_FILTER`.
- **Note:** Because it compiles against `DLT_EN10MB`, Ethernet filters like `"tcp port 80"` and `"ether proto 0x888e"` validate cleanly; Wi-Fi-only primitives may differ from a monitor-mode handle.
- **Example:**
  ```c
  char err[BEDROCK_ERRBUF_SIZE];
  if (bedrock_validate_filter("udp port 53", err, sizeof(err)) == BEDROCK_OK) {
      printf("Valid!\n");
  } else {
      printf("Syntax error: %s\n", err);
  }
  ```

---

## Packet Capture

### 13. `bedrock_capture()`
```c
bedrock_status_t bedrock_capture(bedrock_session_t *session,
                                 int max_packets,
                                 bedrock_packet_cb callback,
                                 void *user_data,
                                 char *errbuf,
                                 size_t errbuf_size);
```
- **Source:** `src/capture/loop.c` (uses `src/capture/packet.c`)
- **Parameters:**
  - `session` *(required)*: open session.
  - `max_packets`: stop after N packets, or pass `<= 0` for continuous capture until `bedrock_stop()` or `.pcap` EOF.
  - `callback` *(required)*: invoked once per matching packet.
  - `user_data`: forwarded verbatim to `callback`.
- **Returns:** `BEDROCK_OK` (when `max_packets` hit, EOF reached, or gracefully stopped via `bedrock_stop()`), `BEDROCK_ERR_INVALID_ARG`, or `BEDROCK_ERR_PCAP`.
- **Example:**
  ```c
  static void cb(const bedrock_packet_t *pkt, void *user) {
      int *n = (int *)user;
      (*n)++;
      printf("pkt #%d: %u bytes\n", *n, pkt->wire_len);
  }

  int count = 0;
  char err[BEDROCK_ERRBUF_SIZE];
  bedrock_capture(s, 10, cb, &count, err, sizeof(err));
  ```

### 14. `bedrock_stop()`
```c
void bedrock_stop(bedrock_session_t *session);
```
- **Source:** `src/capture/loop.c`
- **Behavior:** Calls `pcap_breakloop()` to interrupt an active `bedrock_capture()` or `bedrock_next()`. Safe on `NULL`, inside POSIX signal handlers, and from another thread.
- **Example (stop after 5 packets inside callback):**
  ```c
  typedef struct { bedrock_session_t *s; int n; } ctx_t;

  static void cb(const bedrock_packet_t *pkt, void *user) {
      (void)pkt;
      ctx_t *ctx = (ctx_t *)user;
      if (++ctx->n >= 5) {
          bedrock_stop(ctx->s);
      }
  }
  ```

### 15. `bedrock_next()`
```c
bedrock_status_t bedrock_next(bedrock_session_t *session,
                              bedrock_packet_t *out_packet,
                              char *errbuf,
                              size_t errbuf_size);
```
- **Source:** `src/capture/next.c` (uses `src/capture/packet.c`)
- **Behavior:** Reads exactly one packet (pull mode). Zeroes `out_packet` on timeout/EOF/error.
- **Returns:**
  - `BEDROCK_OK` — packet stored in `out_packet`
  - `BEDROCK_TIMEOUT` — read timer expired with no packet (call again in loop)
  - `BEDROCK_EOF` — stopped via `bedrock_stop()` or `.pcap` EOF reached
  - negative error code — check `errbuf`
- **Example:**
  ```c
  bedrock_packet_t pkt;
  char err[BEDROCK_ERRBUF_SIZE];
  for (;;) {
      bedrock_status_t st = bedrock_next(s, &pkt, err, sizeof(err));
      if (st == BEDROCK_OK) {
          printf("got %u bytes\n", pkt.captured_len);
      } else if (st == BEDROCK_TIMEOUT) {
          continue; /* Quiet link — keep waiting */
      } else if (st == BEDROCK_EOF) {
          break;
      } else {
          fprintf(stderr, "error: %s\n", err);
          break;
      }
  }
  ```

---

## `.pcap` File Writer

### 16. `bedrock_writer_open()`
```c
bedrock_status_t bedrock_writer_open(bedrock_session_t *session,
                                     const char *path,
                                     bedrock_writer_t **out_writer,
                                     char *errbuf,
                                     size_t errbuf_size);
```
- **Source:** `src/writer/open.c`
- **Behavior:** Opens `path` and writes the 24-byte classic PCAP header using `session`'s datalink type and snaplen.

### 17. `bedrock_writer_write()`
```c
bedrock_status_t bedrock_writer_write(bedrock_writer_t *writer,
                                      const bedrock_packet_t *packet,
                                      char *errbuf,
                                      size_t errbuf_size);
```
- **Source:** `src/writer/write.c`
- **Behavior:** Converts `timestamp_us` back into `struct timeval`, calls `pcap_dump()`, and checks `ferror()` on the underlying `FILE *` so disk-full / I/O errors are caught cleanly.

### 18. `bedrock_writer_close()`
```c
void bedrock_writer_close(bedrock_writer_t *writer);
```
- **Source:** `src/writer/close.c`
- **Behavior:** Flushes buffered packets, closes the output file, and frees `writer`. Safe on `NULL`.

### Complete Writer Example
```c
bedrock_writer_t *w = NULL;
char err[BEDROCK_ERRBUF_SIZE];

if (bedrock_writer_open(s, "filtered.pcap", &w, err, sizeof(err)) != BEDROCK_OK) {
    fprintf(stderr, "writer open failed: %s\n", err);
    return 1;
}

bedrock_packet_t pkt;
while (bedrock_next(s, &pkt, err, sizeof(err)) == BEDROCK_OK) {
    if (bedrock_writer_write(w, &pkt, err, sizeof(err)) != BEDROCK_OK) {
        fprintf(stderr, "write failed: %s\n", err);
        break;
    }
}

bedrock_writer_close(w); /* Always flush & close! */
```
