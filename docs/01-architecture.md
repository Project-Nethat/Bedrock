# 01 — Architecture & Internals

Bedrock is built around one core promise: **give C applications a clean, beginner-friendly packet capture API while hiding `<pcap/pcap.h>` completely inside `src/`.**

Your application only ever includes **`include/bedrock.h`**. It never deals with `pcap_t`, `pcap_if_t`, `struct bpf_program`, `pcap_dumper_t`, or `pcap_pkthdr`.

---

## Folder & File Map

`src/` contains **19 tiny `.c` files** (9–130 lines each) and **1 internal header**, split into 6 single-responsibility departments:

```text
bedrock/
├── include/
│   └── bedrock.h              # Public API only — zero libpcap includes
└── src/
    ├── internal/              # Shared toolbox used by all other folders
    │   ├── bedrock_internal.h # Opaque struct defs, defaults, _DEFAULT_SOURCE, internal protos
    │   ├── error.c            # bedrock_write_err() + public bedrock_strerror()
    │   └── string.c           # bedrock_dup_string() (portable C11 heap copy)
    ├── interfaces/            # Network adapter discovery
    │   ├── format_addr.c      # bedrock_format_sockaddr() (AF_INET / AF_INET6 -> text)
    │   ├── list.c             # bedrock_list_interfaces() + two-pass collect_addresses()
    │   └── free.c             # bedrock_free_interfaces() (NULL & double-free safe)
    ├── session/               # Capture handle lifecycle & read-only metadata
    │   ├── config.c           # bedrock_config_default()
    │   ├── open_live.c        # bedrock_open() (two-step pcap_create + pcap_activate)
    │   ├── open_file.c        # bedrock_open_file() (classic .pcap replay)
    │   ├── close.c            # bedrock_close() (NULL safe)
    │   └── info.c             # bedrock_session_iface / datalink_name / filter()
    ├── filter/                # BPF filter syntax checking & attachment
    │   ├── compile.c          # Shared bedrock_compile_bpf() helper
    │   ├── apply.c            # Atomic bedrock_set_filter() with rollback on failure
    │   └── validate.c         # Root-free bedrock_validate_filter() (pcap_open_dead)
    ├── capture/               # Reading packets (push callback OR pull loop)
    │   ├── packet.c           # bedrock_fill_packet() (timeval -> uint64_t microseconds)
    │   ├── loop.c             # bedrock_capture() + bedrock_stop()
    │   └── next.c             # bedrock_next()
    └── writer/                # Saving packets to classic .pcap files
        ├── open.c             # bedrock_writer_open()
        ├── write.c            # bedrock_writer_write() (checks ferror())
        └── close.c            # bedrock_writer_close() (NULL safe)
```

---

## How the Pieces Work Together

```mermaid
flowchart LR
    App["Your Application\n(#include \"bedrock.h\")"] --> IF["interfaces/\nlist & free"]
    App --> CFG["session/config.c\ndefault options"]
    CFG --> OPEN["session/open_live.c\nor open_file.c"]
    OPEN --> SES["bedrock_session_t\n(opaque handle)"]
    SES --> FLT["filter/apply.c\n(uses compile.c)"]
    APPVAL["filter/validate.c\n(no session, no sudo)"] -.-> COMP["filter/compile.c"]
    FLT --> CAP["capture/loop.c\nor capture/next.c"]
    CAP --> PKT["capture/packet.c\n(bedrock_packet_t)"]
    PKT --> WRT["writer/open, write, close\n(optional .pcap save)"]
    CAP --> CLS["session/close.c"]
```

### Internal Structs (`src/internal/bedrock_internal.h`)

Callers never see these fields — they only hold pointers (`bedrock_session_t *`, `bedrock_writer_t *`):

```c
struct bedrock_session {
    pcap_t *handle;      /* Live or offline libpcap handle */
    char *iface_name;    /* Owned copy of NIC name or .pcap file path */
    char *active_filter; /* Owned copy of active BPF filter, or NULL */
    int datalink;        /* Cached DLT_* value (e.g. DLT_EN10MB = 1) */
    int is_offline;      /* 1 for .pcap files, 0 for live interfaces */
};

struct bedrock_writer {
    pcap_dumper_t *dumper; /* libpcap output file handle */
};
```

---

## Five Core Engineering Guarantees

### 1. Strict Memory Ownership
| Resource | Created By | Owned By | Released By |
|---|---|---|---|
| `bedrock_iface_list_t` contents | `bedrock_list_interfaces()` | Caller | `bedrock_free_interfaces(&list)` |
| `bedrock_session_t *` | `bedrock_open()` / `bedrock_open_file()` | Caller | `bedrock_close(session)` |
| `bedrock_writer_t *` | `bedrock_writer_open()` | Caller | `bedrock_writer_close(writer)` |
| `bedrock_packet_t.data` | `libpcap` internal buffer | **`libpcap` (borrowed!)** | Never free; copy if kept past callback/`next()` |
| `bedrock_session_*()` strings | `session` | `session` | Freed on next `set_filter()` or `close()` |
| `bedrock_strerror()` string | Static literal | Library | Never free |

### 2. Zero Partial Leaks on Error
- Every constructor/output function clears its output pointer (`*out_session = NULL`, `out_list->items = NULL`, etc.) **before** validating inputs or allocating memory.
- If `bedrock_list_interfaces()` runs out of memory partway through device #4 of 8, it calls `pcap_freealldevs()` and `bedrock_free_interfaces(out_list)` so zero bytes leak.
- `bedrock_open()` cleans up `session->iface_name`, `handle`, and `session` on every error exit.

### 3. Atomic Filter Replacement
In `src/filter/apply.c`, Bedrock duplicates the new filter string and compiles it with `pcap_compile()` **before** modifying `session` or freeing `session->active_filter`. If the user types a bad filter like `"tcp((("`, Bedrock returns `BEDROCK_ERR_FILTER` and the old working filter keeps running untouched.

### 4. Strict C11 Portability
`src/internal/bedrock_internal.h` defines `#define _DEFAULT_SOURCE` once before `<pcap/pcap.h>` so BSD/POSIX types (`u_char`, `u_int`, `u_short`) are available under strict `-std=c11 -Wall -Wextra -Wpedantic -O2` — producing **zero compiler warnings**.

### 5. Safe Cleanup & Signal Handling
- `bedrock_close(NULL)`, `bedrock_writer_close(NULL)`, `bedrock_stop(NULL)`, and `bedrock_free_interfaces(NULL)` are all safe no-ops.
- `bedrock_free_interfaces(&list)` zeroes `items` and `count`, so accidentally calling it twice is also safe.
- `bedrock_stop(session)` calls `pcap_breakloop()` and is safe to invoke from a POSIX signal handler (e.g. `SIGINT` / Ctrl+C) or from another thread.
- Do **not** read from the same `bedrock_session_t *` from two threads simultaneously. Create separate sessions if you need parallel readers.
