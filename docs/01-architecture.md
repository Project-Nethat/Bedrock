# 01 — Architecture & Internals

Bedrock is designed around **one strict rule**: keep `<pcap/pcap.h>` completely hidden inside `src/` so callers only depend on `include/bedrock.h`.

---

## Source Layout

```text
bedrock/src/
├── internal/
│   ├── bedrock_internal.h   # Shared opaque struct definitions, defaults, internal prototypes
│   ├── error.c              # bedrock_strerror() & bedrock_write_err()
│   └── string.c             # bedrock_dup_string() (portable C11 heap copy)
├── interfaces/
│   ├── format_addr.c        # AF_INET / AF_INET6 sockaddr -> string
│   ├── list.c               # bedrock_list_interfaces() + two-pass collect_addresses()
│   └── free.c               # bedrock_free_interfaces() (NULL & double-free safe)
├── session/
│   ├── config.c             # bedrock_config_default()
│   ├── open_live.c          # bedrock_open() (two-step pcap_create + pcap_activate)
│   ├── open_file.c          # bedrock_open_file() (classic .pcap replay)
│   ├── close.c              # bedrock_close() (NULL safe)
│   └── info.c               # Read-only getters: iface, datalink_name, filter
├── filter/
│   ├── compile.c            # Shared bedrock_compile_bpf() wrapper
│   ├── apply.c              # Atomic bedrock_set_filter() with rollback on error
│   └── validate.c           # Root-free bedrock_validate_filter() via pcap_open_dead
├── capture/
│   ├── packet.c             # bedrock_fill_packet() (timeval -> uint64_t us)
│   ├── loop.c               # Callback-based bedrock_capture() + bedrock_stop()
│   └── next.c               # Pull-based bedrock_next()
└── writer/
    ├── open.c               # bedrock_writer_open()
    ├── write.c              # bedrock_writer_write() (with ferror check)
    └── close.c              # bedrock_writer_close() (NULL safe)
```

---

## Lifecycle Diagram

```mermaid
flowchart LR
    List["interfaces/list.c"] --> Free["interfaces/free.c"]
    Cfg["session/config.c"] --> Live["session/open_live.c"]
    File["session/open_file.c"] --> Session["bedrock_session_t"]
    Live --> Session
    Session --> Filter["filter/apply.c\n(uses compile.c)"]
    Filter --> Cap["capture/loop.c\nor capture/next.c"]
    Cap --> Writer["writer/open/write/close"]
    Cap --> Close["session/close.c"]
```

---

## Key Design Decisions

### 1. Opaque Handles
`bedrock_session_t` and `bedrock_writer_t` are forward-declared in `include/bedrock.h` and defined only in `src/internal/bedrock_internal.h`. Callers pass pointers around and cannot accidentally corrupt `pcap_t *` or leak memory.

### 2. Strict Memory Ownership
| Function | Who Owns Memory? | How to Release |
|---|---|---|
| `bedrock_list_interfaces()` | Caller owns all strings and arrays | `bedrock_free_interfaces(&list)` |
| `bedrock_open()` / `bedrock_open_file()` | Caller owns the session handle | `bedrock_close(session)` |
| `bedrock_writer_open()` | Caller owns the writer handle | `bedrock_writer_close(writer)` |
| `bedrock_packet_t.data` | **Borrowed** from `libpcap` | Copy bytes if needed after callback / next read |
| `bedrock_session_*()` returned strings | Owned by `session` | Valid until next `set_filter()` or `close()` |
| `bedrock_strerror()` | Static string literal | Never free |

### 3. Atomic Error Handling & Rollback
- Functions initialize output pointers to `NULL` / empty before validating args or allocating.
- On partial allocation failure in `interfaces/list.c`, `bedrock_free_interfaces()` cleans up every already-copied entry before returning `BEDROCK_ERR_NOMEM`.
- In `filter/apply.c`, the new filter string is duplicated and compiled **before** installing or freeing the old `active_filter` — so a syntax typo leaves the previous filter intact.

### 4. Strict C11 Portability
`src/internal/bedrock_internal.h` defines `_DEFAULT_SOURCE` once before `<pcap/pcap.h>` so all 19 translation units compile cleanly under `-std=c11 -Wall -Wextra -Wpedantic -O2`.

### 5. Thread & Signal Safety
- Do not share one `bedrock_session_t *` concurrently across two reading threads.
- Calling **`bedrock_stop(session)`** from another thread or a POSIX signal handler is explicitly supported via `pcap_breakloop()`.
- `bedrock_validate_filter()` uses its own temporary `pcap_open_dead()` handle, so it is safe to call anytime.
