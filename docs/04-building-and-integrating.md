# 04 — Building, Installing & Integrating Bedrock

---

## Build Targets

Run from inside `bedrock/`:

| Command | Output |
|---|---|
| `make` | Builds `build/libbedrock.a`, `build/bedrock.pc`, examples, and runs tests |
| `make static` | Builds `build/libbedrock.a` and `build/bedrock.pc` |
| `make shared` | Builds `build/libbedrock.so.0.1.0` + `.so.0` and `.so` symlinks |
| `make examples` | Builds `bin/list_ifaces` and `bin/capture_pcap` |
| `make test` | Builds and runs root-free `bin/test_bedrock` |
| `sudo make install` | Installs header, static & shared libs, and `bedrock.pc` into `PREFIX` (default `/usr/local`) |
| `sudo make uninstall` | Removes all installed files |
| `make clean` | Deletes `build/` and `bin/` |

### Custom Prefix or Packaging (`DESTDIR`)
```bash
sudo make install PREFIX=/opt/bedrock
# Or staged install for package managers:
make install DESTDIR=/tmp/bedrock-pkg PREFIX=/usr
```

---

## Integrating Into Your Project

### 1. Installed + `pkg-config` (recommended)
```bash
gcc -std=c11 my_app.c $(pkg-config --cflags --libs bedrock) -o my_app

# Static linking:
gcc -std=c11 my_app.c $(pkg-config --cflags --libs --static bedrock) -o my_app
```

### 2. Vendored / Git Submodule
Copy or submodule `bedrock/` into your project, run `make -C bedrock static`, and link:
```bash
gcc -std=c11 -Ibedrock/include my_app.c bedrock/build/libbedrock.a -lpcap -o my_app
```

### 3. From C++
`include/bedrock.h` wraps all declarations in `extern "C"`, so include it normally:
```cpp
#include "bedrock.h"
```

### 4. From a `CMakeLists.txt`
```cmake
find_package(PkgConfig REQUIRED)
pkg_check_modules(BEDROCK REQUIRED bedrock)

add_executable(my_app main.c)
target_include_directories(my_app PRIVATE ${BEDROCK_INCLUDE_DIRS})
target_link_libraries(my_app PRIVATE ${BEDROCK_LIBRARIES})
```

---

## Complete End-to-End Example (Ctrl+C Safe Live Capture to `.pcap`)

```c
#include "bedrock.h"

#include <signal.h>
#include <stdio.h>

static bedrock_session_t *g_session = NULL;

static void on_sigint(int sig) {
    (void)sig;
    bedrock_stop(g_session); /* Safe inside signal handlers */
}

typedef struct state {
    unsigned long count;
    bedrock_writer_t *writer;
} state_t;

static void on_packet(const bedrock_packet_t *pkt, void *user) {
    state_t *st = (state_t *)user;
    st->count++;
    printf("#%lu  %u/%u B  ts=%llu us\n",
           st->count, pkt->captured_len, pkt->wire_len,
           (unsigned long long)pkt->timestamp_us);
    bedrock_writer_write(st->writer, pkt, NULL, 0);
}

int main(int argc, char **argv) {
    const char *iface = (argc > 1) ? argv[1] : "lo";
    const char *filter = (argc > 2) ? argv[2] : "tcp or udp";
    const char *outfile = (argc > 3) ? argv[3] : "capture.pcap";

    char err[BEDROCK_ERRBUF_SIZE];
    if (bedrock_validate_filter(filter, err, sizeof(err)) != BEDROCK_OK) {
        fprintf(stderr, "Invalid filter '%s': %s\n", filter, err);
        return 1;
    }

    bedrock_status_t rc = bedrock_open(iface, NULL, &g_session, err, sizeof(err));
    if (rc != BEDROCK_OK) {
        fprintf(stderr, "Open failed (%s): %s\n", bedrock_strerror(rc), err);
        return 1;
    }

    if (bedrock_set_filter(g_session, filter, err, sizeof(err)) != BEDROCK_OK) {
        fprintf(stderr, "Filter failed: %s\n", err);
        bedrock_close(g_session);
        return 1;
    }

    state_t st = {0, NULL};
    if (bedrock_writer_open(g_session, outfile, &st.writer, err, sizeof(err)) != BEDROCK_OK) {
        fprintf(stderr, "Writer failed: %s\n", err);
        bedrock_close(g_session);
        return 1;
    }

    signal(SIGINT, on_sigint);
    printf("Capturing on %s (%s) filter=\"%s\" -> %s (Ctrl+C to stop)\n",
           bedrock_session_iface(g_session),
           bedrock_session_datalink_name(g_session),
           filter, outfile);

    bedrock_capture(g_session, 0, on_packet, &st, err, sizeof(err));
    printf("Saved %lu packet(s) to %s.\n", st.count, outfile);

    bedrock_writer_close(st.writer);
    bedrock_close(g_session);
    g_session = NULL;
    return 0;
}
```

---

## Linux Permissions & Troubleshooting

- **`permission denied` on live capture:** Run with `sudo`, or grant capabilities once:
  ```bash
  sudo setcap cap_net_raw=eip ./bin/capture_pcap
  ```
  *(Recompiling replaces the binary and clears capabilities.)*
- **`libbedrock.so.0: cannot open shared object file`:** Run `sudo ldconfig` after `sudo make install` (or set `LD_LIBRARY_PATH=/usr/local/lib`).
- **Testing without `sudo`:** Use `make test` or `./bin/capture_pcap --file sample.pcap 0 "tcp"`.
