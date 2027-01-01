# Bedrock

A tiny, modular C11 packet capture library that wraps `libpcap` behind a clean, intuitive API — keeping `<pcap/pcap.h>` completely out of your application headers.

## Features

- **Interface discovery:** List capture-capable NICs with UP/RUNNING/LOOPBACK flags and formatted IPv4/IPv6 addresses.
- **Unified sessions:** Live interfaces and offline `.pcap` replays share the exact same `bedrock_session_t` handle.
- **Safe BPF filtering:** Compile/apply filters atomically (failed typos never wipe your active filter) plus **root-free syntax validation**.
- **Callback & pull capture:** Use `bedrock_capture()` (with thread/signal-safe `bedrock_stop()`) or step one packet at a time with `bedrock_next()`.
- **Raw frame injection:** Transmit raw L2/Radiotap frames on live interfaces with `bedrock_send()`.
- **`.pcap` writer:** Stream captured packets directly to disk with `bedrock_writer_*()`.
- **Tiny single-responsibility layout:** 20 small `.c` files across 6 focused folders.

## Requirements

- C11 compiler (`gcc` or `clang`)
- `make`
- `libpcap` headers & library (`sudo pacman -S libpcap` on Arch, `sudo apt install libpcap-dev` on Debian/Ubuntu)

## Build, Test & Install

```bash
make                # Builds libbedrock.a, examples, and runs tests
make shared         # Builds libbedrock.so
make test           # Runs root-free offline unit tests
sudo make install   # Installs header, static/shared libs, and bedrock.pc into /usr/local
```

## Quick Example

```c
#include "bedrock.h"
#include <stdio.h>

static void on_packet(const bedrock_packet_t *pkt, void *user) {
    (void)user;
    printf("captured %u/%u bytes (ts=%llu us)\n",
           pkt->captured_len, pkt->wire_len,
           (unsigned long long)pkt->timestamp_us);
}

int main(void) {
    char err[BEDROCK_ERRBUF_SIZE];
    bedrock_session_t *s = NULL;

    if (bedrock_open("lo", NULL, &s, err, sizeof(err)) != BEDROCK_OK) {
        fprintf(stderr, "open failed: %s\n", err);
        return 1;
    }

    bedrock_set_filter(s, "tcp or udp", err, sizeof(err));
    bedrock_capture(s, 5, on_packet, NULL, err, sizeof(err));
    bedrock_close(s);
    return 0;
}
```

Compile & link:
```bash
gcc -std=c11 app.c $(pkg-config --cflags --libs bedrock) -o app
# or without installing:
gcc -std=c11 -Iinclude app.c build/libbedrock.a -lpcap -o app
```

> Live capture on Linux requires `sudo` or `CAP_NET_RAW`. Offline `.pcap` replay and `bedrock_validate_filter()` require no privileges.

## Modular Design

Bedrock is **strictly capture-only** and has zero dependency on any packet decoder (such as [Bedcode](https://github.com/psycatwrist/Bedcode)). To capture *and* decode packets in an application, link both libraries and connect them in a tiny third bridge module.

## Documentation

Full guides and API reference live in [`docs/`](docs/README.md):
- [01 — Architecture & Internals](docs/01-architecture.md)
- [02 — Data Types, Structs & Constants](docs/02-data-types-and-constants.md)
- [03 — Complete API Reference](docs/03-api-reference.md)
- [04 — Building, Installing & Integrating](docs/04-building-and-integrating.md)
