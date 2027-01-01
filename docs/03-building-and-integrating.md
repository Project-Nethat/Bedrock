# 03 — Building, Installing & Integrating Bedrock

---

## Standalone Build Targets

Run from inside `bedrock/`:

| Command | Output |
|---|---|
| `make` | Builds `build/libbedrock.a`, `build/bedrock.pc`, examples, and runs tests |
| `make static` | Builds `build/libbedrock.a` and `build/bedrock.pc` |
| `make shared` | Builds `build/libbedrock.so.0.1.0` (+ `.so.0` and `.so` symlinks) |
| `make examples` | Builds `bin/list_ifaces` and `bin/capture_pcap` |
| `make test` | Builds and runs root-free `bin/test_bedrock` |
| `sudo make install` | Installs header, static & shared libraries, and `bedrock.pc` |
| `sudo make uninstall` | Removes all installed files |
| `make clean` | Deletes `build/` and `bin/` |

### Custom Install Prefix
```bash
make install PREFIX=/opt/bedrock
# or for distro packaging:
make install DESTDIR=/tmp/pkg PREFIX=/usr
```

---

## Integrating Into Another Project

### Option 1: Installed + `pkg-config`
```bash
gcc -std=c11 my_app.c $(pkg-config --cflags --libs bedrock) -o my_app
```
For static linking:
```bash
gcc -std=c11 my_app.c $(pkg-config --cflags --libs --static bedrock) -o my_app
```

### Option 2: Vendored / Git Submodule (no install needed)
Add `bedrock/` inside your project, build `build/libbedrock.a`, and link:
```bash
gcc -std=c11 -Ibedrock/include my_app.c bedrock/build/libbedrock.a -lpcap -o my_app
```

### Option 3: C++ Projects
`include/bedrock.h` wraps declarations in `extern "C"`, so you can `#include "bedrock.h"` directly from C++.

---

## Linux Live Capture Permissions

Opening a live interface requires `CAP_NET_RAW`:
```bash
# Run as root:
sudo ./bin/capture_pcap lo 5 "tcp or udp"

# Or grant capabilities once to a binary (note: rebuilding resets caps):
sudo setcap cap_net_raw=eip ./bin/capture_pcap
```

No special permissions are needed for:
- `bedrock_list_interfaces()` (though some restricted environments may hide live stats)
- `bedrock_validate_filter()`
- `bedrock_open_file()` / `bedrock_writer_*()`

---

## Running Standalone Examples

```bash
./bin/list_ifaces
sudo ./bin/capture_pcap lo 5 "tcp or udp" /tmp/out.pcap
./bin/capture_pcap --file /tmp/out.pcap 0 "tcp"
```
