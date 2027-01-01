# Bedrock Documentation

Complete standalone documentation for maintaining, building, understanding, and embedding **Bedrock** as an independent C11 library.

| Guide | Contents |
|---|---|
| [01 — Architecture & Internals](01-architecture.md) | Folder layout, responsibility of every `.c` file, opaque handles, memory ownership, error rollback, and thread safety. |
| [02 — Complete API Reference](02-api-reference.md) | Every macro, status code, struct, callback, and function in `include/bedrock.h` with usage snippets and edge cases. |
| [03 — Building & Integrating](03-building-and-integrating.md) | Static/shared builds, `make install`, `pkg-config`, linking from C/C++ projects, Linux `CAP_NET_RAW` permissions, and testing. |
