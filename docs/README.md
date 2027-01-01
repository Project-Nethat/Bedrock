# Bedrock Documentation

Complete, beginner-to-advanced documentation for **Bedrock** — the tiny, modular C11 packet capture wrapper around `libpcap`.

Every guide is self-contained and includes concrete C examples so you can understand both **how to use** Bedrock and **how it works internally**.

## Guides

| Guide | What It Covers |
|---|---|
| [01 — Architecture & Internals](01-architecture.md) | Why Bedrock exists, complete map of all 6 folders and 20 files, lifecycle flow, opaque handles, memory ownership rules, atomic error rollback, C11 portability, and thread/signal safety. |
| [02 — Data Types, Structs & Constants](02-data-types-and-constants.md) | Every macro, `bedrock_status_t` enum value, opaque handle, callback typedef, and struct — with **every attribute explained** (type, purpose, range, ownership, lifetime, and C examples). |
| [03 — Complete API Reference](03-api-reference.md) | Deep method-by-method reference for **all 16 public functions**: exact signature, parameter table, internal flow, return codes, edge cases, gotchas, and a **complete runnable example for every single method**. |
| [04 — Building, Installing & Integrating](04-building-and-integrating.md) | Static and shared library builds, `make install`, `pkg-config`, CMake, vendoring, C++ usage, Linux `CAP_NET_RAW` permissions, troubleshooting, and a complete end-to-end capture tool. |

## Quick Function Lookup

| Task | Function(s) |
|---|---|
| Turn status code into text | [`bedrock_strerror()`](03-api-reference.md#1-bedrock_strerror) |
| Find network adapters & IPs | [`bedrock_list_interfaces()`](03-api-reference.md#2-bedrock_list_interfaces), [`bedrock_free_interfaces()`](03-api-reference.md#3-bedrock_free_interfaces) |
| Get default live settings | [`bedrock_config_default()`](03-api-reference.md#4-bedrock_config_default) |
| Open a live interface | [`bedrock_open()`](03-api-reference.md#5-bedrock_open) |
| Open a `.pcap` file | [`bedrock_open_file()`](03-api-reference.md#6-bedrock_open_file) |
| Close any session | [`bedrock_close()`](03-api-reference.md#7-bedrock_close) |
| Inspect session metadata | [`bedrock_session_iface()`](03-api-reference.md#8-bedrock_session_iface), [`bedrock_session_datalink_name()`](03-api-reference.md#9-bedrock_session_datalink_name), [`bedrock_session_filter()`](03-api-reference.md#10-bedrock_session_filter) |
| Validate BPF filter (no `sudo`) | [`bedrock_validate_filter()`](03-api-reference.md#12-bedrock_validate_filter) |
| Apply or clear BPF filter | [`bedrock_set_filter()`](03-api-reference.md#11-bedrock_set_filter) |
| Capture packets (callback loop) | [`bedrock_capture()`](03-api-reference.md#13-bedrock_capture), [`bedrock_stop()`](03-api-reference.md#14-bedrock_stop) |
| Capture one packet (pull mode) | [`bedrock_next()`](03-api-reference.md#15-bedrock_next) |
| Write packets to `.pcap` | [`bedrock_writer_open()`](03-api-reference.md#16-bedrock_writer_open), [`bedrock_writer_write()`](03-api-reference.md#17-bedrock_writer_write), [`bedrock_writer_close()`](03-api-reference.md#18-bedrock_writer_close) |
