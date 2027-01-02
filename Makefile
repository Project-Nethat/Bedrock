# Standalone Bedrock Makefile
# Works identically when extracted into its own repository.

CC      := gcc
AR      := ar
INSTALL := install
PREFIX  ?= /usr/local
LIBDIR  ?= $(PREFIX)/lib
INCDIR  ?= $(PREFIX)/include
PCDIR   ?= $(LIBDIR)/pkgconfig

VERSION := 0.1.0
SOVERSION := 0

CFLAGS    := -std=c11 -Wall -Wextra -Wpedantic -O2 -Iinclude -Isrc/internal
PICFLAGS  := -fPIC
PCAP_LIBS := $(shell pkg-config --libs libpcap 2>/dev/null || echo -lpcap)

BUILD_DIR := build
BIN_DIR   := bin

SRCS := src/internal/error.c \
        src/internal/string.c \
        src/interfaces/format_addr.c \
        src/interfaces/list.c \
        src/interfaces/free.c \
        src/rfkill/list.c \
        src/rfkill/set.c \
        src/session/config.c \
        src/session/open_live.c \
        src/session/open_file.c \
        src/session/close.c \
        src/session/info.c \
        src/filter/compile.c \
        src/filter/apply.c \
        src/filter/validate.c \
        src/capture/packet.c \
        src/capture/loop.c \
        src/capture/next.c \
        src/capture/send.c \
        src/writer/open.c \
        src/writer/write.c \
        src/writer/close.c

OBJS     := $(patsubst src/%.c,$(BUILD_DIR)/%.o,$(SRCS))
PIC_OBJS := $(patsubst src/%.c,$(BUILD_DIR)/pic/%.o,$(SRCS))

STATIC_LIB := $(BUILD_DIR)/libbedrock.a
SHARED_LIB := $(BUILD_DIR)/libbedrock.so.$(VERSION)
SHARED_SO  := $(BUILD_DIR)/libbedrock.so
SHARED_MAJ := $(BUILD_DIR)/libbedrock.so.$(SOVERSION)
PC_FILE    := $(BUILD_DIR)/bedrock.pc

EX_LIST    := $(BIN_DIR)/list_ifaces
EX_CAPTURE := $(BIN_DIR)/capture_pcap
TEST_BIN   := $(BIN_DIR)/test_bedrock

.PHONY: all static shared examples test install uninstall clean

all: static examples test

static: $(STATIC_LIB) $(PC_FILE)

shared: $(SHARED_LIB) $(PC_FILE)

examples: $(EX_LIST) $(EX_CAPTURE)

$(BUILD_DIR):
	@mkdir -p $(BUILD_DIR)

$(BIN_DIR):
	@mkdir -p $(BIN_DIR)

$(BUILD_DIR)/%.o: src/%.c include/bedrock.h src/internal/bedrock_internal.h
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD_DIR)/pic/%.o: src/%.c include/bedrock.h src/internal/bedrock_internal.h
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(PICFLAGS) -c $< -o $@

$(STATIC_LIB): $(OBJS)
	$(AR) rcs $@ $^

$(SHARED_LIB): $(PIC_OBJS)
	$(CC) -shared -Wl,-soname,libbedrock.so.$(SOVERSION) $(PIC_OBJS) -o $@ $(PCAP_LIBS)
	ln -sf libbedrock.so.$(VERSION) $(SHARED_MAJ)
	ln -sf libbedrock.so.$(SOVERSION) $(SHARED_SO)

$(PC_FILE): bedrock.pc.in | $(BUILD_DIR)
	sed -e 's|@PREFIX@|$(PREFIX)|g' \
	    -e 's|@LIBDIR@|$(LIBDIR)|g' \
	    -e 's|@INCDIR@|$(INCDIR)|g' \
	    -e 's|@VERSION@|$(VERSION)|g' $< > $@

$(EX_LIST): examples/list_ifaces.c $(STATIC_LIB) include/bedrock.h | $(BIN_DIR)
	$(CC) -std=c11 -Wall -Wextra -Wpedantic -O2 -Iinclude $< $(STATIC_LIB) -o $@ $(PCAP_LIBS)

$(EX_CAPTURE): examples/capture_pcap.c $(STATIC_LIB) include/bedrock.h | $(BIN_DIR)
	$(CC) -std=c11 -Wall -Wextra -Wpedantic -O2 -Iinclude $< $(STATIC_LIB) -o $@ $(PCAP_LIBS)

$(TEST_BIN): tests/test_bedrock.c $(STATIC_LIB) include/bedrock.h | $(BIN_DIR)
	$(CC) -std=c11 -Wall -Wextra -Wpedantic -O2 -Iinclude $< $(STATIC_LIB) -o $@ $(PCAP_LIBS)

test: $(TEST_BIN)
	./$(TEST_BIN)

install: static shared
	$(INSTALL) -d $(DESTDIR)$(INCDIR) $(DESTDIR)$(LIBDIR) $(DESTDIR)$(PCDIR)
	$(INSTALL) -m 644 include/bedrock.h $(DESTDIR)$(INCDIR)/bedrock.h
	$(INSTALL) -m 644 $(STATIC_LIB) $(DESTDIR)$(LIBDIR)/libbedrock.a
	$(INSTALL) -m 755 $(SHARED_LIB) $(DESTDIR)$(LIBDIR)/libbedrock.so.$(VERSION)
	ln -sf libbedrock.so.$(VERSION) $(DESTDIR)$(LIBDIR)/libbedrock.so.$(SOVERSION)
	ln -sf libbedrock.so.$(SOVERSION) $(DESTDIR)$(LIBDIR)/libbedrock.so
	$(INSTALL) -m 644 $(PC_FILE) $(DESTDIR)$(PCDIR)/bedrock.pc

uninstall:
	rm -f $(DESTDIR)$(INCDIR)/bedrock.h \
	      $(DESTDIR)$(LIBDIR)/libbedrock.a \
	      $(DESTDIR)$(LIBDIR)/libbedrock.so \
	      $(DESTDIR)$(LIBDIR)/libbedrock.so.$(SOVERSION) \
	      $(DESTDIR)$(LIBDIR)/libbedrock.so.$(VERSION) \
	      $(DESTDIR)$(PCDIR)/bedrock.pc

clean:
	rm -rf $(BUILD_DIR) $(BIN_DIR)
