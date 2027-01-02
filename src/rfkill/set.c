#include "bedrock_internal.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>

#ifdef __linux__

static int is_numeric_target(const char *t) {
    if (t == NULL || t[0] == '\0') return 0;
    for (size_t i = 0; t[i] != '\0'; i++) {
        if (!isdigit((unsigned char)t[i])) return 0;
    }
    return 1;
}

static const char *normalize_rfkill_type(const char *t) {
    if (t == NULL) return NULL;
    if (strcmp(t, "wifi") == 0 || strcmp(t, "wlan") == 0) return "wlan";
    if (strcmp(t, "bluetooth") == 0) return "bluetooth";
    if (strcmp(t, "uwb") == 0 || strcmp(t, "ultrawideband") == 0) return "ultrawideband";
    if (strcmp(t, "wimax") == 0) return "wimax";
    if (strcmp(t, "wwan") == 0) return "wwan";
    if (strcmp(t, "gps") == 0) return "gps";
    if (strcmp(t, "fm") == 0) return "fm";
    if (strcmp(t, "nfc") == 0) return "nfc";
    return NULL;
}

static bedrock_status_t write_soft_state(int id, int block, char *errbuf, size_t errbuf_size) {
    char path[128];
    snprintf(path, sizeof(path), "/sys/class/rfkill/rfkill%d/soft", id);
    FILE *fp = fopen(path, "w");
    if (fp == NULL) {
        int e = errno;
        bedrock_write_err(errbuf, errbuf_size, strerror(e));
        if (e == EACCES || e == EPERM) return BEDROCK_ERR_PERMISSION;
        if (e == ENOENT) return BEDROCK_ERR_NOT_FOUND;
        return BEDROCK_ERR_PCAP;
    }
    if (fputs(block ? "1\n" : "0\n", fp) == EOF || fclose(fp) != 0) {
        int e = errno;
        bedrock_write_err(errbuf, errbuf_size, strerror(e));
        return (e == EACCES || e == EPERM) ? BEDROCK_ERR_PERMISSION : BEDROCK_ERR_PCAP;
    }
    return BEDROCK_OK;
}

#endif /* __linux__ */

/* Soft-blocks or unblocks an rfkill device by numeric ID, "all", or radio type. */
bedrock_status_t bedrock_set_rfkill(const char *target,
                                    int block,
                                    char *errbuf,
                                    size_t errbuf_size) {
    if (target == NULL || target[0] == '\0' || strlen(target) > 24) {
        bedrock_write_err(errbuf, errbuf_size,
                          "invalid rfkill target (use numeric id, 'all', 'wlan', or 'bluetooth')");
        return BEDROCK_ERR_INVALID_ARG;
    }

#ifdef __linux__
    if (is_numeric_target(target)) {
        int id = 0;
        if (sscanf(target, "%d", &id) != 1 || id < 0) {
            bedrock_write_err(errbuf, errbuf_size, "invalid numeric rfkill id");
            return BEDROCK_ERR_INVALID_ARG;
        }
        return write_soft_state(id, block, errbuf, errbuf_size);
    }

    int match_all = (strcmp(target, "all") == 0);
    const char *norm_type = match_all ? NULL : normalize_rfkill_type(target);
    if (!match_all && norm_type == NULL) {
        bedrock_write_err(errbuf, errbuf_size,
                          "invalid rfkill target (use numeric id, 'all', 'wlan', 'bluetooth', etc.)");
        return BEDROCK_ERR_INVALID_ARG;
    }

    bedrock_rfkill_list_t list;
    bedrock_status_t st = bedrock_list_rfkill(&list, errbuf, errbuf_size);
    if (st != BEDROCK_OK) {
        return st;
    }

    size_t matched = 0;
    for (size_t i = 0; i < list.count; i++) {
        const bedrock_rfkill_device_t *dev = &list.items[i];
        if (!match_all && (dev->type == NULL || strcmp(dev->type, norm_type) != 0)) {
            continue;
        }
        matched++;
        st = write_soft_state(dev->id, block, errbuf, errbuf_size);
        if (st != BEDROCK_OK) {
            bedrock_free_rfkill(&list);
            return st;
        }
    }

    bedrock_free_rfkill(&list);
    if (matched == 0) {
        bedrock_write_err(errbuf, errbuf_size, "no matching rfkill devices found");
        return BEDROCK_ERR_NOT_FOUND;
    }
    return BEDROCK_OK;
#else
    (void)block;
    bedrock_write_err(errbuf, errbuf_size,
                      "rfkill control is only supported on Linux");
    return BEDROCK_ERR_UNSUPPORTED;
#endif
}
