#include "bedrock_internal.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef __linux__

static void trim_ws(char *s) {
    size_t n = strlen(s);
    while (n > 0 && (s[n - 1] == '\n' || s[n - 1] == '\r' || s[n - 1] == ' ')) {
        s[--n] = '\0';
    }
}

static int read_sysfs_str(const char *path, char *out, size_t out_sz) {
    FILE *fp = fopen(path, "r");
    if (!fp) return -1;
    if (!fgets(out, (int)out_sz, fp)) {
        fclose(fp);
        return -1;
    }
    fclose(fp);
    trim_ws(out);
    return 0;
}

static int cmp_rfkill_dev(const void *a, const void *b) {
    const bedrock_rfkill_device_t *da = (const bedrock_rfkill_device_t *)a;
    const bedrock_rfkill_device_t *db = (const bedrock_rfkill_device_t *)b;
    return (da->id > db->id) - (da->id < db->id);
}

#endif /* __linux__ */

/* Lists OS radio kill-switch (rfkill) devices. */
bedrock_status_t bedrock_list_rfkill(bedrock_rfkill_list_t *out_list,
                                     char *errbuf,
                                     size_t errbuf_size) {
    if (out_list == NULL) {
        bedrock_write_err(errbuf, errbuf_size, "out_list must not be NULL");
        return BEDROCK_ERR_INVALID_ARG;
    }
    out_list->items = NULL;
    out_list->count = 0;

#ifdef __linux__
    DIR *dir = opendir("/sys/class/rfkill");
    if (dir == NULL) {
        if (errno == ENOENT) {
            /* Kernel has no rfkill entries yet — return empty list cleanly. */
            return BEDROCK_OK;
        }
        bedrock_write_err(errbuf, errbuf_size, strerror(errno));
        return (errno == EACCES || errno == EPERM) ? BEDROCK_ERR_PERMISSION : BEDROCK_ERR_NOT_FOUND;
    }

    size_t cap = 8;
    bedrock_rfkill_device_t *items = calloc(cap, sizeof(*items));
    if (items == NULL) {
        closedir(dir);
        bedrock_write_err(errbuf, errbuf_size, "out of memory allocating rfkill list");
        return BEDROCK_ERR_NOMEM;
    }

    size_t count = 0;
    struct dirent *ent;
    while ((ent = readdir(dir)) != NULL) {
        if (strncmp(ent->d_name, "rfkill", 6) != 0) continue;
        const char *num = ent->d_name + 6;
        if (!isdigit((unsigned char)num[0])) continue;

        if (count == cap) {
            size_t next_cap = cap * 2;
            bedrock_rfkill_device_t *tmp = realloc(items, next_cap * sizeof(*items));
            if (tmp == NULL) {
                closedir(dir);
                out_list->items = items;
                out_list->count = count;
                bedrock_free_rfkill(out_list);
                bedrock_write_err(errbuf, errbuf_size, "out of memory growing rfkill list");
                return BEDROCK_ERR_NOMEM;
            }
            items = tmp;
            cap = next_cap;
        }

        bedrock_rfkill_device_t *dev = &items[count];
        memset(dev, 0, sizeof(*dev));
        dev->id = atoi(num);

        char path[320];
        char name_buf[128];
        char type_buf[64];
        char val_buf[32];

        snprintf(path, sizeof(path), "/sys/class/rfkill/%s/name", ent->d_name);
        if (read_sysfs_str(path, name_buf, sizeof(name_buf)) != 0) {
            snprintf(name_buf, sizeof(name_buf), "%s", ent->d_name);
        }
        snprintf(path, sizeof(path), "/sys/class/rfkill/%s/type", ent->d_name);
        if (read_sysfs_str(path, type_buf, sizeof(type_buf)) != 0) {
            snprintf(type_buf, sizeof(type_buf), "unknown");
        }
        snprintf(path, sizeof(path), "/sys/class/rfkill/%s/soft", ent->d_name);
        if (read_sysfs_str(path, val_buf, sizeof(val_buf)) == 0) {
            dev->soft_blocked = (atoi(val_buf) != 0) ? 1 : 0;
        }
        snprintf(path, sizeof(path), "/sys/class/rfkill/%s/hard", ent->d_name);
        if (read_sysfs_str(path, val_buf, sizeof(val_buf)) == 0) {
            dev->hard_blocked = (atoi(val_buf) != 0) ? 1 : 0;
        }

        dev->name = bedrock_dup_string(name_buf);
        dev->type = bedrock_dup_string(type_buf);
        if (dev->name == NULL || dev->type == NULL) {
            closedir(dir);
            out_list->items = items;
            out_list->count = count + 1;
            bedrock_free_rfkill(out_list);
            bedrock_write_err(errbuf, errbuf_size, "out of memory copying rfkill strings");
            return BEDROCK_ERR_NOMEM;
        }
        count++;
    }
    closedir(dir);

    if (count > 1) {
        qsort(items, count, sizeof(items[0]), cmp_rfkill_dev);
    }

    out_list->items = items;
    out_list->count = count;
    return BEDROCK_OK;
#else
    bedrock_write_err(errbuf, errbuf_size,
                      "rfkill device enumeration is only supported on Linux");
    return BEDROCK_ERR_UNSUPPORTED;
#endif
}

/* Frees all memory owned by a bedrock_rfkill_list_t. */
void bedrock_free_rfkill(bedrock_rfkill_list_t *list) {
    if (list == NULL) return;
    for (size_t i = 0; i < list->count; i++) {
        free(list->items[i].name);
        free(list->items[i].type);
    }
    free(list->items);
    list->items = NULL;
    list->count = 0;
}
