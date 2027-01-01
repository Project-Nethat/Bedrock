#include "bedrock_internal.h"

#include <stdlib.h>
#include <string.h>

char *bedrock_dup_string(const char *src) {
    if (src == NULL) {
        return NULL;
    }
    size_t len = strlen(src) + 1;
    char *copy = malloc(len);
    if (copy == NULL) {
        return NULL;
    }
    memcpy(copy, src, len);
    return copy;
}
