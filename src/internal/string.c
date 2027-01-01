#include "bedrock_internal.h"

#include <stdlib.h>
#include <string.h>

/* Allocates an independent heap copy of a NUL-terminated string.
   Used instead of strdup() for strict C11 portability without relying on extensions. */
char *bedrock_dup_string(const char *src) {
    if (src == NULL) {
        return NULL;
    }
    /* Include room for the terminating '\0' byte. */
    size_t len = strlen(src) + 1;
    char *copy = malloc(len);
    if (copy == NULL) {
        return NULL;
    }
    memcpy(copy, src, len);
    return copy;
}
