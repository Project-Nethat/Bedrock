#include "bedrock_internal.h"

#include <stdio.h>

/* Copies a human-readable error message into the caller's optional buffer.
   Silently returns if the caller passed NULL or a zero-length buffer. */
void bedrock_write_err(char *errbuf, size_t errbuf_size, const char *msg) {
    if (errbuf == NULL || errbuf_size == 0) {
        return;
    }
    /* snprintf guarantees null-termination and prevents buffer overflow. */
    snprintf(errbuf, errbuf_size, "%s", (msg != NULL) ? msg : "unknown error");
}

/* Maps every public bedrock_status_t value to a concise static label.
   Callers must NOT free the returned pointer. */
const char *bedrock_strerror(bedrock_status_t status) {
    switch (status) {
        case BEDROCK_EOF:
            return "end of stream";
        case BEDROCK_TIMEOUT:
            return "timeout";
        case BEDROCK_OK:
            return "ok";
        case BEDROCK_ERR_INVALID_ARG:
            return "invalid argument";
        case BEDROCK_ERR_NOMEM:
            return "out of memory";
        case BEDROCK_ERR_PCAP:
            return "libpcap error";
        case BEDROCK_ERR_NOT_FOUND:
            return "resource not found";
        case BEDROCK_ERR_PERMISSION:
            return "permission denied";
        case BEDROCK_ERR_FILTER:
            return "invalid filter expression";
        case BEDROCK_ERR_UNSUPPORTED:
            return "unsupported on this platform";
        default:
            return "unknown error";
    }
}
