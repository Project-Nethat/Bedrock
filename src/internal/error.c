#include "bedrock_internal.h"

#include <stdio.h>

void bedrock_write_err(char *errbuf, size_t errbuf_size, const char *msg) {
    if (errbuf == NULL || errbuf_size == 0) {
        return;
    }
    snprintf(errbuf, errbuf_size, "%s", (msg != NULL) ? msg : "unknown error");
}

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
        default:
            return "unknown error";
    }
}
