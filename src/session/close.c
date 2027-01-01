#include "bedrock_internal.h"

#include <stdlib.h>

/* Closes the underlying libpcap handle and frees all memory owned by session.
   Safe to call on NULL to simplify caller cleanup paths. */
void bedrock_close(bedrock_session_t *session) {
    if (session == NULL) {
        return;
    }
    if (session->handle != NULL) {
        pcap_close(session->handle);
    }
    free(session->active_filter);
    free(session->iface_name);
    free(session);
}
