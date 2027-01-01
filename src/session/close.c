#include "bedrock_internal.h"

#include <stdlib.h>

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
