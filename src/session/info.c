#include "bedrock_internal.h"

const char *bedrock_session_iface(const bedrock_session_t *session) {
    if (session == NULL) {
        return NULL;
    }
    return session->iface_name;
}

const char *bedrock_session_datalink_name(const bedrock_session_t *session) {
    if (session == NULL) {
        return NULL;
    }
    const char *name = pcap_datalink_val_to_name(session->datalink);
    return (name != NULL) ? name : "unknown";
}

const char *bedrock_session_filter(const bedrock_session_t *session) {
    if (session == NULL) {
        return NULL;
    }
    return session->active_filter;
}
