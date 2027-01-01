#include "bedrock_internal.h"

/* Read-only accessors that keep struct bedrock_session opaque to callers. */

/* Returns the interface name (live) or file path (offline) bound to session. */
const char *bedrock_session_iface(const bedrock_session_t *session) {
    if (session == NULL) {
        return NULL;
    }
    return session->iface_name;
}

/* Returns the libpcap link-layer name (e.g. "EN10MB", "IEEE802_11_RADIO"). */
const char *bedrock_session_datalink_name(const bedrock_session_t *session) {
    if (session == NULL) {
        return NULL;
    }
    const char *name = pcap_datalink_val_to_name(session->datalink);
    return (name != NULL) ? name : "unknown";
}

/* Returns the active BPF filter string, or NULL when matching all packets. */
const char *bedrock_session_filter(const bedrock_session_t *session) {
    if (session == NULL) {
        return NULL;
    }
    return session->active_filter;
}
