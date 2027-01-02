#include "bedrock_internal.h"

#include <stdlib.h>

/* Translates common negative pcap_activate() status codes into specific
   Bedrock error codes so apps can react appropriately (e.g. suggest sudo). */
static bedrock_status_t map_activate_error(int rc) {
    switch (rc) {
        case PCAP_ERROR_NO_SUCH_DEVICE:
            return BEDROCK_ERR_NOT_FOUND;
        case PCAP_ERROR_PERM_DENIED:
            return BEDROCK_ERR_PERMISSION;
        default:
            return BEDROCK_ERR_PCAP;
    }
}

/* Opens a live capture session using libpcap's modern two-step API
   (pcap_create -> configure options -> pcap_activate). */
bedrock_status_t bedrock_open(const char *iface_name,
                              const bedrock_config_t *config,
                              bedrock_session_t **out_session,
                              char *errbuf,
                              size_t errbuf_size) {
    if (out_session == NULL) {
        bedrock_write_err(errbuf, errbuf_size, "out_session must not be NULL");
        return BEDROCK_ERR_INVALID_ARG;
    }
    /* Clear output pointer first so callers never observe a stale handle on error. */
    *out_session = NULL;

    if (iface_name == NULL || iface_name[0] == '\0') {
        bedrock_write_err(errbuf, errbuf_size, "iface_name must not be empty");
        return BEDROCK_ERR_INVALID_ARG;
    }

    /* Use caller configuration when provided, otherwise fall back to defaults. */
    bedrock_config_t cfg = (config != NULL) ? *config : bedrock_config_default();
    if (cfg.snaplen <= 0) {
        bedrock_write_err(errbuf, errbuf_size, "snaplen must be positive");
        return BEDROCK_ERR_INVALID_ARG;
    }
    if (cfg.timeout_ms < 0) {
        bedrock_write_err(errbuf, errbuf_size, "timeout_ms must be non-negative");
        return BEDROCK_ERR_INVALID_ARG;
    }

    bedrock_session_t *session = calloc(1, sizeof(*session));
    if (session == NULL) {
        bedrock_write_err(errbuf, errbuf_size, "failed to allocate capture session");
        return BEDROCK_ERR_NOMEM;
    }

    /* Store an owned copy so the caller may free or overwrite iface_name later. */
    session->iface_name = bedrock_dup_string(iface_name);
    if (session->iface_name == NULL) {
        free(session);
        bedrock_write_err(errbuf, errbuf_size, "failed to copy interface name");
        return BEDROCK_ERR_NOMEM;
    }

    char pcap_errbuf[PCAP_ERRBUF_SIZE];
    pcap_t *handle = pcap_create(iface_name, pcap_errbuf);
    if (handle == NULL) {
        bedrock_write_err(errbuf, errbuf_size, pcap_errbuf);
        free(session->iface_name);
        free(session);
        return BEDROCK_ERR_PCAP;
    }

    /* Options must be set before calling pcap_activate(). */
    if (pcap_set_snaplen(handle, cfg.snaplen) != 0 ||
        pcap_set_promisc(handle, cfg.promiscuous != 0) != 0 ||
        pcap_set_timeout(handle, cfg.timeout_ms) != 0) {
        bedrock_write_err(errbuf, errbuf_size, pcap_geterr(handle));
        pcap_close(handle);
        free(session->iface_name);
        free(session);
        return BEDROCK_ERR_PCAP;
    }

    /* Negative return values indicate fatal errors; positive values are warnings. */
    int rc = pcap_activate(handle);
    if (rc < 0) {
        bedrock_write_err(errbuf, errbuf_size, pcap_statustostr(rc));
        pcap_close(handle);
        free(session->iface_name);
        free(session);
        return map_activate_error(rc);
    }

    session->handle = handle;
    session->datalink = pcap_datalink(handle); /* Cache link type (e.g. EN10MB, Radiotap) */
    session->timeout_ms = cfg.timeout_ms;
    atomic_init(&session->stop_requested, 0);
    *out_session = session;
    return BEDROCK_OK;
}
