#include "bedrock_internal.h"

#include <stdlib.h>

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

bedrock_status_t bedrock_open(const char *iface_name,
                              const bedrock_config_t *config,
                              bedrock_session_t **out_session,
                              char *errbuf,
                              size_t errbuf_size) {
    if (out_session == NULL) {
        bedrock_write_err(errbuf, errbuf_size, "out_session must not be NULL");
        return BEDROCK_ERR_INVALID_ARG;
    }
    *out_session = NULL;

    if (iface_name == NULL || iface_name[0] == '\0') {
        bedrock_write_err(errbuf, errbuf_size, "iface_name must not be empty");
        return BEDROCK_ERR_INVALID_ARG;
    }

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

    if (pcap_set_snaplen(handle, cfg.snaplen) != 0 ||
        pcap_set_promisc(handle, cfg.promiscuous != 0) != 0 ||
        pcap_set_timeout(handle, cfg.timeout_ms) != 0) {
        bedrock_write_err(errbuf, errbuf_size, pcap_geterr(handle));
        pcap_close(handle);
        free(session->iface_name);
        free(session);
        return BEDROCK_ERR_PCAP;
    }

    int rc = pcap_activate(handle);
    if (rc < 0) {
        bedrock_write_err(errbuf, errbuf_size, pcap_statustostr(rc));
        pcap_close(handle);
        free(session->iface_name);
        free(session);
        return map_activate_error(rc);
    }

    session->handle = handle;
    session->datalink = pcap_datalink(handle);
    *out_session = session;
    return BEDROCK_OK;
}
