#include "bedrock_internal.h"

#include <errno.h>
#include <stdlib.h>

bedrock_status_t bedrock_open_file(const char *path,
                                   bedrock_session_t **out_session,
                                   char *errbuf,
                                   size_t errbuf_size) {
    if (out_session == NULL) {
        bedrock_write_err(errbuf, errbuf_size, "out_session must not be NULL");
        return BEDROCK_ERR_INVALID_ARG;
    }
    *out_session = NULL;

    if (path == NULL || path[0] == '\0') {
        bedrock_write_err(errbuf, errbuf_size, "path must not be empty");
        return BEDROCK_ERR_INVALID_ARG;
    }

    bedrock_session_t *session = calloc(1, sizeof(*session));
    if (session == NULL) {
        bedrock_write_err(errbuf, errbuf_size, "failed to allocate capture session");
        return BEDROCK_ERR_NOMEM;
    }

    session->iface_name = bedrock_dup_string(path);
    if (session->iface_name == NULL) {
        free(session);
        bedrock_write_err(errbuf, errbuf_size, "failed to copy file path");
        return BEDROCK_ERR_NOMEM;
    }

    errno = 0;
    char pcap_errbuf[PCAP_ERRBUF_SIZE];
    pcap_t *handle = pcap_open_offline(path, pcap_errbuf);
    if (handle == NULL) {
        int saved_errno = errno;
        bedrock_write_err(errbuf, errbuf_size, pcap_errbuf);
        free(session->iface_name);
        free(session);
        if (saved_errno == ENOENT) {
            return BEDROCK_ERR_NOT_FOUND;
        }
        if (saved_errno == EACCES || saved_errno == EPERM) {
            return BEDROCK_ERR_PERMISSION;
        }
        return BEDROCK_ERR_PCAP;
    }

    session->handle = handle;
    session->datalink = pcap_datalink(handle);
    session->is_offline = 1;
    *out_session = session;
    return BEDROCK_OK;
}
