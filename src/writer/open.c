#include "bedrock_internal.h"

#include <stdlib.h>

/* Opens a classic .pcap output file whose header (link type and snaplen)
   matches the given session. Always pair with bedrock_writer_close(). */
bedrock_status_t bedrock_writer_open(bedrock_session_t *session,
                                     const char *path,
                                     bedrock_writer_t **out_writer,
                                     char *errbuf,
                                     size_t errbuf_size) {
    if (out_writer == NULL) {
        bedrock_write_err(errbuf, errbuf_size, "out_writer must not be NULL");
        return BEDROCK_ERR_INVALID_ARG;
    }
    *out_writer = NULL;

    if (session == NULL || session->handle == NULL) {
        bedrock_write_err(errbuf, errbuf_size, "session must not be NULL");
        return BEDROCK_ERR_INVALID_ARG;
    }
    if (path == NULL || path[0] == '\0') {
        bedrock_write_err(errbuf, errbuf_size, "path must not be empty");
        return BEDROCK_ERR_INVALID_ARG;
    }

    bedrock_writer_t *writer = calloc(1, sizeof(*writer));
    if (writer == NULL) {
        bedrock_write_err(errbuf, errbuf_size, "failed to allocate writer");
        return BEDROCK_ERR_NOMEM;
    }

    /* pcap_dump_open() immediately writes the 24-byte global PCAP file header. */
    pcap_dumper_t *dumper = pcap_dump_open(session->handle, path);
    if (dumper == NULL) {
        bedrock_write_err(errbuf, errbuf_size, pcap_geterr(session->handle));
        free(writer);
        return BEDROCK_ERR_PCAP;
    }

    writer->dumper = dumper;
    *out_writer = writer;
    return BEDROCK_OK;
}
