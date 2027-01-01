#include "bedrock_internal.h"

#include <stdlib.h>

/* Flushes buffered records, closes the output .pcap file, and frees writer.
   Safe to call on NULL to simplify caller error/cleanup paths. */
void bedrock_writer_close(bedrock_writer_t *writer) {
    if (writer == NULL) {
        return;
    }
    if (writer->dumper != NULL) {
        pcap_dump_close(writer->dumper);
    }
    free(writer);
}
