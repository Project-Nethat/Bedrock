#include "bedrock_internal.h"

#include <stdlib.h>

void bedrock_writer_close(bedrock_writer_t *writer) {
    if (writer == NULL) {
        return;
    }
    if (writer->dumper != NULL) {
        pcap_dump_close(writer->dumper);
    }
    free(writer);
}
