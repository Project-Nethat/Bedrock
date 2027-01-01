#include "bedrock_internal.h"

#include <stdio.h>
#include <sys/time.h>

bedrock_status_t bedrock_writer_write(bedrock_writer_t *writer,
                                      const bedrock_packet_t *packet,
                                      char *errbuf,
                                      size_t errbuf_size) {
    if (writer == NULL || writer->dumper == NULL) {
        bedrock_write_err(errbuf, errbuf_size, "writer must not be NULL");
        return BEDROCK_ERR_INVALID_ARG;
    }
    if (packet == NULL || (packet->captured_len > 0 && packet->data == NULL)) {
        bedrock_write_err(errbuf, errbuf_size, "packet must not be NULL");
        return BEDROCK_ERR_INVALID_ARG;
    }

    struct pcap_pkthdr hdr;
    hdr.ts.tv_sec = (time_t)(packet->timestamp_us / 1000000ULL);
    hdr.ts.tv_usec = (suseconds_t)(packet->timestamp_us % 1000000ULL);
    hdr.caplen = packet->captured_len;
    hdr.len = packet->wire_len;

    pcap_dump((u_char *)writer->dumper, &hdr, packet->data);

    FILE *fp = pcap_dump_file(writer->dumper);
    if (fp != NULL && ferror(fp)) {
        bedrock_write_err(errbuf, errbuf_size, "failed to write packet to file");
        return BEDROCK_ERR_PCAP;
    }

    return BEDROCK_OK;
}
