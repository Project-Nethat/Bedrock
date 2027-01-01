/* Minimal standalone example: list all capture-capable interfaces and IPs. */

#include "bedrock.h"

#include <stdio.h>

int main(void) {
    bedrock_iface_list_t list;
    char errbuf[BEDROCK_ERRBUF_SIZE];

    bedrock_status_t st = bedrock_list_interfaces(&list, errbuf, sizeof(errbuf));
    if (st != BEDROCK_OK) {
        fprintf(stderr, "Error (%s): %s\n", bedrock_strerror(st), errbuf);
        return 1;
    }

    printf("Found %zu interface(s):\n", list.count);
    for (size_t i = 0; i < list.count; i++) {
        const bedrock_iface_t *iface = &list.items[i];
        printf("  %-12s [up=%d running=%d loopback=%d]",
               iface->name, iface->is_up, iface->is_running, iface->is_loopback);
        if (iface->description != NULL) {
            printf("  %s", iface->description);
        }
        printf("\n");
        for (size_t j = 0; j < iface->address_count; j++) {
            printf("      addr: %s\n", iface->addresses[j]);
        }
    }

    bedrock_free_interfaces(&list);
    return 0;
}
