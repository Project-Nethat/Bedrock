#include "bedrock_internal.h"

#include <stdlib.h>

void bedrock_free_interfaces(bedrock_iface_list_t *list) {
    if (list == NULL) {
        return;
    }

    for (size_t i = 0; i < list->count; i++) {
        free(list->items[i].name);
        free(list->items[i].description);
        for (size_t j = 0; j < list->items[i].address_count; j++) {
            free(list->items[i].addresses[j]);
        }
        free(list->items[i].addresses);
    }

    free(list->items);
    list->items = NULL;
    list->count = 0;
}
