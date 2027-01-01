#include "bedrock_internal.h"

/* Returns sensible defaults for live capture sessions so callers only need
   to override the specific fields they care about (e.g. promiscuous = 0). */
bedrock_config_t bedrock_config_default(void) {
    bedrock_config_t cfg;
    cfg.snaplen = BEDROCK_DEFAULT_SNAPLEN;
    cfg.promiscuous = BEDROCK_DEFAULT_PROMISCUOUS;
    cfg.timeout_ms = BEDROCK_DEFAULT_TIMEOUT_MS;
    return cfg;
}
