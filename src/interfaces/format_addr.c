#include "bedrock_internal.h"

#include <arpa/inet.h>
#include <netinet/in.h>

/* Formats an IPv4 or IPv6 sockaddr into a readable text string (e.g. "10.0.0.1").
   Returns 1 when an IP address was written, or 0 for non-IP entries (such as
   AF_PACKET link-layer addresses that libpcap includes in interface lists). */
int bedrock_format_sockaddr(const struct sockaddr *sa, char *buf, size_t buflen) {
    if (sa == NULL || buf == NULL || buflen == 0) {
        return 0;
    }

    if (sa->sa_family == AF_INET) {
        const struct sockaddr_in *in = (const struct sockaddr_in *)sa;
        return inet_ntop(AF_INET, &in->sin_addr, buf, (socklen_t)buflen) != NULL;
    }

    if (sa->sa_family == AF_INET6) {
        const struct sockaddr_in6 *in6 = (const struct sockaddr_in6 *)sa;
        return inet_ntop(AF_INET6, &in6->sin6_addr, buf, (socklen_t)buflen) != NULL;
    }

    /* Non-IP address families (link-layer MAC entries, netlink, etc.) are skipped. */
    return 0;
}
