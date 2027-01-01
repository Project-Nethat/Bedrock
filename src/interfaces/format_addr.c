#define _DEFAULT_SOURCE

#include "bedrock_internal.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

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

    /* Ignore non-IP addresses (e.g. link-layer AF_PACKET entries). */
    return 0;
}
