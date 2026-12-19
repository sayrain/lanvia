#ifndef LANVIA_RESOLVER_H
#define LANVIA_RESOLVER_H
#include <arpa/inet.h>
#include <stdio.h>
#include "Contract.h"

// SystemConfiguration may return fe80::1, fe80::1%en0 or a numeric zone.
// Strip an explicit scope only if it identifies the very same physical link.
// The core reattaches its verified numeric index exclusively for port 53.
static inline bool lv_dns_literal(char *text, unsigned index, const char *iface) {
    struct in_addr v4;
    struct in6_addr v6;
    char *zone=strchr(text,'%');
    if (!zone) return inet_pton(AF_INET,text,&v4)==1 || inet_pton(AF_INET6,text,&v6)==1;
    *zone++=0;
    if (!index || !zone[0] || inet_pton(AF_INET6,text,&v6)!=1 || !IN6_IS_ADDR_LINKLOCAL(&v6)) return false;
    char number[16];
    snprintf(number,sizeof(number),"%u",index);
    return !strcmp(number,zone) || (iface && lv_interface(iface,"en") && !strcmp(zone,iface));
}
#endif
