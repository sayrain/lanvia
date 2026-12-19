#ifndef LANVIA_SPLIT_ROUTES_H
#define LANVIA_SPLIT_ROUTES_H

// XNU's fallback for a socket bound to enN looks up the all-zero key.
// Preserve that lookup on the physical default. Cover all but 0/8 and
// ::/16, including IPv6 NAT64 prefixes and both synthetic DNS pools.
// Both the privileged writer and the read-only verifier use this list.
// No prefix or route argument can be supplied by a client.
static const char *const lv_routes[] = {
    "1.0.0.0/8", "2.0.0.0/7", "4.0.0.0/6", "8.0.0.0/5",
    "16.0.0.0/4", "32.0.0.0/3", "64.0.0.0/2", "128.0.0.0/1",
    "1::/16", "2::/15", "4::/14", "8::/13",
    "10::/12", "20::/11", "40::/10", "80::/9",
    "100::/8", "200::/7", "400::/6", "800::/5",
    "1000::/4", "2000::/3", "4000::/2", "8000::/1"
};
enum { LV_ROUTE_COUNT = sizeof(lv_routes) / sizeof(lv_routes[0]) };
static inline const char *lv_route_prefix(unsigned i) {
    return i < LV_ROUTE_COUNT ? lv_routes[i] : (const char *)0;
}
#endif
