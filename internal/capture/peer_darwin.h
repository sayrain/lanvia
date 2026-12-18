#pragma once
#include <arpa/inet.h>
#include "../../helper/Contract.h"

typedef struct {
    void *client;
    int device, wake;
    unsigned v4,v6,count;
    char dns[LV_DNS_MAX][INET6_ADDRSTRLEN];
    char name[IFNAMSIZ];
} lv_link;

int lv_open(lv_link *link,const char *service,const char *requirement,const void *ticket);
int lv_commit(void *client);
void lv_close(void *client);
