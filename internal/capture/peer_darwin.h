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

typedef struct {
    void *client;
    int wake;
} lv_proxy_link;

int lv_open(lv_link *link,const char *service,const char *requirement,unsigned *protoOut);
int lv_commit(void *client);
int lv_refresh(void *client,lv_link *link);
void lv_close(void *client);

int lv_proxy_open(lv_proxy_link *link,const char *service,const char *requirement,unsigned port,unsigned *protoOut);
int lv_proxy_restore(void *client,unsigned *outcomeOut);
int lv_proxy_recover(const char *service,const char *requirement,unsigned expectedPort,unsigned *outcomeOut,unsigned *residualPortOut);
void lv_proxy_drop(void *client);
int lv_proxy_close(void *client);
int lv_identify(const char *service,const char *requirement,unsigned *protoOut,unsigned *buildOut);
int lv_upgrade(const char *service,const char *requirement);
void lv_inspect_live_proxy(unsigned expectedPort,unsigned *outcomeOut,unsigned *residualPortOut);
