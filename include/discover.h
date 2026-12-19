#ifndef DISCOVER_H
#define DISCOVER_H

#include <stddef.h>
#include <stdio.h>

typedef enum {
    HOST_DOWN = 0,
    HOST_UP = 1
} host_status_t;

host_status_t discover_host(const char *ip, int timeout_ms);
int discover_hosts(char *const *ips, size_t count, int timeout_ms, int verbose, FILE *out_file);

#endif
