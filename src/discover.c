#include "discover.h"

#include "portscan.h"

#include <stdio.h>

static const int DEFAULT_PROBE_PORTS[] = {80, 443, 22, 445, 135, 139, 8080};
static const size_t DEFAULT_PROBE_PORTS_COUNT = sizeof(DEFAULT_PROBE_PORTS) / sizeof(DEFAULT_PROBE_PORTS[0]);

host_status_t discover_host(const char *ip, int timeout_ms) {
    for (size_t i = 0; i < DEFAULT_PROBE_PORTS_COUNT; i++) {
        port_status_t st = scan_tcp_port(ip, DEFAULT_PROBE_PORTS[i], timeout_ms);
        if (st == PORT_OPEN || st == PORT_CLOSED) {
            return HOST_UP;
        }
        /* PORT_FILTERED/ERROR: on essaie un autre port */
    }
    return HOST_DOWN;
}

int discover_hosts(char *const *ips, size_t count, int timeout_ms, int verbose, FILE *out_file) {
    int up_count = 0;
    FILE *out = out_file ? out_file : stdout;

    for (size_t i = 0; i < count; i++) {
        const char *ip = ips[i];
        if (verbose) {
            fprintf(stderr, "[*] Test de l'hôte %s (%zu/%zu)\n", ip, i + 1, count);
        }
        host_status_t st = discover_host(ip, timeout_ms);
        if (st == HOST_UP) {
            fprintf(out, "[UP]   %s\n", ip);
            up_count++;
        } else if (verbose) {
            fprintf(out, "[DOWN] %s\n", ip);
        }
    }

    return up_count;
}
