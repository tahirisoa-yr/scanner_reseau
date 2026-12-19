#ifndef PORTSCAN_H
#define PORTSCAN_H

typedef enum {
    PORT_CLOSED = 0,
    PORT_OPEN = 1,
    PORT_FILTERED = 2,
    PORT_ERROR = 3
} port_status_t;

const char *port_status_name(port_status_t status);
port_status_t scan_tcp_port(const char *ip, int port, int timeout_ms);

#endif
