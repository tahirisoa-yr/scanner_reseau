#include "portscan.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>

const char *port_status_name(port_status_t status) {
    switch (status) {
        case PORT_OPEN: return "open";
        case PORT_CLOSED: return "closed";
        case PORT_FILTERED: return "filtered";
        case PORT_ERROR:
        default: return "error";
    }
}

static int set_nonblocking(int fd, int enabled) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) return -1;
    if (enabled) flags |= O_NONBLOCK;
    else flags &= ~O_NONBLOCK;
    return fcntl(fd, F_SETFL, flags);
}

port_status_t scan_tcp_port(const char *ip, int port, int timeout_ms) {
    if (!ip || port < 1 || port > 65535 || timeout_ms < 0) return PORT_ERROR;

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return PORT_ERROR;

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((unsigned short)port);
    if (inet_pton(AF_INET, ip, &addr.sin_addr) != 1) {
        close(fd);
        return PORT_ERROR;
    }

    if (set_nonblocking(fd, 1) != 0) {
        close(fd);
        return PORT_ERROR;
    }

    int rc = connect(fd, (struct sockaddr *)&addr, sizeof(addr));
    if (rc == 0) {
        close(fd);
        return PORT_OPEN;
    }

    if (errno != EINPROGRESS) {
        int err = errno;
        close(fd);
        if (err == ECONNREFUSED) return PORT_CLOSED;
        return PORT_FILTERED;
    }

    fd_set wfds;
    FD_ZERO(&wfds);
    FD_SET(fd, &wfds);

    struct timeval tv;
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;

    rc = select(fd + 1, NULL, &wfds, NULL, &tv);
    if (rc == 0) {
        close(fd);
        return PORT_FILTERED; /* timeout */
    }
    if (rc < 0) {
        close(fd);
        return PORT_ERROR;
    }

    int so_error = 0;
    socklen_t len = sizeof(so_error);
    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_error, &len) < 0) {
        close(fd);
        return PORT_ERROR;
    }

    close(fd);
    if (so_error == 0) return PORT_OPEN;
    if (so_error == ECONNREFUSED) return PORT_CLOSED;
    return PORT_FILTERED;
}
