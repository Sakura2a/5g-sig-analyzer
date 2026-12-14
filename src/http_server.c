#define _POSIX_C_SOURCE 200809L

#include "http_server.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

static volatile sig_atomic_t g_http_stop = 0;

static void handle_sigint(int sig)
{
    (void)sig;
    g_http_stop = 1;
}

http_err_t http_build_response(const char *req_buf,
                               size_t req_len,
                               const char *topo_json,
                               const char *stats_json,
                               char *resp_buf,
                               size_t resp_cap,
                               size_t *out_len)
{
    if (!req_buf || !topo_json || !stats_json || !resp_buf || resp_cap == 0U) {
        return HTTP_ERR_INVALID_ARG;
    }

    char method[16] = {0};
    char path[128]  = {0};
    char line[256]  = {0};
    size_t copy_n = (req_len < sizeof(line) - 1U) ? req_len : (sizeof(line) - 1U);
    memcpy(line, req_buf, copy_n);
    line[copy_n] = '\0';

    const char *status = "404 Not Found";
    const char *body   = "{\"error\":\"not found\"}\n";

    if (sscanf(line, "%15s %127s", method, path) == 2 && strcmp(method, "GET") == 0) {
        if (strcmp(path, "/api/v1/topology") == 0) {
            status = "200 OK";
            body = topo_json;
        } else if (strcmp(path, "/api/v1/stats") == 0) {
            status = "200 OK";
            body = stats_json;
        }
    }

    size_t body_len = strlen(body);
    int written = snprintf(
        resp_buf, resp_cap,
        "HTTP/1.1 %s\r\n"
        "Content-Type: application/json\r\n"
        "Content-Length: %zu\r\n"
        "Access-Control-Allow-Origin: *\r\n"
        "Connection: close\r\n"
        "\r\n"
        "%s",
        status, body_len, body);

    if (written < 0 || (size_t)written >= resp_cap) {
        return HTTP_ERR_BUF_SMALL;
    }
    if (out_len) {
        *out_len = (size_t)written;
    }
    return HTTP_OK;
}

static void send_all(int fd, const char *buf, size_t len)
{
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(fd, buf + sent, len - sent, 0);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (n == 0) {
            break;
        }
        sent += (size_t)n;
    }
}

http_err_t http_server_start(uint16_t port,
                             const char *topo_json,
                             const char *stats_json)
{
    if (port == 0U || !topo_json || !stats_json) {
        return HTTP_ERR_INVALID_ARG;
    }

    int srv_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (srv_fd < 0) {
        return HTTP_ERR_SOCKET;
    }

    int opt = 1;
    (void)setsockopt(srv_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons(port);

    if (bind(srv_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        close(srv_fd);
        return HTTP_ERR_BIND;
    }
    if (listen(srv_fd, 16) < 0) {
        close(srv_fd);
        return HTTP_ERR_LISTEN;
    }

    g_http_stop = 0;
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = handle_sigint;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0; /* Do not set SA_RESTART so accept() unblocks on SIGINT/SIGTERM */
    (void)sigaction(SIGINT, &sa, NULL);
    (void)sigaction(SIGTERM, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);

    size_t topo_len  = strlen(topo_json);
    size_t stats_len = strlen(stats_json);
    size_t resp_cap  = ((topo_len > stats_len) ? topo_len : stats_len) + 512U;
    char *resp_buf   = malloc(resp_cap);
    if (!resp_buf) {
        close(srv_fd);
        return HTTP_ERR_SOCKET;
    }

    printf("HTTP API listening on http://0.0.0.0:%u (GET /api/v1/topology, /api/v1/stats)\n",
           (unsigned)port);

    while (!g_http_stop) {
        int cli_fd = accept(srv_fd, NULL, NULL);
        if (cli_fd < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        struct timeval rcv_tv;
        rcv_tv.tv_sec = 5;
        rcv_tv.tv_usec = 0;
        (void)setsockopt(cli_fd, SOL_SOCKET, SO_RCVTIMEO, &rcv_tv, sizeof(rcv_tv));

        char req_buf[1024];
        ssize_t nread = recv(cli_fd, req_buf, sizeof(req_buf) - 1U, 0);
        if (nread > 0) {
            size_t resp_len = 0;
            if (http_build_response(req_buf, (size_t)nread, topo_json, stats_json,
                                    resp_buf, resp_cap, &resp_len) == HTTP_OK) {
                send_all(cli_fd, resp_buf, resp_len);
            }
        }
        close(cli_fd);
    }

    free(resp_buf);
    close(srv_fd);
    return HTTP_OK;
}
