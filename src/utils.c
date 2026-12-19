#include "utils.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

void str_list_init(str_list_t *list) {
    list->items = NULL;
    list->count = 0;
    list->capacity = 0;
}

static int str_list_reserve(str_list_t *list, size_t needed) {
    if (list->capacity >= needed) return 0;
    size_t cap = list->capacity == 0 ? 8 : list->capacity * 2;
    while (cap < needed) cap *= 2;
    char **next = (char **)realloc(list->items, cap * sizeof(char *));
    if (!next) return -1;
    list->items = next;
    list->capacity = cap;
    return 0;
}

int str_list_push(str_list_t *list, const char *value) {
    if (str_list_reserve(list, list->count + 1) != 0) return -1;
    list->items[list->count] = xstrdup(value);
    if (!list->items[list->count]) return -1;
    list->count++;
    return 0;
}

void str_list_free(str_list_t *list) {
    if (!list) return;
    for (size_t i = 0; i < list->count; i++) {
        free(list->items[i]);
    }
    free(list->items);
    list->items = NULL;
    list->count = 0;
    list->capacity = 0;
}

void int_list_init(int_list_t *list) {
    list->items = NULL;
    list->count = 0;
    list->capacity = 0;
}

static int int_list_reserve(int_list_t *list, size_t needed) {
    if (list->capacity >= needed) return 0;
    size_t cap = list->capacity == 0 ? 8 : list->capacity * 2;
    while (cap < needed) cap *= 2;
    int *next = (int *)realloc(list->items, cap * sizeof(int));
    if (!next) return -1;
    list->items = next;
    list->capacity = cap;
    return 0;
}

int int_list_push(int_list_t *list, int value) {
    if (int_list_reserve(list, list->count + 1) != 0) return -1;
    list->items[list->count++] = value;
    return 0;
}

void int_list_free(int_list_t *list) {
    if (!list) return;
    free(list->items);
    list->items = NULL;
    list->count = 0;
    list->capacity = 0;
}

char *xstrdup(const char *s) {
    if (!s) return NULL;
    size_t len = strlen(s);
    char *copy = (char *)malloc(len + 1);
    if (!copy) return NULL;
    memcpy(copy, s, len + 1);
    return copy;
}

char *trim(char *s) {
    if (!s) return s;
    while (*s && isspace((unsigned char)*s)) s++;
    if (*s == '\0') return s;
    char *end = s + strlen(s) - 1;
    while (end > s && isspace((unsigned char)*end)) {
        *end = '\0';
        end--;
    }
    return s;
}

int parse_int(const char *s, int *out) {
    if (!s || !*s) return -1;
    errno = 0;
    char *end = NULL;
    long val = strtol(s, &end, 10);
    if (errno != 0 || end == s || *end != '\0') return -1;
    if (val < INT_MIN || val > INT_MAX) return -1;
    *out = (int)val;
    return 0;
}

int is_valid_ipv4(const char *ip) {
    struct in_addr addr;
    return inet_pton(AF_INET, ip, &addr) == 1;
}

static int ip_to_u32(const char *ip, uint32_t *out) {
    struct in_addr addr;
    if (inet_pton(AF_INET, ip, &addr) != 1) return -1;
    *out = ntohl(addr.s_addr);
    return 0;
}

static void u32_to_ip(uint32_t value, char *buf, size_t buf_size) {
    struct in_addr addr;
    addr.s_addr = htonl(value);
    inet_ntop(AF_INET, &addr, buf, (socklen_t)buf_size);
}

static int push_target_u32(str_list_t *targets, uint32_t value) {
    char ip[INET_ADDRSTRLEN];
    u32_to_ip(value, ip, sizeof(ip));
    return str_list_push(targets, ip);
}

static int parse_cidr(const char *spec, str_list_t *targets) {
    char *copy = xstrdup(spec);
    if (!copy) return -1;
    char *slash = strchr(copy, '/');
    if (!slash) {
        free(copy);
        return -1;
    }
    *slash = '\0';
    const char *base_ip = trim(copy);
    const char *prefix_str = trim(slash + 1);

    int prefix = 0;
    if (parse_int(prefix_str, &prefix) != 0 || prefix < 0 || prefix > 32) {
        free(copy);
        return -1;
    }

    uint32_t base = 0;
    if (ip_to_u32(base_ip, &base) != 0) {
        free(copy);
        return -1;
    }

    uint32_t mask = (prefix == 0) ? 0 : (0xFFFFFFFFu << (32 - prefix));
    uint32_t start = base & mask;
    uint32_t end = start | (~mask);

    /* Pour les réseaux /31 et /32 on garde les adresses telles quelles.
       Pour les autres, on exclut adresse réseau et broadcast. */
    if (prefix <= 30) {
        if (end - start > 1) {
            start += 1;
            end -= 1;
        }
    }

    /* Garde-fou pour éviter une expansion accidentelle énorme. */
    uint64_t total = (uint64_t)end - (uint64_t)start + 1;
    if (total > 65536) {
        fprintf(stderr, "Erreur: CIDR trop large (%llu adresses). Limite: 65536.\n",
                (unsigned long long)total);
        free(copy);
        return -1;
    }

    for (uint32_t ip = start;; ip++) {
        if (push_target_u32(targets, ip) != 0) {
            free(copy);
            return -1;
        }
        if (ip == end) break;
    }

    free(copy);
    return 0;
}

static int parse_range(const char *spec, str_list_t *targets) {
    char *copy = xstrdup(spec);
    if (!copy) return -1;
    char *dash = strchr(copy, '-');
    if (!dash) {
        free(copy);
        return -1;
    }
    *dash = '\0';
    const char *start_s = trim(copy);
    const char *end_s = trim(dash + 1);

    uint32_t start = 0, end = 0;
    if (ip_to_u32(start_s, &start) != 0 || ip_to_u32(end_s, &end) != 0 || end < start) {
        free(copy);
        return -1;
    }

    /* Garde-fou simple pour éviter une expansion accidentelle énorme. */
    uint64_t total = (uint64_t)end - (uint64_t)start + 1;
    if (total > 65536) {
        fprintf(stderr, "Erreur: plage trop grande (%llu adresses). Limite: 65536.\n",
                (unsigned long long)total);
        free(copy);
        return -1;
    }

    for (uint32_t ip = start;; ip++) {
        if (push_target_u32(targets, ip) != 0) {
            free(copy);
            return -1;
        }
        if (ip == end) break;
    }

    free(copy);
    return 0;
}

int parse_target_spec(const char *spec, str_list_t *targets) {
    if (!spec || !*spec || !targets) return -1;

    if (strchr(spec, '/') != NULL) {
        return parse_cidr(spec, targets);
    }
    if (strchr(spec, '-') != NULL) {
        return parse_range(spec, targets);
    }
    if (!is_valid_ipv4(spec)) {
        return -1;
    }
    return str_list_push(targets, spec);
}

static int port_seen(const int_list_t *ports, int value) {
    for (size_t i = 0; i < ports->count; i++) {
        if (ports->items[i] == value) return 1;
    }
    return 0;
}

static int add_port(int_list_t *ports, int value) {
    if (value < 1 || value > 65535) return -1;
    if (port_seen(ports, value)) return 0;
    return int_list_push(ports, value);
}

int parse_port_spec(const char *spec, int_list_t *ports) {
    if (!spec || !*spec || !ports) return -1;

    char *copy = xstrdup(spec);
    if (!copy) return -1;

    char *saveptr = NULL;
    for (char *tok = strtok_r(copy, ",", &saveptr); tok; tok = strtok_r(NULL, ",", &saveptr)) {
        char *part = trim(tok);
        if (*part == '\0') continue;

        char *dash = strchr(part, '-');
        if (dash) {
            *dash = '\0';
            char *a = trim(part);
            char *b = trim(dash + 1);
            int start = 0, end = 0;
            if (parse_int(a, &start) != 0 || parse_int(b, &end) != 0 || start < 1 || end > 65535 || end < start) {
                free(copy);
                return -1;
            }
            for (int p = start; p <= end; p++) {
                if (add_port(ports, p) != 0) {
                    free(copy);
                    return -1;
                }
            }
        } else {
            int p = 0;
            if (parse_int(part, &p) != 0 || add_port(ports, p) != 0) {
                free(copy);
                return -1;
            }
        }
    }

    free(copy);
    return ports->count > 0 ? 0 : -1;
}

long long now_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (long long)ts.tv_sec * 1000LL + (long long)ts.tv_nsec / 1000000LL;
}

void print_usage(FILE *out, const char *prog) {
    fprintf(out,
            "Usage: %s [options]\n\n"
            "Options:\n"
            "  --target <ip|cidr|plage>     Cible(s) à scanner (scan de ports)\n"
            "  --discover <ip|cidr|plage>   Découvrir les hôtes actifs\n"
            "  --ports <liste|plage>        Ports à tester (ex: 22,80,443 ou 1-1024)\n"
            "  --timeout <ms>               Timeout par tentative en ms (défaut: 500)\n"
            "  --output <fichier>           Enregistrer les résultats dans un fichier\n"
            "  --format <text|csv>          Format de sortie (défaut: text)\n"
            "  --verbose, -v                Afficher la progression et les détails\n"
            "  --help                       Afficher cette aide\n\n"
            "Exemples:\n"
            "  %s --discover 192.168.1.0/24\n"
            "  %s --target 192.168.1.10 --ports 22,80,443\n"
            "  %s --target 192.168.1.10 --ports 1-1024 --timeout 300\n\n"
            "Avertissement: utilisez cet outil uniquement sur un réseau autorisé.\n",
            prog, prog, prog, prog);
}
