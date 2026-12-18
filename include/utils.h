#ifndef UTILS_H
#define UTILS_H

#include <stddef.h>
#include <stdio.h>

typedef struct {
    char **items;
    size_t count;
    size_t capacity;
} str_list_t;

typedef struct {
    int *items;
    size_t count;
    size_t capacity;
} int_list_t;

void str_list_init(str_list_t *list);
int str_list_push(str_list_t *list, const char *value);
void str_list_free(str_list_t *list);

void int_list_init(int_list_t *list);
int int_list_push(int_list_t *list, int value);
void int_list_free(int_list_t *list);

char *xstrdup(const char *s);
char *trim(char *s);
int parse_int(const char *s, int *out);
int parse_port_spec(const char *spec, int_list_t *ports);
int parse_target_spec(const char *spec, str_list_t *targets);
int is_valid_ipv4(const char *ip);

long long now_ms(void);
void print_usage(FILE *out, const char *prog);

#endif
