#include "utils.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void test_parse_int_ok(void) {
    int v = 0;
    assert(parse_int("42", &v) == 0 && v == 42);
    assert(parse_int("0", &v) == 0 && v == 0);
}

static void test_parse_int_bad(void) {
    int v = 0;
    assert(parse_int("", &v) != 0);
    assert(parse_int("abc", &v) != 0);
    assert(parse_int("12x", &v) != 0);
}

static void test_ipv4_validation(void) {
    assert(is_valid_ipv4("192.168.1.1") == 1);
    assert(is_valid_ipv4("255.255.255.255") == 1);
    assert(is_valid_ipv4("256.0.0.1") == 0);
    assert(is_valid_ipv4("not-an-ip") == 0);
}

static void test_target_single_ip(void) {
    str_list_t t;
    str_list_init(&t);
    assert(parse_target_spec("10.0.0.1", &t) == 0);
    assert(t.count == 1);
    assert(strcmp(t.items[0], "10.0.0.1") == 0);
    str_list_free(&t);
}

static void test_target_cidr_24(void) {
    str_list_t t;
    str_list_init(&t);
    assert(parse_target_spec("192.168.1.0/24", &t) == 0);
    assert(t.count == 254);
    assert(strcmp(t.items[0], "192.168.1.1") == 0);
    assert(strcmp(t.items[t.count - 1], "192.168.1.254") == 0);
    str_list_free(&t);
}

static void test_target_cidr_32(void) {
    str_list_t t;
    str_list_init(&t);
    assert(parse_target_spec("192.168.1.10/32", &t) == 0);
    assert(t.count == 1);
    assert(strcmp(t.items[0], "192.168.1.10") == 0);
    str_list_free(&t);
}

static void test_target_cidr_31(void) {
    str_list_t t;
    str_list_init(&t);
    assert(parse_target_spec("192.168.1.0/31", &t) == 0);
    assert(t.count == 2);
    str_list_free(&t);
}

static void test_target_cidr_too_large(void) {
    str_list_t t;
    str_list_init(&t);
    assert(parse_target_spec("10.0.0.0/15", &t) != 0);
    str_list_free(&t);
}

static void test_target_range(void) {
    str_list_t t;
    str_list_init(&t);
    assert(parse_target_spec("192.168.1.1-192.168.1.3", &t) == 0);
    assert(t.count == 3);
    assert(strcmp(t.items[0], "192.168.1.1") == 0);
    assert(strcmp(t.items[2], "192.168.1.3") == 0);
    str_list_free(&t);
}

static void test_target_range_too_large(void) {
    str_list_t t;
    str_list_init(&t);
    assert(parse_target_spec("10.0.0.0-10.1.0.1", &t) != 0);
    str_list_free(&t);
}

static void test_target_invalid(void) {
    str_list_t t;
    str_list_init(&t);
    assert(parse_target_spec("999.0.0.1", &t) != 0);
    assert(parse_target_spec("foo", &t) != 0);
    str_list_free(&t);
}

static void test_port_list(void) {
    int_list_t p;
    int_list_init(&p);
    assert(parse_port_spec("22,80,443", &p) == 0);
    assert(p.count == 3);
    assert(p.items[0] == 22);
    assert(p.items[1] == 80);
    assert(p.items[2] == 443);
    int_list_free(&p);
}

static void test_port_range(void) {
    int_list_t p;
    int_list_init(&p);
    assert(parse_port_spec("20-22", &p) == 0);
    assert(p.count == 3);
    assert(p.items[0] == 20);
    assert(p.items[2] == 22);
    int_list_free(&p);
}

static void test_port_dedupe(void) {
    int_list_t p;
    int_list_init(&p);
    assert(parse_port_spec("80,80,79-81", &p) == 0);
    assert(p.count == 3); /* 80,79,81 */
    int_list_free(&p);
}

static void test_port_invalid(void) {
    int_list_t p;
    int_list_init(&p);
    assert(parse_port_spec("0", &p) != 0);
    int_list_free(&p);
    int_list_init(&p);
    assert(parse_port_spec("70000", &p) != 0);
    int_list_free(&p);
    int_list_init(&p);
    assert(parse_port_spec("abc", &p) != 0);
    int_list_free(&p);
}

int main(void) {
    test_parse_int_ok();
    test_parse_int_bad();
    test_ipv4_validation();
    test_target_single_ip();
    test_target_cidr_24();
    test_target_cidr_32();
    test_target_cidr_31();
    test_target_cidr_too_large();
    test_target_range();
    test_target_range_too_large();
    test_target_invalid();
    test_port_list();
    test_port_range();
    test_port_dedupe();
    test_port_invalid();
    printf("OK: tous les tests utils sont passés.\n");
    return 0;
}
