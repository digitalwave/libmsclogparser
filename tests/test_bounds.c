/*
This file is part of the libmsclogparser project.

Bounds tests: oversized fields must be truncated (and the line marked
as broken), never written past the stack buffers or the pools.

Build and run: make check (or tests/run-tests.sh). The same checks
run with tiny buffers too, see tests/test_bounds_tiny.c.
*/

#include <stdarg.h>
#include <stdint.h>

#include "../src/msclogparser.c"
#include "test_util.h"

#define AP_HEAD "[Thu Feb 15 13:07:04.494742 2024] [security2:error] [pid 1:tid 2] [client 192.0.2.10:1234] ModSecurity: "
#define AP_TAIL " [hostname \"www.example.test\"] [uri \"/index.php\"] [unique_id \"Zc3-aHFzNBf8HIsK4ZQ\"]"
#define AP_NOSPACE "[Thu Feb 15 13:07:04.494742 2024] [security2:error] [pid 1:tid 2] [client 192.0.2.10:1234] ModSecurity:"
#define NGX_NOSPACE "2022/12/20 17:04:13 [info] 1#1: *1 ModSecurity:"
#define NGX_HEAD "2022/12/20 17:04:13 [info] 1#1: *1 ModSecurity: "
#define NGX_TAIL " [hostname \"192.0.2.1\"] [uri \"/index.php\"] [unique_id \"168142074224.426959\"], client: 192.0.2.10, server: www.example.test, request: \"GET / HTTP/1.1\", host: \"www.example.test\""
#define ERR_MARKER "' ModSecurity:' isn't right after the prefix of the server, it isn't used"
#define ERR_MODULE "' ModSecurity:' is in the line of another Apache module, it isn't used"
#define FIELDS " [file \"/etc/crs/rules/REQUEST-942.conf\"] [line \"92\"] [id \"942100\"] [msg \"SQL Injection Attack\"] [severity \"CRITICAL\"]"

// with tiny (overridden) buffers the pools are full early, the values
// and the error messages are checked only with the default sizes
#define DEFAULT_SIZES (sizeof(((logdata *)0)->datapool.pool) >= 8192 && MSCLOG_TBUFF_SIZE >= 4096)
#define CHECKV(cond, ...) do { if (DEFAULT_SIZES) CHECK(cond, __VA_ARGS__); } while (0)

// repeat ch n times
static char * rep(char ch, size_t n) {
    char *s = malloc(n + 1);
    memset(s, ch, n);
    s[n] = '\0';
    return s;
}

// concatenate the strings, the list ends with NULL
static char * cat(const char *first, ...) {
    va_list ap;
    size_t len = 0;
    const char *s;
    va_start(ap, first);
    for (s = first; s != NULL; s = va_arg(ap, const char *)) len += strlen(s);
    va_end(ap);
    char *r = malloc(len + 1), *p = r;
    va_start(ap, first);
    for (s = first; s != NULL; s = va_arg(ap, const char *)) { size_t l = strlen(s); memcpy(p, s, l); p += l; }
    va_end(ap);
    *p = '\0';
    return r;
}

// every field must be a string inside the data pool, or an empty string
static void check_invariants(const char *name, logdata *l) {
    const size_t poolsize = sizeof(l->datapool.pool);
    const char *pool = l->datapool.pool;
    CHECK(l->datapool.offset <= poolsize, "%s: datapool offset %zu", name, l->datapool.offset);
    CHECK(l->lineerrpool.offset <= poolsize, "%s: lineerrpool offset %zu", name, l->lineerrpool.offset);
    for (int f = 0; f <= LOGFIELD_LOG_UNIQUE_ID; f++) {
        if (f == LOGFIELD_LOG_DATE_TIMESTAMP) continue;
        const char *p = l->fields[f];
        CHECK(p != NULL, "%s: field %d is NULL", name, f);
        if (p == NULL) continue;
        if (p >= pool && p < pool + poolsize) {
            CHECK(memchr(p, '\0', pool + poolsize - p) != NULL, "%s: field %d is not terminated in the pool", name, f);
        }
        else {
            CHECKV(p[0] == '\0', "%s: field %d is outside of the pool", name, f);
        }
    }
    // the tags are read as a sequence from the pool
    const char *t = l->log_rule_tags;
    for (size_t i = 0; i < l->log_rule_tags_cnt; i++) {
        CHECK(t >= pool && t < pool + poolsize, "%s: tag %zu is outside of the pool", name, i);
        if (!(t >= pool && t < pool + poolsize)) break;
        const char *e = memchr(t, '\0', pool + poolsize - t);
        CHECK(e != NULL, "%s: tag %zu is not terminated in the pool", name, i);
        if (e == NULL) break;
        t = e + 1;
    }
}

// the error messages and their positions can be read back from the error
// pool, and the positions are aligned for size_t
static void check_errors(const char *name, logdata *l) {
    const char *pool = l->lineerrpool.pool;
    const char *end = pool + sizeof(l->lineerrpool.pool);
    l->lineerrpool.currptr = l->lineerrpool.pool;
    for (int c = 0; c < l->log_entry_errors_cnt; c++) {
        msclogerr err;
        read_msclog_err(&l->lineerrpool, &err);
        CHECK(err.errmsg >= pool && err.errmsg < end, "%s: error %d is outside of the pool", name, c);
        CHECK((const char *)(err.endpos + 1) <= end, "%s: error %d positions are outside of the pool", name, c);
        CHECK((uintptr_t)err.startpos % _Alignof(size_t) == 0 && (uintptr_t)err.endpos % _Alignof(size_t) == 0,
              "%s: error %d positions are not aligned", name, c);
        if ((const char *)(err.endpos + 1) > end) break;
        CHECK(*err.startpos <= l->log_entry_raw_length && *err.endpos <= l->log_entry_raw_length,
              "%s: error %d positions %zu, %zu", name, c, *err.startpos, *err.endpos);
    }
}

// follows the line in the buffer: parse() must not read it, a read after the end
// of the line finds fake fields instead of a '\0'
#define GUARD "\"] [file \"/guard\"] [line \"9\"] [id \"9\"] [msg \"guard\"] [tag \"guard\"] [hostname \"guard\"] [uri \"/guard\"] [unique_id \"guard\"], client: 192.0.2.99, server: guard"

static void parse_line(const char *name, const char *src, loglinetype lt, logdata *l) {
    // the line isn't terminated, the guard follows it
    size_t len = strlen(src), glen = strlen(GUARD);
    char *line = malloc(len + glen);
    memcpy(line, src, len);
    memcpy(line + len, GUARD, glen);
    memset(l, '\0', sizeof(logdata));
    parse(line, len, lt, l);
    CHECK(memcmp(line, src, len) == 0 && memcmp(line + len, GUARD, glen) == 0, "%s: the line is modified", name);
    check_invariants(name, l);
    check_errors(name, l);
    free(line);
}

static void test_regular_lines(void) {
    logdata l;
    char *s;

    s = cat(AP_HEAD, "Warning. Matched \"Operator `Rx' with parameter `x' against variable `ARGS:q' (Value: `1 or 1=1' )",
            FIELDS, " [tag \"application-multi\"] [tag \"attack-sqli\"]", AP_TAIL, NULL);
    parse_line("apache regular", s, LOG_TYPE_APACHE, &l);
    CHECKV(l.entry_is_modsecline == 1 && l.entry_is_broken == 0, "apache regular: modsec=%d broken=%d", l.entry_is_modsecline, l.entry_is_broken);
    CHECKV(strcmp(l.log_client, "192.0.2.10:1234") == 0, "apache regular: client '%s'", l.log_client);
    CHECKV(strcmp(l.log_rule_id, "942100") == 0, "apache regular: id '%s'", l.log_rule_id);
    CHECKV(strcmp(l.log_rule_msg, "SQL Injection Attack") == 0, "apache regular: msg '%s'", l.log_rule_msg);
    CHECKV(l.log_rule_tags_cnt == 2, "apache regular: tags %zu", l.log_rule_tags_cnt);
    CHECKV(strcmp(l.log_uri, "/index.php") == 0, "apache regular: uri '%s'", l.log_uri);
    CHECKV(strcmp(l.log_unique_id, "Zc3-aHFzNBf8HIsK4ZQ") == 0, "apache regular: unique_id '%s'", l.log_unique_id);
    free(s);

    s = cat(NGX_HEAD, "Warning. Matched \"Operator `Rx' with parameter `x' against variable `ARGS:q' (Value: `1' )",
            FIELDS, NGX_TAIL, NULL);
    parse_line("nginx regular", s, LOG_TYPE_NGINX, &l);
    CHECKV(l.entry_is_modsecline == 1 && l.entry_is_broken == 0, "nginx regular: modsec=%d broken=%d", l.entry_is_modsecline, l.entry_is_broken);
    CHECKV(strcmp(l.log_client, "192.0.2.10") == 0, "nginx regular: client '%s'", l.log_client);
    CHECKV(strcmp(l.log_modsec_target_value, "1") == 0, "nginx regular: value '%s'", l.log_modsec_target_value);
    CHECKV(strcmp(l.log_rule_id, "942100") == 0, "nginx regular: id '%s'", l.log_rule_id);
    free(s);
}

static void test_long_message(void) {
    logdata l;
    // the ModSecurity message (before ' [file ') is longer than MSCLOG_TBUFF_SIZE
    size_t sizes[] = { 4100, 5000, 7000, 7500 };   // the line has to be shorter than MSCLOG_LINE_BUFF_SIZE
    for (size_t i = 0; i < sizeof(sizes)/sizeof(sizes[0]); i++) {
        char *v = rep('A', sizes[i]);
        char *s = cat(AP_HEAD, "Warning. Matched \"Operator `Rx' with parameter `x' against variable `ARGS:q' (Value: `", v, "' )",
                      FIELDS, AP_TAIL, NULL);
        parse_line("long message", s, LOG_TYPE_APACHE, &l);
        CHECK(l.entry_is_broken == 1, "long message %zu: not broken", sizes[i]);
        CHECK(strlen(l.log_modsec_msg) < MSCLOG_TBUFF_SIZE, "long message %zu: msg length %zu", sizes[i], strlen(l.log_modsec_msg));
        CHECK(l.log_modsec_msg_length == strlen(l.log_modsec_msg), "long message %zu: msg_length %zu", sizes[i], l.log_modsec_msg_length);
        CHECKV(has_error(&l, "ModSecurity message is truncated!"), "long message %zu: no error", sizes[i]);
        free(s);
        s = cat(NGX_HEAD, "Warning. Matched \"Operator `Rx' with parameter `x' against variable `ARGS:q' (Value: `", v, "' )",
                FIELDS, NGX_TAIL, NULL);
        parse_line("long message nginx", s, LOG_TYPE_NGINX, &l);
        CHECK(l.entry_is_broken == 1, "long message nginx %zu: not broken", sizes[i]);
        CHECK(strlen(l.log_modsec_msg) < MSCLOG_TBUFF_SIZE, "long message nginx %zu: msg length %zu", sizes[i], strlen(l.log_modsec_msg));
        free(s);
        free(v);
    }
}

static void test_many_tags(void) {
    logdata l;
    // 400 tags, 40 bytes each: more than the data pool
    char *tags = malloc(2000 * 64), *p = tags;
    for (int i = 0; i < 400; i++) {
        p += snprintf(p, tags + 2000 * 64 - p, " [tag \"t%03dxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\"]", i);
    }
    char *s = cat(AP_HEAD, "Warning. Pattern match \"x\" at ARGS:q.", FIELDS, tags, AP_TAIL, NULL);
    parse_line("many tags", s, LOG_TYPE_APACHE, &l);
    CHECK(l.entry_is_broken == 1, "many tags: not broken");
    CHECK(l.log_rule_tags_cnt < 400, "many tags: tag count %zu", l.log_rule_tags_cnt);
    free(s);

    // tags of every length: some of them fill the pool exactly
    for (int v = 1; v <= 48; v++) {
        char *tv = rep('t', v);
        p = tags;
        for (int i = 0; i < 2000; i++) {
            p += snprintf(p, tags + 2000 * 64 - p, " [tag \"%s\"]", tv);
        }
        s = cat(AP_HEAD, "Warning. Pattern match \"x\" at ARGS:q.", FIELDS, tags, AP_TAIL, NULL);
        parse_line("many tags, exact fit", s, LOG_TYPE_APACHE, &l);
        free(s);
        free(tv);
    }
    free(tags);
}

static void test_long_client(void) {
    logdata l;
    char *c = rep('9', 200);
    char *s = cat("[Thu Feb 15 13:07:04.494742 2024] [security2:error] [pid 1:tid 2] [client 192.0.2.", c, "] ModSecurity: ",
                  "Warning. Pattern match \"x\" at ARGS:q.", FIELDS, AP_TAIL, NULL);
    parse_line("long client", s, LOG_TYPE_APACHE, &l);
    CHECK(strlen(l.log_client) < 50, "long client: client length %zu", strlen(l.log_client));
    CHECKV(has_error(&l, "[client] field is truncated!"), "long client: no error");
    free(s);
    // nginx: the address is used up to 255 bytes, a longer one is dropped
    s = cat(NGX_HEAD, "Warning. Matched \"Operator `Rx' with parameter `x' against variable `ARGS:q' (Value: `1' )",
            FIELDS, " [hostname \"192.0.2.1\"] [uri \"/\"] [unique_id \"1\"], client: 192.0.2.", c, ", server: www.example.test", NULL);
    parse_line("long client nginx", s, LOG_TYPE_NGINX, &l);
    CHECKV(strlen(l.log_client) == 208 && strncmp(l.log_client, "192.0.2.999", 11) == 0, "long client nginx: client length %zu", strlen(l.log_client));
    CHECKV(strcmp(l.log_server, "www.example.test") == 0, "long client nginx: server '%s'", l.log_server);
    free(s);
    free(c);
    c = rep('9', 300);
    s = cat(NGX_HEAD, "Warning. Matched \"Operator `Rx' with parameter `x' against variable `ARGS:q' (Value: `1' )",
            FIELDS, " [hostname \"192.0.2.1\"] [uri \"/\"] [unique_id \"1\"], client: 192.0.2.", c, ", server: www.example.test", NULL);
    parse_line("too long client nginx", s, LOG_TYPE_NGINX, &l);
    CHECK(strcmp(l.log_client, "") == 0, "too long client nginx: client length %zu", strlen(l.log_client));
    CHECKV(strcmp(l.log_server, "www.example.test") == 0, "too long client nginx: server '%s'", l.log_server);
    free(s);
    free(c);
}

static void test_long_rule_error(void) {
    logdata l;
    char *v = rep('E', 6000);
    char *s = cat(AP_HEAD, "Rule 7f0 - Execution error - PCRE limits exceeded (-8): ", v,
                  " [id \"942100\"] [file \"/etc/crs/rules/REQUEST-942.conf\"] [line \"92\"] ", v, AP_TAIL, NULL);
    parse_line("long rule error", s, LOG_TYPE_APACHE, &l);
    CHECK(strlen(l.log_modsec_msg) < MSCLOG_TBUFF_SIZE, "long rule error: msg length %zu", strlen(l.log_modsec_msg));
    CHECK(l.entry_is_broken == 1, "long rule error: not broken");
    free(s);

    // short message, long process error after [line]
    s = cat(AP_HEAD, "Rule 7f0 - Execution error - PCRE limits exceeded (-8): x",
            " [id \"942100\"] [file \"/etc/crs/rules/REQUEST-942.conf\"] [line \"92\"] ", v, AP_TAIL, NULL);
    parse_line("long process error", s, LOG_TYPE_APACHE, &l);
    CHECK(strlen(l.log_modsec_process_error) < MSCLOG_TBUFF_SIZE, "long process error: length %zu", strlen(l.log_modsec_process_error));
    CHECK(l.entry_is_broken == 1, "long process error: not broken");
    free(s);

    // long Request body and Audit log messages
    s = cat(AP_HEAD, "Request body (Content-Length) is larger than the configured limit ", v, AP_TAIL, NULL);
    parse_line("long request body", s, LOG_TYPE_APACHE, &l);
    CHECK(strlen(l.log_modsec_msg) < MSCLOG_TBUFF_SIZE, "long request body: msg length %zu", strlen(l.log_modsec_msg));
    free(s);
    s = cat(AP_HEAD, "Audit log: Failed to lock global mutex ", v, AP_TAIL, NULL);
    parse_line("long audit log", s, LOG_TYPE_APACHE, &l);
    CHECK(strlen(l.log_modsec_msg) < MSCLOG_TBUFF_SIZE, "long audit log: msg length %zu", strlen(l.log_modsec_msg));
    free(s);
    free(v);
}

static void test_short_values(void) {
    logdata l;
    char *s;

    // empty [uri] value right before [unique_id]
    s = cat(AP_HEAD, "Warning. Pattern match \"x\" at ARGS:q.", FIELDS,
            " [hostname \"www.example.test\"] [uri \"[unique_id \"Zc3\"]", NULL);
    parse_line("empty uri", s, LOG_TYPE_APACHE, &l);
    CHECKV(l.log_uri[0] == '\0', "empty uri: uri '%s'", l.log_uri);
    CHECKV(has_error(&l, "[uri] field is truncated!"), "empty uri: no error");
    free(s);

    // '" against "' at the end of the message, the target is shorter than " required."
    s = cat(AP_HEAD, "Warning. Match of \"rx x\" against \"b.", FIELDS, AP_TAIL, NULL);
    parse_line("short against", s, LOG_TYPE_APACHE, &l);
    CHECKV(l.log_modsec_target_name[0] == '\0', "short against: target '%s'", l.log_modsec_target_name);
    free(s);

    // '"' right after "Warning. "
    s = cat(AP_HEAD, "Warning. \"x\" at ARGS:q.", FIELDS, AP_TAIL, NULL);
    parse_line("quote after warning", s, LOG_TYPE_APACHE, &l);
    CHECKV(l.log_modsec_reason[0] == '\0', "quote after warning: reason '%s'", l.log_modsec_reason);
    CHECKV(strcmp(l.log_modsec_operand, "x") == 0, "quote after warning: operand '%s'", l.log_modsec_operand);
    free(s);

    // message is "Warning.." only
    s = cat(AP_HEAD, "Warning..", FIELDS, AP_TAIL, NULL);
    parse_line("warning dot", s, LOG_TYPE_APACHE, &l);
    CHECKV(l.log_modsec_reason[0] == '\0', "warning dot: reason '%s'", l.log_modsec_reason);
    free(s);

    // too short Nginx messages
    s = cat(NGX_HEAD, "Warning.", FIELDS, NGX_TAIL, NULL);
    parse_line("short nginx warning", s, LOG_TYPE_NGINX, &l);
    CHECKV(has_error(&l, "Warning message is too short to parse!"), "short nginx warning: no error");
    free(s);
    s = cat(NGX_HEAD, "Access Matched", FIELDS, NGX_TAIL, NULL);
    parse_line("short nginx access", s, LOG_TYPE_NGINX, &l);
    CHECKV(has_error(&l, "Warning message is too short to parse!"), "short nginx access: no error");
    free(s);

    // the message doesn't end with '.', the target ends at the first ". "
    s = cat(AP_HEAD, "Warning. CC# match \"x\" at ARGS:q. [offset \"1\"]", FIELDS, AP_TAIL, NULL);
    parse_line("target before dot", s, LOG_TYPE_APACHE, &l);
    CHECKV(strcmp(l.log_modsec_target_name, "ARGS:q") == 0, "target before dot: target '%s'", l.log_modsec_target_name);
    free(s);

    // empty field values
    s = cat(AP_HEAD, "Warning. Pattern match \"x\" at ARGS:q. [file \"\"] [line \"\"] [id \"\"] [msg \"\"] [tag \"\"]", AP_TAIL, NULL);
    parse_line("empty values", s, LOG_TYPE_APACHE, &l);
    CHECKV(l.log_rule_id[0] == '\0', "empty values: id '%s'", l.log_rule_id);
    free(s);

    // the line ends inside a field name
    s = cat(AP_HEAD, "Warning. Pattern match \"x\" at ARGS:q. [file \"/x.conf\"] [li", NULL);
    parse_line("cut field name", s, LOG_TYPE_APACHE, &l);
    free(s);
}

static void test_truncated_tail(void) {
    logdata l;
    char *s, *v = rep('h', MSCLOG_TLEN_SIZE + 500), *ok = rep('h', MSCLOG_TLEN_SIZE);
    const char *msg = "Warning. Pattern match \"x\" at ARGS:q.";
    const char *ap_start = " [hostname \"www.example.test\"] [uri \"/\"] [unique_id \"Zc3\"]";

    // longer than the buffer: the value is cut and the caller is told
    s = cat(AP_HEAD, msg, FIELDS, " [hostname \"", v, "\"] [uri \"/\"] [unique_id \"Zc3\"]", NULL);
    parse_line("long hostname", s, LOG_TYPE_APACHE, &l);
    CHECKV(has_error(&l, "[hostname] field is truncated!"), "long hostname: no error");
    CHECKV(strlen(l.log_hostname) == MSCLOG_TLEN_SIZE, "long hostname: length %zu", strlen(l.log_hostname));
    free(s);
    s = cat(AP_HEAD, msg, FIELDS, " [hostname \"www.example.test\"] [uri \"/\"] [unique_id \"", v, "\"]", NULL);
    parse_line("long unique_id", s, LOG_TYPE_APACHE, &l);
    CHECKV(has_error(&l, "[unique_id] field is truncated!"), "long unique_id: no error");
    free(s);
    s = cat(AP_HEAD, msg, FIELDS, " [hostname \"www.example.test\"] [uri \"/", v, "\"] [unique_id \"Zc3\"]", NULL);
    parse_line("long uri", s, LOG_TYPE_APACHE, &l);
    CHECKV(has_error(&l, "[uri] field is truncated!"), "long uri: no error");
    CHECKV(strlen(l.log_uri) == MSCLOG_TLEN_SIZE, "long uri: length %zu", strlen(l.log_uri));
    free(s);
    s = cat(NGX_HEAD, "Warning. Matched \"Operator `Rx' with parameter `x' against variable `ARGS:q' (Value: `1' )", FIELDS,
            " [hostname \"\"] [uri \"/\"] [unique_id \"1\"], client: 192.0.2.10, server: www.example.test, request: \"GET / HTTP/1.1\", host: \"", v, "\"", NULL);
    parse_line("long host", s, LOG_TYPE_NGINX, &l);
    CHECKV(has_error(&l, "[host] field is truncated!"), "long host: no error");
    free(s);

    // exactly as long as the buffer: complete, no error
    // (the uri is copied together with its closing '"] ', so it is 3 shorter)
    char *ok3 = rep('u', MSCLOG_TLEN_SIZE - 3);
    s = cat(AP_HEAD, msg, FIELDS, " [hostname \"", ok, "\"] [uri \"", ok3, "\"] [unique_id \"", ok, "\"]", NULL);
    parse_line("exact fit tail", s, LOG_TYPE_APACHE, &l);
    CHECKV(l.entry_is_broken == 0 && l.log_entry_errors_cnt == 0, "exact fit tail: broken=%d errors=%d", l.entry_is_broken, l.log_entry_errors_cnt);
    free(s);

    // Request body and Audit log: longer than MSCLOG_TBUFF_SIZE
    free(v);
    v = rep('E', 6000);
    s = cat(AP_HEAD, "Request body (Content-Length) is larger than the configured limit ", v, ap_start, NULL);
    parse_line("long request body", s, LOG_TYPE_APACHE, &l);
    CHECKV(has_error(&l, "ModSecurity message is truncated!"), "long request body: no error");
    free(s);
    s = cat(AP_HEAD, "Audit log: Failed to lock global mutex ", v, ap_start, NULL);
    parse_line("long audit log", s, LOG_TYPE_APACHE, &l);
    CHECKV(has_error(&l, "ModSecurity message is truncated!"), "long audit log: no error");
    free(s);

    // short ones are complete
    s = cat(AP_HEAD, "Audit log: Failed to lock global mutex", ap_start, NULL);
    parse_line("short audit log", s, LOG_TYPE_APACHE, &l);
    CHECKV(l.entry_is_broken == 0, "short audit log: broken");
    free(s);
    free(v);
    free(ok);
    free(ok3);
}

// partial matches of a field name must not be searched again and again (a
// 960 KB line took tens of seconds with the quadratic search); a line is
// shorter than MSCLOG_LINE_BUFF_SIZE now, so this is the longest run that fits
// ASan's strstr() interceptor checks the whole string at every call, that makes
// the search quadratic, so the time isn't checked under ASan
#if defined(__SANITIZE_ADDRESS__)
#define MSCL_ASAN 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
#define MSCL_ASAN 1
#endif
#endif

static void test_partial_field_runs(void) {
    logdata l;
    // parse() doesn't take a line of 8 KB or longer, so the long run is given to
    // parse_copy() directly, on a writable, terminated copy: with the quadratic
    // re-search it took minutes, now it's linear
    size_t n = 100000;     // ' [l' * n = 300 KB
    char *run = malloc(n * 3 + 1), *p = run;
    for (size_t i = 0; i < n; i++) { memcpy(p, " [l", 3); p += 3; }
    *p = '\0';

    char *s = cat(AP_HEAD, "Warning. x [file \"/x\"]", run, AP_TAIL, NULL);
    memset(&l, '\0', sizeof(logdata));
    clock_t start = clock();
    parse_copy(s, strlen(s), LOG_TYPE_APACHE, &l);
    double secs = (double)(clock() - start) / CLOCKS_PER_SEC;
#ifndef MSCL_ASAN
    CHECK(secs < 3.0, "partial field run: %.2f s", secs);
#else
    (void)secs;
#endif
    CHECK(l.entry_is_modsecline == 1, "partial field run: not a modsecurity line");
    CHECKV(strcmp(l.log_unique_id, "Zc3-aHFzNBf8HIsK4ZQ") == 0, "partial field run: unique_id '%s'", l.log_unique_id);
    check_invariants("partial field run", &l);
    check_errors("partial field run", &l);
    free(s);
    free(run);
}

#define CHECK_SAME(name, got, want) CHECKV(strcmp(got, want) == 0, "%s: changed to '%s'", name, got)

// is every byte sequence of the string a complete UTF-8 character?
static int is_utf8(const char *str) {
    const unsigned char *s = (const unsigned char *)str;
    while (*s != '\0') {
        int more = (*s < 0x80) ? 0 : ((*s & 0xE0) == 0xC0) ? 1 : ((*s & 0xF0) == 0xE0) ? 2 : ((*s & 0xF8) == 0xF0) ? 3 : -1;
        if (more < 0) return 0;
        s++;
        for (; more > 0; more--, s++) {
            if ((*s & 0xC0) != 0x80) return 0;
        }
    }
    return 1;
}

static void check_utf8(const char *name, const char *src, loglinetype lt, logdata *l) {
    parse_line(name, src, lt, l);
    for (int f = 0; f <= LOGFIELD_LOG_SERVER; f++) {
        if (f == LOGFIELD_LOG_DATE_TIMESTAMP || f == LOGFIELD_LOG_RULE_TAGS) continue;
        CHECK(is_utf8(l->fields[f]), "%s: field %d is cut in a character", name, f);
    }
    const char *t = l->log_rule_tags;
    for (size_t i = 0; i < l->log_rule_tags_cnt; i++) {
        CHECK(is_utf8(t), "%s: tag %zu is cut in a character", name, i);
        t += strlen(t) + 1;
    }
}

// n bytes of padding, then the character until the value is over the limit
static char * utf8_value(size_t pad, const char *ch, size_t limit) {
    size_t width = strlen(ch), count = limit / width + 4;
    char *v = malloc(pad + count * width + 1);
    memset(v, 'x', pad);
    for (size_t i = 0; i < count; i++) memcpy(v + pad + i * width, ch, width);
    v[pad + count * width] = '\0';
    return v;
}

// a limit must not cut a multibyte character, that makes the field invalid
static void test_cut_utf8(void) {
    static const char * const chars[] = { "\xc3\xa9", "\xe2\x82\xac", "\xf0\x9f\x98\x80" };
    static const struct { const char *name; size_t limit; int field; } fields[] = {
        { "file", 256, LOGFIELD_LOG_RULE_FILE }, { "msg", 512, LOGFIELD_LOG_RULE_MSG },
        { "data", 1024, LOGFIELD_LOG_RULE_DATA }, { "tag", 50, LOGFIELD_LOG_RULE_TAGS }
    };
    logdata l;

    for (size_t c = 0; c < sizeof(chars) / sizeof(chars[0]); c++) {
        // a fixed offset of the parser falls in the character
        char *h = cat(AP_HEAD, "Warning.", chars[c], " rest of it", FIELDS, AP_TAIL, NULL);
        check_utf8("offset", h, LOG_TYPE_APACHE, &l);
        CHECK_SAME("offset", l.log_modsec_reason, " rest of it");
        free(h);
        h = cat(AP_HEAD, "Warning.", chars[c], " x at ARGS:a.", FIELDS, AP_TAIL, NULL);
        check_utf8("at offset", h, LOG_TYPE_APACHE, &l);
        CHECK_SAME("at offset", l.log_modsec_reason, " x");
        free(h);
        h = cat(AP_HEAD, "Warning.", chars[c], " x \"q\" at ARGS:a.", FIELDS, AP_TAIL, NULL);
        check_utf8("quote start", h, LOG_TYPE_APACHE, &l);
        CHECK_SAME("quote start", l.log_modsec_reason, " x");
        free(h);
        // the target is cut 11 bytes before the end of the message
        h = cat(AP_HEAD, "Warning. Pattern match \"a\" against \"abc", chars[c], "zzzzzzzzz.", FIELDS, AP_TAIL, NULL);
        check_utf8("against tail", h, LOG_TYPE_APACHE, &l);
        CHECK_SAME("against tail", l.log_modsec_target_name, "abc");
        free(h);
        // a tail slice ends one byte before the quote, or before the end of the message
        h = cat(AP_HEAD, "Warning. x", chars[c], "\"q\" at ARGS:a.", FIELDS, AP_TAIL, NULL);
        check_utf8("quote offset", h, LOG_TYPE_APACHE, &l);
        CHECK_SAME("quote offset", l.log_modsec_reason, "x");
        free(h);
        h = cat(NGX_HEAD, "Warning. x", chars[c], FIELDS, NGX_TAIL, NULL);
        check_utf8("nginx tail slice", h, LOG_TYPE_NGINX, &l);
        CHECK_SAME("nginx tail slice", l.log_modsec_reason, "x");
        free(h);
        // the fixed offsets at the start of the other messages
        h = cat(NGX_NOSPACE, chars[c], " Warning. x.", FIELDS, NGX_TAIL, NULL);
        check_utf8("message start", h, LOG_TYPE_NGINX, &l);
        CHECK_SAME("message start", l.log_modsec_msg, " Warning. x.");
        free(h);
        h = cat(AP_HEAD, "Rule 7f12340000 [id \"1\"][file \"/x\"][line \"1\"]", " ", chars[c], "- Execution error ", AP_TAIL, NULL);
        check_utf8("rule error start", h, LOG_TYPE_APACHE, &l);
        CHECK_SAME("rule error start", l.log_modsec_process_error, "- Execution error");
        free(h);
        h = cat(AP_NOSPACE, chars[c], " Rule 7f [id \"1\"][file \"/x\"][line \"1\"] - x ", AP_TAIL, NULL);
        check_utf8("rule message start", h, LOG_TYPE_APACHE, &l);
        CHECK_SAME("rule message start", l.log_modsec_msg, " Rule 7f");
        free(h);
        h = cat(AP_NOSPACE, chars[c], " Request body: x", AP_TAIL, NULL);
        check_utf8("request body start", h, LOG_TYPE_APACHE, &l);
        CHECK_SAME("request body start", l.log_modsec_msg, " Request body: x");
        free(h);
        h = cat(AP_NOSPACE, chars[c], " Audit log: x", AP_TAIL, NULL);
        check_utf8("audit log start", h, LOG_TYPE_APACHE, &l);
        CHECK_SAME("audit log start", l.log_modsec_msg, " Audit log: x");
        free(h);
        // ... and the fixed offset before the tail
        h = cat(AP_HEAD, "Audit log: x. ", chars[c], "[hostname \"h\"] [uri \"/\"] [unique_id \"u\"]", NULL);
        check_utf8("audit log end", h, LOG_TYPE_APACHE, &l);
        CHECK_SAME("audit log end", l.log_modsec_msg, "Audit log: x. ");
        free(h);
        h = cat(AP_HEAD, "Request body: x. ", chars[c], "[hostname \"h\"] [uri \"/\"] [unique_id \"u\"]", NULL);
        check_utf8("request body end", h, LOG_TYPE_APACHE, &l);
        CHECK_SAME("request body end", l.log_modsec_msg, "Request body: x. ");
        free(h);
        h = cat(AP_HEAD, "Rule 7f12340000 ", chars[c], "[id \"1\"][file \"/x\"][line \"1\"] - x ", AP_TAIL, NULL);
        check_utf8("rule message end", h, LOG_TYPE_APACHE, &l);
        CHECK_SAME("rule message end", l.log_modsec_msg, "Rule 7f12340000 ");
        free(h);
        h = cat(NGX_HEAD, "Access ", chars[c], "denied with code 403 (phase 2). Matched x", FIELDS, NGX_TAIL, NULL);
        check_utf8("nginx access offset", h, LOG_TYPE_NGINX, &l);
        CHECK_SAME("nginx access offset", l.log_modsec_reason, "denied with code 403 (phase 2). Matched ");
        free(h);

        for (size_t pad = 0; pad < 4; pad++) {
            for (size_t f = 0; f < sizeof(fields) / sizeof(fields[0]); f++) {
                char *v = utf8_value(pad, chars[c], fields[f].limit);
                // only a line with a [file] field reaches the copy of the other fields
                const char *file = strcmp(fields[f].name, "file") != 0 ? " [file \"/x\"]" : "";
                char *s = cat(AP_HEAD, "Warning. x.", file, " [", fields[f].name, " \"", v, "\"]", AP_TAIL, NULL);
                check_utf8(fields[f].name, s, LOG_TYPE_APACHE, &l);
                const char *got = fields[f].field == LOGFIELD_LOG_RULE_TAGS ? l.log_rule_tags : l.fields[fields[f].field];
                CHECKV(got[0] != '\0', "%s: the value is not stored", fields[f].name);
                free(s);
                free(v);
            }
            char *v = utf8_value(pad, chars[c], 4096);
            char *s = cat(AP_HEAD, "Warning. x", v, ".", FIELDS, AP_TAIL, NULL);
            check_utf8("message", s, LOG_TYPE_APACHE, &l);
            free(s);
            s = cat(AP_HEAD, "Rule 7f12340000 [id \"1\"][file \"/x\"][line \"1\"] - ", v, " ", AP_TAIL, NULL);
            check_utf8("rule error", s, LOG_TYPE_APACHE, &l);
            CHECKV(l.log_modsec_process_error[0] != '\0', "rule error: the value is not stored");
            free(s);
            free(v);

            v = utf8_value(pad, chars[c], 2048);
            s = cat(AP_HEAD, "Warning. x.", FIELDS, " [hostname \"h\"] [uri \"", v, "\"] [unique_id \"u\"]", NULL);
            check_utf8("uri", s, LOG_TYPE_APACHE, &l);
            free(s);
            s = cat(AP_HEAD, "Warning. x.", FIELDS, " [hostname \"", v, "\"] [uri \"/\"] [unique_id \"u\"]", NULL);
            check_utf8("hostname", s, LOG_TYPE_APACHE, &l);
            free(s);
            s = cat(NGX_HEAD, "Warning. x.", FIELDS, " [hostname \"\"] [uri \"/\"] [unique_id \"u\"], client: 192.0.2.10, server: s, request: \"GET / HTTP/1.1\", host: \"", v, "\"", NULL);
            check_utf8("nginx host", s, LOG_TYPE_NGINX, &l);
            CHECKV(l.log_hostname[0] != '\0', "nginx host: the value is not stored");
            free(s);
            s = cat(AP_HEAD, "Warning. x.", FIELDS, " [hostname \"h\"] [uri \"/\"] [unique_id \"", v, "\"]", NULL);
            check_utf8("unique_id", s, LOG_TYPE_APACHE, &l);
            free(s);
            free(v);

            v = utf8_value(pad, chars[c], 49);
            s = cat("[Thu Feb 15 13:07:04.494742 2024] [security2:error] [pid 1:tid 2] [client ", v, "] ModSecurity: Warning. x.", FIELDS, AP_TAIL, NULL);
            check_utf8("client", s, LOG_TYPE_APACHE, &l);
            free(s);
            free(v);
        }
    }
}

// a value that ends in the closing delimiter after the cut character is dropped
// is still a cut value
static void test_cut_before_delimiter(void) {
    logdata l;
    char *x = rep('x', 509);
    char *s = cat(AP_HEAD, "Warning. x. [file \"/x\"] [msg \"", x, "\"]\xe2\x82\xac\"]", AP_TAIL, NULL);
    char *want = cat(x, "\"]", NULL);
    parse_line("cut before delimiter", s, LOG_TYPE_APACHE, &l);
    CHECKV(strcmp(l.log_rule_msg, want) == 0, "cut before delimiter: msg '%s'", l.log_rule_msg);
    CHECKV(has_error(&l, "Field [msg] is truncated!"), "cut before delimiter: no error");
    free(s);
    free(want);
    free(x);

    x = rep('x', 2045);
    s = cat(AP_HEAD, "Warning. x.", FIELDS, " [hostname \"h\"] [uri \"", x, "\"]\xe2\x82\xac\"] [unique_id \"u\"]", NULL);
    want = cat(x, "\"]", NULL);
    parse_line("cut uri before delimiter", s, LOG_TYPE_APACHE, &l);
    CHECKV(strcmp(l.log_uri, want) == 0, "cut uri before delimiter: uri '%s'", l.log_uri);
    CHECKV(has_error(&l, "[uri] field is truncated!"), "cut uri before delimiter: no error");
    free(s);
    free(want);
    free(x);
}

// a value that was not cut stays byte-identical, also when it isn't valid UTF-8
static void test_uncut_invalid_bytes(void) {
    static const char * const values[] = { "\xa9" "x caf\xe9", "\xe9", "\xa9", "\xc3", "caf\xe2\x82" };
    logdata l;

    for (size_t i = 0; i < sizeof(values) / sizeof(values[0]); i++) {
        const char *v = values[i];
        char *s = cat(AP_HEAD, "Warning. x.", FIELDS, " [hostname \"h\"] [uri \"/caf", v, "\"] [unique_id \"u\"]", NULL);
        char *uri = cat("/caf", v, NULL);
        parse_line("uncut uri end", s, LOG_TYPE_APACHE, &l);
        CHECK_SAME("uncut uri end", l.log_uri, uri);
        free(uri);
        free(s);

        s = cat(AP_HEAD, "Warning. x.", FIELDS, " [hostname \"h\"] [uri \"", v, "\"] [unique_id \"u\"]", NULL);
        parse_line("uncut uri", s, LOG_TYPE_APACHE, &l);
        CHECK_SAME("uncut uri", l.log_uri, v);
        free(s);

        s = cat(AP_HEAD, "Warning. x. [file \"/x\"] [data \"", v, "\"]", AP_TAIL, NULL);
        parse_line("uncut data", s, LOG_TYPE_APACHE, &l);
        CHECK_SAME("uncut data", l.log_rule_data, v);
        free(s);

        // message slices: at the fixed offset and to the end of the message
        char *msg = cat("Warning. ", v, ".", NULL);
        s = cat(AP_HEAD, msg, FIELDS, AP_TAIL, NULL);
        parse_line("uncut slice", s, LOG_TYPE_APACHE, &l);
        CHECK_SAME("uncut slice", l.log_modsec_reason, v);
        free(s);
        s = cat(NGX_HEAD, msg, FIELDS, NGX_TAIL, NULL);
        parse_line("uncut nginx slice", s, LOG_TYPE_NGINX, &l);
        CHECK_SAME("uncut nginx slice", l.log_modsec_reason, v);
        free(s);
        free(msg);

        // up to the fixed " at " offset
        s = cat(AP_HEAD, "Warning. ", v, " at ARGS:", v, ".", FIELDS, AP_TAIL, NULL);
        parse_line("uncut at slice", s, LOG_TYPE_APACHE, &l);
        CHECK_SAME("uncut at slice", l.log_modsec_reason, v);
        CHECK_SAME("uncut at slice target", l.log_modsec_target_name + strlen("ARGS:"), v);
        free(s);

        s = cat(NGX_HEAD, "Warning. Matched \"Operator `Rx' with parameter `x' against variable `ARGS:q' (Value: `", v, "' )", FIELDS, NGX_TAIL, NULL);
        parse_line("uncut target value", s, LOG_TYPE_NGINX, &l);
        CHECK_SAME("uncut target value", l.log_modsec_target_value, v);
        free(s);
    }

    // the limit of copy_str_from_line() stops at the closing '"]', the value isn't cut
    for (size_t len = 1022; len <= 1024; len++) {
        char *v = rep('x', len);
        v[len - 1] = '\xe9';
        char *s = cat(AP_HEAD, "Warning. x. [file \"/x\"] [data \"", v, "\"]", AP_TAIL, NULL);
        parse_line("uncut data at limit", s, LOG_TYPE_APACHE, &l);
        CHECK_SAME("uncut data at limit", l.log_rule_data, v);
        free(s);
        free(v);
    }

    // the [uri] buffer is full before the closing '"]', the value isn't cut
    char *v = rep('x', 2048);
    v[2047] = '\xe9';
    char *s = cat(AP_HEAD, "Warning. x.", FIELDS, " [hostname \"h\"] [uri \"", v, "\"] [unique_id \"u\"]", NULL);
    parse_line("uncut uri at limit", s, LOG_TYPE_APACHE, &l);
    CHECK_SAME("uncut uri at limit", l.log_uri, v);
    free(s);
    free(v);
}

// parse() doesn't modify the line, and reads only its first len bytes: the
// line doesn't have to be terminated, eg. it can be a part of a bigger buffer
static void test_line_not_modified(void) {
    logdata l;
    char *s = cat(AP_HEAD, "Warning. Matched phrase \"nikto\" at REQUEST_HEADERS:User-Agent.", FIELDS,
                  " [tag \"attack-reputation-scanner\"]", AP_TAIL, NULL);
    size_t len = strlen(s);

    // with a line ending, and the next line in the same buffer
    const char *endings[] = { "", "\n", "\r\n" };
    for (int e = 0; e < 3; e++) {
        size_t elen = strlen(endings[e]);
        char *next = cat(AP_HEAD, "Warning. x.", " [file \"/next\"] [line \"2\"] [id \"2\"] [tag \"next\"]",
                         " [hostname \"next\"] [uri \"/next\"] [unique_id \"next\"]\n", NULL);
        char *buf = cat(s, endings[e], next, NULL);
        char *copy = strdup(buf);
        memset(&l, '\0', sizeof(logdata));
        parse(buf, len + elen, LOG_TYPE_APACHE, &l);
        CHECK(strcmp(buf, copy) == 0, "ending %d: the buffer is modified", e);
        CHECKV(l.entry_is_broken == 0 && l.log_entry_raw_length == len, "ending %d: broken=%d length %zu",
               e, l.entry_is_broken, l.log_entry_raw_length);
        CHECKV(strcmp(l.log_rule_file, "/etc/crs/rules/REQUEST-942.conf") == 0, "ending %d: file '%s'", e, l.log_rule_file);
        CHECKV(l.log_rule_tags_cnt == 1 && strcmp(l.log_rule_tags, "attack-reputation-scanner") == 0,
               "ending %d: tags %zu '%s'", e, l.log_rule_tags_cnt, l.log_rule_tags);
        CHECKV(strcmp(l.log_unique_id, "Zc3-aHFzNBf8HIsK4ZQ") == 0, "ending %d: unique_id '%s'", e, l.log_unique_id);
        free(next);
        free(buf);
        free(copy);
    }

    // a line cut inside the tail: the rest of the buffer isn't read
    size_t cut = len - strlen(" [unique_id \"Zc3-aHFzNBf8HIsK4ZQ\"]") + strlen(" [unique_id \"Zc3");
    char *buf = cat(s, NULL);
    memset(&l, '\0', sizeof(logdata));
    parse(buf, cut, LOG_TYPE_APACHE, &l);
    CHECKV(l.entry_is_broken == 1 && has_error(&l, "[unique_id] field is truncated!"), "cut tail: broken=%d", l.entry_is_broken);
    CHECK(strcmp(buf, s) == 0, "cut tail: the buffer is modified");
    free(buf);

    // the same line in a buffer of exactly len bytes, without '\0'
    buf = malloc(len);
    memcpy(buf, s, len);
    memset(&l, '\0', sizeof(logdata));
    parse(buf, len, LOG_TYPE_APACHE, &l);
    CHECKV(l.entry_is_broken == 0 && strcmp(l.log_uri, "/index.php") == 0, "exact buffer: broken=%d uri '%s'",
           l.entry_is_broken, l.log_uri);
    free(buf);
    free(s);
}

// parse() initializes the logdata: the same structure can be reused for every
// line without clearing it, the counters and flags don't keep the values of the
// previous line; the result is the same as with a cleared structure
static void check_same_result(const char *name, logdata *l, logdata *ref) {
    CHECK(l->entry_is_modsecline == ref->entry_is_modsecline && l->entry_is_broken == ref->entry_is_broken,
          "%s: modsecline %d/%d broken %d/%d", name, l->entry_is_modsecline, ref->entry_is_modsecline,
          l->entry_is_broken, ref->entry_is_broken);
    CHECK(l->log_entry_errors_cnt == ref->log_entry_errors_cnt, "%s: errors %d/%d", name,
          l->log_entry_errors_cnt, ref->log_entry_errors_cnt);
    CHECK(l->log_rule_tags_cnt == ref->log_rule_tags_cnt, "%s: tags %zu/%zu", name,
          l->log_rule_tags_cnt, ref->log_rule_tags_cnt);
    CHECK(l->log_entry_raw_length == ref->log_entry_raw_length && l->log_modsec_msg_length == ref->log_modsec_msg_length
          && l->log_entry_class == ref->log_entry_class && l->log_date_timestamp == ref->log_date_timestamp,
          "%s: length, class or timestamp differs", name);
    for (int f = 0; f <= LOGFIELD_LOG_SERVER; f++) {
        if (f == LOGFIELD_LOG_DATE_TIMESTAMP) continue;
        CHECK(l->fields[f] != NULL && strcmp(l->fields[f], ref->fields[f]) == 0, "%s: field %d differs", name, f);
    }
    check_invariants(name, l);
    check_errors(name, l);
}

static void test_reuse_logdata(void) {
    logdata l, ref;
    // garbage instead of zeros, like an uninitialized structure
    memset(&l, 0xa5, sizeof(logdata));

    char *good = cat(AP_HEAD, "Warning. x.", FIELDS, " [tag \"t1\"] [tag \"t2\"]", AP_TAIL, NULL);
    char *broken = cat(AP_HEAD, "Warning. x.", FIELDS, " [hostname \"h\"] [uri \"/x", NULL);
    char *toolong = rep('x', MSCLOG_LINE_BUFF_SIZE);
    struct { const char *name; const char *line; size_t len; } lines[] = {
        { "reuse broken",   broken,                   strlen(broken) },
        { "reuse good",     good,                     strlen(good) },
        { "reuse too long", toolong,                  MSCLOG_LINE_BUFF_SIZE },
        { "reuse other",    "not a modsecurity line", 22 },
    };

    for (int i = 0; i < 3; i++) {
        for (size_t n = 0; n < sizeof(lines) / sizeof(lines[0]); n++) {
            memset(&ref, '\0', sizeof(logdata));
            parse(lines[n].line, lines[n].len, LOG_TYPE_APACHE, &ref);
            parse(lines[n].line, lines[n].len, LOG_TYPE_APACHE, &l);
            check_same_result(lines[n].name, &l, &ref);
        }
    }
    free(good);
    free(broken);
    free(toolong);
}

// a line of MSCLOG_LINE_BUFF_SIZE bytes or longer isn't parsed, the fields are
// empty (but a ModSecurity line is marked as one), and it's reported; one byte
// shorter is parsed; the line ending doesn't count
static void test_line_too_long(void) {
    logdata l;
    char *head = cat(AP_HEAD, "Warning. x.", FIELDS, " [hostname \"h\"] [uri \"", NULL);
    char *tail = "\"] [unique_id \"u\"]";
    size_t fixed = strlen(head) + strlen(tail);

    for (size_t total = MSCLOG_LINE_BUFF_SIZE - 1; total <= MSCLOG_LINE_BUFF_SIZE + 1; total++) {
        char *v = rep('x', total - fixed);
        char *s = cat(head, v, tail, NULL);
        memset(&l, '\0', sizeof(logdata));
        int rc = parse(s, strlen(s), LOG_TYPE_APACHE, &l);
        if (total < MSCLOG_LINE_BUFF_SIZE) {
            // the uri is longer than MSCLOG_TBUFF_SIZE, so it's truncated, but the line is parsed
            CHECK(rc == 0 && l.entry_is_modsecline == 1 && !has_error(&l, "The line is too long, it can't be parsed!"),
                  "%zu bytes: rc=%d modsecline=%d", total, rc, l.entry_is_modsecline);
            CHECKV(strcmp(l.log_unique_id, "u") == 0, "%zu bytes: unique_id '%s'", total, l.log_unique_id);
        }
        else {
            CHECK(rc == 1 && l.entry_is_broken == 1 && l.entry_is_modsecline == 1,
                   "%zu bytes: rc=%d broken=%d modsecline=%d", total, rc, l.entry_is_broken, l.entry_is_modsecline);
            CHECK(l.log_entry_errors_cnt == 1 && has_error(&l, "The line is too long, it can't be parsed!"),
                   "%zu bytes: errors %d", total, l.log_entry_errors_cnt);
            CHECK(l.log_entry_raw_length == total, "%zu bytes: length %zu", total, l.log_entry_raw_length);
            CHECKV(l.log_rule_file[0] == '\0' && l.log_uri[0] == '\0' && l.log_rule_tags_cnt == 0,
                   "%zu bytes: file '%s' uri '%s'", total, l.log_rule_file, l.log_uri);
        }
        free(s);
        free(v);
    }

    // a too long line that isn't a ModSecurity line, one with " ModSecurity:"
    // at the end, and one where len cuts it (the bytes after len aren't read)
    int rc;
    char *other = rep('x', MSCLOG_LINE_BUFF_SIZE + 1);
    memset(&l, '\0', sizeof(logdata));
    rc = parse(other, MSCLOG_LINE_BUFF_SIZE, LOG_TYPE_APACHE, &l);
    CHECK(rc == 1 && l.entry_is_modsecline == 0 && l.entry_is_broken == 1, "too long other line: rc=%d modsecline=%d",
          rc, l.entry_is_modsecline);
    memcpy(other + MSCLOG_LINE_BUFF_SIZE - 13, " ModSecurity:", 13);
    // the marker counts only right after the prefix of the server, otherwise
    // there is a warning too
    memset(&l, '\0', sizeof(logdata));
    rc = parse(other, MSCLOG_LINE_BUFF_SIZE, LOG_TYPE_APACHE, &l);
    CHECK(rc == 1 && l.entry_is_modsecline == 0, "too long line, marker at the end: rc=%d modsecline=%d",
          rc, l.entry_is_modsecline);
    CHECKV(l.entry_is_broken == 1 && l.log_entry_errors_cnt == 2
           && has_error(&l, "The line is too long, it can't be parsed!") && has_error(&l, ERR_MARKER),
           "too long line, marker at the end: errors=%d", l.log_entry_errors_cnt);
    memcpy(other, AP_HEAD, strlen(AP_HEAD));
    memset(&l, '\0', sizeof(logdata));
    rc = parse(other, MSCLOG_LINE_BUFF_SIZE, LOG_TYPE_APACHE, &l);
    CHECK(rc == 1 && l.entry_is_modsecline == 1, "too long line, marker after the prefix: rc=%d modsecline=%d",
          rc, l.entry_is_modsecline);
    memset(other, 'x', strlen(AP_HEAD));
    memset(&l, '\0', sizeof(logdata));
    rc = parse(other, MSCLOG_LINE_BUFF_SIZE, LOG_TYPE_NGINX, &l);
    CHECK(rc == 1 && l.entry_is_modsecline == 0, "too long nginx line, marker at the end: rc=%d modsecline=%d",
          rc, l.entry_is_modsecline);
    memcpy(other, NGX_HEAD, strlen(NGX_HEAD));
    memset(&l, '\0', sizeof(logdata));
    rc = parse(other, MSCLOG_LINE_BUFF_SIZE, LOG_TYPE_NGINX, &l);
    CHECK(rc == 1 && l.entry_is_modsecline == 1, "too long nginx line, marker after the prefix: rc=%d modsecline=%d",
          rc, l.entry_is_modsecline);
    memset(other, 'x', MSCLOG_LINE_BUFF_SIZE + 1);
    memcpy(other + MSCLOG_LINE_BUFF_SIZE - 12, " ModSecurity:", 13);
    memset(&l, '\0', sizeof(logdata));
    rc = parse(other, MSCLOG_LINE_BUFF_SIZE, LOG_TYPE_NGINX, &l);
    CHECK(rc == 1 && l.entry_is_modsecline == 0, "too long line, marker cut by len: rc=%d modsecline=%d",
          rc, l.entry_is_modsecline);
    // ' ModSecurity:' only in the prefix of the server (before the offset that
    // parse_copy() checks from): not a ModSecurity line, like a short one
    memset(other, 'x', MSCLOG_LINE_BUFF_SIZE + 1);
    memcpy(other + 5, " ModSecurity:", 13);
    memset(&l, '\0', sizeof(logdata));
    rc = parse(other, MSCLOG_LINE_BUFF_SIZE, LOG_TYPE_NGINX, &l);
    CHECK(rc == 1 && l.entry_is_modsecline == 0, "too long line, marker in the prefix: rc=%d modsecline=%d",
          rc, l.entry_is_modsecline);
    other[100] = '\0';
    memset(&l, '\0', sizeof(logdata));
    rc = parse(other, 200, LOG_TYPE_NGINX, &l);
    CHECK(rc == 1 && l.entry_is_modsecline == 0, "NUL, marker in the prefix: rc=%d modsecline=%d",
          rc, l.entry_is_modsecline);
    memset(&l, '\0', sizeof(logdata));
    parse(other, 100, LOG_TYPE_NGINX, &l);
    CHECK(l.entry_is_modsecline == 0, "short line, marker in the prefix: modsecline=%d", l.entry_is_modsecline);
    free(other);

    // the line ending doesn't count in the limit
    const char *endings[] = { "\n", "\r\n", "\r\n\r\n" };
    for (int e = 0; e < 3; e++) {
        for (size_t total = MSCLOG_LINE_BUFF_SIZE - 1; total <= MSCLOG_LINE_BUFF_SIZE; total++) {
            char *v = rep('x', total - fixed);
            char *s = cat(head, v, tail, endings[e], NULL);
            memset(&l, '\0', sizeof(logdata));
            int rc = parse(s, strlen(s), LOG_TYPE_APACHE, &l);
            int toolong = has_error(&l, "The line is too long, it can't be parsed!");
            CHECK(l.log_entry_raw_length == total, "ending %d, %zu bytes: length %zu", e, total, l.log_entry_raw_length);
            if (total < MSCLOG_LINE_BUFF_SIZE) {
                CHECK(rc == 0 && !toolong, "ending %d, %zu bytes: rc=%d too long=%d", e, total, rc, toolong);
                CHECKV(strcmp(l.log_unique_id, "u") == 0, "ending %d, %zu bytes: unique_id '%s'", e, total, l.log_unique_id);
            }
            else {
                CHECK(rc == 1 && toolong, "ending %d, %zu bytes: rc=%d too long=%d", e, total, rc, toolong);
            }
            free(s);
            free(v);
        }
    }
    free(head);
}

// an unknown log type isn't parsed, it's reported
static void test_unknown_type(void) {
    logdata l;
    char *s = cat(AP_HEAD, "Warning. x.", FIELDS, AP_TAIL, NULL);
    int types[] = { -1, 2, 9 };
    for (int i = 0; i < 3; i++) {
        memset(&l, 0xa5, sizeof(logdata));
        int rc = parse(s, strlen(s), (loglinetype)types[i], &l);
        CHECK(rc == 1 && l.entry_is_broken == 1 && l.log_entry_errors_cnt == 1 && has_error(&l, "Unknown log type!"),
              "type %d: rc=%d broken=%d errors=%d", types[i], rc, l.entry_is_broken, l.log_entry_errors_cnt);
        CHECK(l.entry_is_modsecline == 0 && l.log_entry_raw_length == strlen(s), "type %d: modsecline=%d length %zu",
              types[i], l.entry_is_modsecline, l.log_entry_raw_length);
        check_invariants("unknown type", &l);
        check_errors("unknown type", &l);
    }
    free(s);
}

// a NUL character in the line: it isn't parsed, it's reported (a ModSecurity
// line is marked as one); at the end it's removed like the line ending
static void test_nul_in_line(void) {
    logdata l;
    char *s = cat(AP_HEAD, "Warning. x.", FIELDS, AP_TAIL, NULL);
    size_t len = strlen(s);
    size_t positions[] = { 0, 5, strlen(AP_HEAD) + 3, len - 1 };
    for (int i = 0; i < 4; i++) {
        char *b = malloc(len);
        memcpy(b, s, len);
        b[positions[i]] = '\0';
        memset(&l, 0xa5, sizeof(logdata));
        int rc = parse(b, len, LOG_TYPE_APACHE, &l);
        if (positions[i] == len - 1) {
            // the last byte: removed like a line ending, the line is parsed (and
            // its tail is cut)
            CHECK(rc == 0 && !has_error(&l, "The line contains a NUL character, it can't be parsed!"),
                  "NUL at the end: rc=%d", rc);
        }
        else {
            CHECK(rc == 1 && l.entry_is_broken == 1
                  && has_error(&l, "The line contains a NUL character, it can't be parsed!"),
                  "NUL at %zu: rc=%d broken=%d", positions[i], rc, l.entry_is_broken);
            // it's still a ModSecurity line, wherever the NUL is after the
            // beginning of the prefix; a line that starts with it isn't one,
            // and there is a warning too
            CHECKV(l.log_entry_errors_cnt == (positions[i] > 0 ? 1 : 2) && has_error(&l, ERR_MARKER) == (positions[i] == 0),
                   "NUL at %zu: errors=%d", positions[i], l.log_entry_errors_cnt);
            CHECK(l.entry_is_modsecline == (positions[i] > 0), "NUL at %zu: modsecline=%d", positions[i],
                  l.entry_is_modsecline);
            CHECK(l.log_entry_raw_length == len && l.log_rule_id[0] == '\0' && l.log_uri[0] == '\0',
                  "NUL at %zu: length %zu id '%s'", positions[i], l.log_entry_raw_length, l.log_rule_id);
            l.lineerrpool.currptr = l.lineerrpool.pool;
            msclogerr err;
            read_msclog_err(&l.lineerrpool, &err);
            CHECK(*err.startpos == positions[i] && *err.endpos == len, "NUL at %zu: error positions %zu, %zu",
                  positions[i], *err.startpos, *err.endpos);
        }
        check_invariants("NUL in line", &l);
        check_errors("NUL in line", &l);
        free(b);
    }
    free(s);
}

// a line of another Apache module that is too long, or has a NUL character: there
// is a warning for its ' ModSecurity:' too
static void test_other_module_rejected(void) {
    static const char head[] = "[Thu Feb 15 13:07:04.494742 2024] [proxy_fcgi:error] [pid 1:tid 2] [client 192.0.2.10:1234] ModSecurity: ";
    const char *errors[] = { "The line is too long, it can't be parsed!", "The line contains a NUL character, it can't be parsed!" };
    size_t lens[] = { MSCLOG_LINE_BUFF_SIZE, sizeof(head) + 100 };

    for (int i = 0; i < 2; i++) {
        logdata l;
        char *s = rep('x', lens[i]);
        memcpy(s, head, sizeof(head) - 1);
        if (i == 1) {
            s[sizeof(head) + 10] = '\0';
        }
        memset(&l, 0xa5, sizeof(logdata));
        int rc = parse(s, lens[i], LOG_TYPE_APACHE, &l);
        CHECK(rc == 1 && l.entry_is_modsecline == 0 && l.entry_is_broken == 1, "other module %d: rc=%d modsecline=%d broken=%d",
              i, rc, l.entry_is_modsecline, l.entry_is_broken);
        CHECKV(l.log_entry_errors_cnt == 2 && has_error(&l, errors[i]) && has_error(&l, ERR_MODULE),
               "other module %d: errors=%d", i, l.log_entry_errors_cnt);
        check_invariants("other module", &l);
        check_errors("other module", &l);
        free(s);
    }
}

// parse_checked(): a len bigger than the line parses the whole line, and adds
// an error with the positions linelen and len; otherwise it's parse()
static void test_parse_checked(void) {
    logdata l, ref;
    char *s = cat(AP_HEAD, "Warning. x.", FIELDS, AP_TAIL, NULL);
    size_t len = strlen(s);

    memset(&ref, '\0', sizeof(logdata));
    parse(s, len, LOG_TYPE_APACHE, &ref);
    memset(&l, 0xa5, sizeof(logdata));
    int rc = parse_checked(s, len, len, LOG_TYPE_APACHE, &l);
    CHECK(l.log_entry_errors_cnt == ref.log_entry_errors_cnt && strcmp(l.log_unique_id, ref.log_unique_id) == 0,
          "parse_checked, len = linelen: rc=%d errors=%d", rc, l.log_entry_errors_cnt);
    memset(&l, 0xa5, sizeof(logdata));
    rc = parse_checked(s, len, len - 10, LOG_TYPE_APACHE, &l);
    CHECK(l.log_entry_raw_length == len - 10 && !has_error(&l, "The given length (0) is bigger than the line (0 bytes)!"),
          "parse_checked, len < linelen: length %zu", l.log_entry_raw_length);

    memset(&l, 0xa5, sizeof(logdata));
    rc = parse_checked(s, len, len + 100, LOG_TYPE_APACHE, &l);
    char msg[128];
    snprintf(msg, sizeof(msg), "The given length (%zu) is bigger than the line (%zu bytes)!", len + 100, len);
    CHECK(rc == 1 && l.entry_is_broken == 1, "parse_checked, len > linelen: rc=%d broken=%d", rc, l.entry_is_broken);
    // with tiny buffers the error pool can be full (like for any other error)
    CHECKV(l.log_entry_errors_cnt == ref.log_entry_errors_cnt + 1 && has_error(&l, msg),
           "parse_checked, len > linelen: errors=%d", l.log_entry_errors_cnt);
    CHECK(l.log_entry_raw_length == len && strcmp(l.log_unique_id, ref.log_unique_id) == 0
          && strcmp(l.log_rule_id, ref.log_rule_id) == 0, "parse_checked, len > linelen: length %zu id '%s'",
          l.log_entry_raw_length, l.log_rule_id);
    // the error of the length is the last one
    l.lineerrpool.currptr = l.lineerrpool.pool;
    msclogerr err;
    for (int c = 0; c < l.log_entry_errors_cnt; c++) {
        read_msclog_err(&l.lineerrpool, &err);
    }
    CHECKV(strcmp(err.errmsg, msg) == 0 && *err.startpos == len && *err.endpos == len + 100,
          "parse_checked: last error '%s' positions %zu, %zu", err.errmsg, *err.startpos, *err.endpos);
    check_invariants("parse_checked", &l);
    free(s);
}

int main(void) {
    test_line_not_modified();
    test_line_too_long();
    test_reuse_logdata();
    test_unknown_type();
    test_nul_in_line();
    test_other_module_rejected();
    test_parse_checked();
    test_regular_lines();
    test_long_message();
    test_many_tags();
    test_long_client();
    test_long_rule_error();
    test_short_values();
    test_truncated_tail();
    test_partial_field_runs();
    test_cut_utf8();
    test_cut_before_delimiter();
    test_uncut_invalid_bytes();

    return test_result(DEFAULT_SIZES ? "test_bounds" : "test_bounds (tiny buffers)");
}
