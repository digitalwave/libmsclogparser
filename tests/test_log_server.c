/*
This file is part of the libmsclogparser project.

log_client and log_server: the nginx "client:" and "server:" fields, the
address of the peer and the server_name of the block that served the
request. Table driven, one row per line shape.

nginx appends its context to the ModSecurity message
(ngx_http_log_error_handler(), src/http/ngx_http_request.c):
  , client: ADDR, server: NAME[, request: "LINE"][, ...][, host: "HOST"][, referrer: "REF"]
The quoted values are not escaped, so a fake ", client: X, server: Y" can
come both before (matched value, [uri]) and after (request line, host,
referrer) the real one. The rule: the context right after the last field
of the ModSecurity part (the single candidate) is the real one, and its ADDR
and NAME are used, whatever follows it; without such a context exactly one
", client: ADDR, server: " in the line -> its ADDR and NAME; otherwise
empty strings and exactly one error message (ambiguous or truncated line).
Parsing continues either way.

test_fake_fields_in_context(): the ModSecurity fields ([file], [id],
[hostname], [unique_id], ...) are searched only before the context (nginx)
or before ", referer: " (Apache), so fake fields in the request line, the
host or the referrer can't replace the real ones.

Build and run: make check (or tests/run-tests.sh).
*/

#include <locale.h>

#include "../src/msclogparser.c"
#include "test_util.h"

// the nginx error log line is cut at NGX_MAX_ERROR_STR (2048) bytes with the LF
#define NGX_MAX_LINE 2047

#define ERR_AMBIGUOUS "client, server: ambiguous context, values not used"
#define ERR_TRUNCATED "client, server: line truncated, values not used"

#define REAL ", client: 192.0.2.10, server: www.example.test, request: \"GET /?q=1 HTTP/1.1\""
#define FAKE ", client: 192.0.2.66, server: evil.example.test, request: "

typedef struct {
    const char *name;
    // the nginx line is built from these (NULL: default), see build_line()
    const char *value;          // matched value, default "1"
    size_t      value_pad;      // number of 'A's appended to the value
    const char *hostname;       // [hostname], default "www.example.test"
    const char *uri;            // [uri], default "/"
    const char *suffix;         // the nginx context after the ModSecurity part
    const char *raw;            // a complete line instead of the above
    loglinetype type;
    const char *cut_before;     // cut the line before the first occurrence of this
    size_t      cut_len;        // cut the line at this length (0: no cut)
    const char *not_in_line;    // the built line must not contain this
    // expected
    const char *server;
    const char *hostname_exp;   // NULL: not checked
    const char *client_exp;     // NULL: not checked
    int         modsecline;     // -1: not checked
    int         broken;         // -1: not checked
    const char *error;          // NULL: no error expected, else the one error message
} server_case;

static const server_case cases[] = {
    { .name = "normal line",
      .suffix = REAL ", host: \"www.example.test\"",
      .server = "www.example.test", .hostname_exp = "www.example.test",
      .client_exp = "192.0.2.10", .modsecline = 1, .broken = 0 },
    // log_hostname is unchanged: still the name the client sent
    { .name = "unknown host is served by the default block",
      .hostname = "asdf.invalid",
      .suffix = ", client: 192.0.2.10, server: _, request: \"GET / HTTP/1.1\", host: \"asdf.invalid\"",
      .server = "_", .hostname_exp = "asdf.invalid", .modsecline = -1, .broken = -1 },
    // HTTP/1.0 without Host: the connector puts server_name into [hostname]
    { .name = "no host header",
      .hostname = "_",
      .suffix = ", client: 192.0.2.10, server: _, request: \"GET / HTTP/1.0\"",
      .server = "_", .hostname_exp = "_", .modsecline = -1, .broken = -1 },
    { .name = "empty server_name",
      .suffix = ", client: 192.0.2.10, server: , request: \"GET / HTTP/1.1\", host: \"a.example.test\"",
      .server = "", .modsecline = -1, .broken = -1 },
    { .name = "no request field, nothing after server",
      .suffix = ", client: 192.0.2.10, server: _",
      .server = "_", .modsecline = -1, .broken = -1 },
    // parse() removes the line ending, the CR of a CRLF too
    { .name = "no request field, LF line ending",
      .suffix = ", client: 192.0.2.10, server: _\n",
      .server = "_", .modsecline = -1, .broken = -1 },
    { .name = "no request field, CRLF line ending",
      .suffix = ", client: 192.0.2.10, server: _\r\n",
      .server = "_", .modsecline = -1, .broken = -1 },
    { .name = "no request field, host after server",
      .suffix = ", client: 192.0.2.10, server: _, host: \"a.example.test\"",
      .server = "_", .modsecline = -1, .broken = -1 },
    // a full fake ", client: X, server: Y": never the fake; the real context
    // (right after the last field) is used
    { .name = "fake client+server in the matched value",
      .value = "1" FAKE "\"x", .suffix = REAL,
      .server = "www.example.test", .client_exp = "192.0.2.10", .modsecline = -1, .broken = -1 },
    { .name = "fake client+server in the uri",
      .uri = "/a\"]" FAKE "\"x", .suffix = REAL,
      .server = "www.example.test", .client_exp = "192.0.2.10", .modsecline = -1, .broken = -1 },
    { .name = "fake client+server in the request line",
      .suffix = ", client: 192.0.2.10, server: www.example.test, request: \"GET /?q=1" FAKE "\"x HTTP/1.1\"",
      .server = "www.example.test", .client_exp = "192.0.2.10", .modsecline = -1, .broken = -1 },
    { .name = "fake client+server in the referrer",
      .suffix = REAL ", referrer: \"x" FAKE "\"y\"",
      .server = "www.example.test", .client_exp = "192.0.2.10", .modsecline = -1, .broken = -1 },
    { .name = "fake client+server in the host",
      .suffix = REAL ", host: \"x" FAKE "\"y\"",
      .server = "www.example.test", .client_exp = "192.0.2.10", .modsecline = -1, .broken = -1 },
    // only ", server: .." without a ", client: ADDR" before it: not a candidate
    { .name = "server fragment in the matched value",
      .value = "1, server: evil.example.test, request: \"x", .suffix = REAL,
      .server = "www.example.test", .client_exp = "192.0.2.10", .modsecline = -1, .broken = -1 },
    // only ", client: .." without a ", server: " after it: not a candidate
    { .name = "client fragment in the matched value",
      .value = "1, client: 192.0.2.66, x", .suffix = REAL,
      .server = "www.example.test", .client_exp = "192.0.2.10", .modsecline = -1, .broken = -1 },
    { .name = "client fragment in the uri",
      .uri = "/a, client: 192.0.2.66, x", .suffix = REAL,
      .server = "www.example.test", .client_exp = "192.0.2.10", .modsecline = -1, .broken = -1 },
    { .name = "server fragment in the referrer",
      .suffix = REAL ", referrer: \"x, server: evil.example.test, request: \"y\"",
      .server = "www.example.test", .modsecline = -1, .broken = -1 },
    { .name = "truncated line without server",
      .suffix = REAL, .cut_before = ", server: ",
      .server = "", .modsecline = -1, .broken = -1 },
    // a line at NGX_MAX_ERROR_STR may have lost the real context but kept a fake
    { .name = "line cut by nginx is not trusted",
      .suffix = FAKE "\"" "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" REAL, .cut_len = NGX_MAX_LINE,
      .not_in_line = ", client: 192.0.2.10",
      .server = "", .client_exp = "", .modsecline = -1, .broken = -1,
      .error = ERR_TRUNCATED },
    { .name = "line shorter than the nginx cap is used",
      .value = "", .value_pad = 100, .suffix = REAL,
      .server = "www.example.test", .client_exp = "192.0.2.10", .modsecline = -1, .broken = -1 },
    { .name = "apache line has no server",
      .raw = "[Thu Feb 15 13:07:04.494742 2024] [security2:error] [pid 1720626:tid 140234] "
             "[client 192.0.2.9:38148] ModSecurity: Warning. Operator GE matched 5 at "
             "TX:inbound_anomaly_score. [file \"/etc/crs/rules/RESPONSE-980.conf\"] [line \"92\"] "
             "[id \"980130\"] [msg \"Inbound Anomaly Score Exceeded (Total Score: 5)\"] "
             "[hostname \"www.example.test\"] [uri \"/xmlrpc.php\"] [unique_id \"Zc3-aHFzNBf8HIsK4ZQ\"]"
             ", client: 192.0.2.9, server: www.example.test",
      .type = LOG_TYPE_APACHE,
      .server = "", .modsecline = 1, .broken = -1 },
    { .name = "not a modsecurity line",
      .raw = "2026/10/20 12:00:00 [error] 59513#59513: *1 open() failed (2: No such file), "
             "client: 192.0.2.10, server: www.example.test, request: \"GET / HTTP/1.1\"",
      .server = "", .modsecline = 0, .broken = -1 },
};

// the line of a case, malloc()-ed
static char * build_line(const server_case *c) {
    const char *value = c->value ? c->value : "1";
    const char *hostname = c->hostname ? c->hostname : "www.example.test";
    const char *uri = c->uri ? c->uri : "/";
    size_t size = 1024 + c->value_pad + strlen(value) + strlen(hostname) + strlen(uri)
                + (c->suffix ? strlen(c->suffix) : 0) + (c->raw ? strlen(c->raw) : 0);
    char *line = malloc(size);
    if (c->raw != NULL) {
        snprintf(line, size, "%s", c->raw);
    }
    else {
        char *pad = malloc(c->value_pad + 1);
        memset(pad, 'A', c->value_pad);
        pad[c->value_pad] = '\0';
        snprintf(line, size,
            "2026/10/20 12:00:00 [error] 59513#59513: *1 ModSecurity: Warning. Matched "
            "\"Operator `Rx' with parameter `x' against variable `ARGS:q' (Value: `%s%s' ) "
            "[file \"/etc/crs/rules/REQUEST-942.conf\"] [line \"10\"] [id \"942100\"] "
            "[msg \"SQL Injection\"] [severity \"2\"] [tag \"attack-sqli\"] "
            "[hostname \"%s\"] [uri \"%s\"] [unique_id \"168142074224.426959\"] [ref \"o0,5v10,5\"]%s",
            value, pad, hostname, uri, c->suffix ? c->suffix : "");
        free(pad);
    }
    if (c->cut_before != NULL) {
        char *p = strstr(line, c->cut_before);
        if (p != NULL) *p = '\0';
    }
    if (c->cut_len > 0 && strlen(line) > c->cut_len) {
        line[c->cut_len] = '\0';
    }
    return line;
}

#define NGX_REAL_TAIL "[hostname \"www.example.test\"] [uri \"/\"] [unique_id \"168142074224.426959\"] [ref \"o0,5v10,5\"]"
#define NGX_FAKE_TAIL "\"] [file \"/evil.conf\"] [line \"1\"] [id \"1\"] [msg \"evil\"] [hostname \"evil.example.test\"] [uri \"/evil\"] [unique_id \"EVIL\"] [ref \"\"]"
#define AP_LINE "[Thu Feb 15 13:07:04.494742 2024] [security2:error] [pid 1:tid 2] [client 192.0.2.10:1234] ModSecurity: Warning. Pattern match \"x\" at ARGS:q. " \
    "[file \"/etc/crs/rules/REQUEST-942.conf\"] [line \"10\"] [id \"942100\"] [msg \"SQL Injection\"] [severity \"CRITICAL\"] [tag \"attack-sqli\"] " \
    "[hostname \"www.example.test\"] [uri \"/\"] [unique_id \"Zc3-aHFzNBf8HIsK4ZQ\"]"
#define AP_FAKE_TAIL "x\"] [file \"/evil.conf\"] [line \"1\"] [id \"1\"] [msg \"evil\"] [tag \"evil\"] [hostname \"evil.example.test\"] [uri \"/evil\"] [unique_id \"EVIL\"]"

typedef struct {
    const char *name;
    loglinetype type;
    const char *value;          // nginx: matched value
    const char *hostname;       // nginx: [hostname]
    const char *suffix;         // nginx: the context; Apache: appended to AP_LINE
    // expected
    const char *hostname_exp;
    const char *unique_id_exp;
    const char *server_exp;     // nginx only, NULL: log_server and log_client aren't checked
    int         ambiguous;      // more than one possible end: no field is used
    int         tail_ambiguous; // more [hostname " or [uri ": these two aren't used
    const char *uri;            // nginx: [uri], NULL: "/"
    int         host_ambiguous; // more ', host: "' in the context: no host
} fake_fields_case;

#define ERR_AMBIGUOUS_PART "Ambiguous end of the ModSecurity part, the fields aren't used!"
#define NGX_WHILE " while sending to client"
// libmodsecurity3 doesn't escape '"' in the variable name of the match message
#define NGX_FAKE_IN_MSG "1' ) [file \"/evil.conf\"] [line \"1\"] [id \"1\"] [msg \"evil\"] [severity \"2\"] " \
    "[hostname \"evil.example.test\"] [uri \"/evil\"] [unique_id \"EVIL\"] [ref \"y\"], client: 192.0.2.66, server: evil.example.test"

static const fake_fields_case fake_cases[] = {
    { "nginx, fake fields in the referrer", LOG_TYPE_NGINX, "1", "www.example.test",
      REAL ", host: \"www.example.test\", referrer: \"x" NGX_FAKE_TAIL "\"",
      "www.example.test", "168142074224.426959", "www.example.test" },
    { "nginx, fake fields in the request line", LOG_TYPE_NGINX, "1", "www.example.test",
      ", client: 192.0.2.10, server: www.example.test, request: \"GET /?q=" NGX_FAKE_TAIL " HTTP/1.1\", host: \"www.example.test\"",
      "www.example.test", "168142074224.426959", "www.example.test" },
    { "nginx, fake fields in the host", LOG_TYPE_NGINX, "1", "www.example.test",
      REAL ", host: \"x" NGX_FAKE_TAIL "\"",
      "www.example.test", "168142074224.426959", "www.example.test" },
    // a fake context after fake fields: two possible ends, no field is used
    { "nginx, fake fields and context in the referrer", LOG_TYPE_NGINX, "1", "www.example.test",
      REAL ", referrer: \"x" NGX_FAKE_TAIL ", client: 192.0.2.66, server: evil.example.test, referrer: \"z\"",
      "", "", "", 1 },
    // the same in the message (libmodsecurity3 doesn't escape the '"' there)
    { "nginx, fake fields and context in the matched value", LOG_TYPE_NGINX, NGX_FAKE_IN_MSG, "www.example.test",
      REAL, "", "", "", 1 },
    { "nginx, fake last field and context in the matched value", LOG_TYPE_NGINX,
      "1 [ref \"y\"], client: 192.0.2.66, server: evil.example.test", "www.example.test",
      REAL, "", "", "", 1 },
    // [uri] is searched after [hostname], not from the beginning of the line
    // a fake [uri] or [hostname]: libmodsecurity3 doesn't escape the '"' in
    // the message, [hostname] and [uri], so they aren't used
    { "nginx, fake [uri] in the matched value", LOG_TYPE_NGINX, "a [uri \"/evil\"]", "www.example.test",
      REAL, "", "168142074224.426959", "www.example.test", 0, 1 },
    { "nginx, fake [hostname] and [uri] in the [uri]", LOG_TYPE_NGINX, "1", "www.example.test",
      REAL, "", "168142074224.426959", "www.example.test", 0, 1, "/a[hostname \"evil\"] [uri \"/fake" },
    { "nginx, fake [uri] in the [hostname]", LOG_TYPE_NGINX, "1", "h\"] [uri \"/fake",
      REAL, "", "168142074224.426959", "www.example.test", 0, 1 },
    // nginx writes ' while ACTION' before the context in some phases
    { "nginx, while ACTION before the context", LOG_TYPE_NGINX, "1", "www.example.test",
      NGX_WHILE REAL ", host: \"www.example.test\"",
      "www.example.test", "168142074224.426959", "www.example.test" },
    { "nginx, while ACTION, fake fields in the referrer", LOG_TYPE_NGINX, "1", "www.example.test",
      NGX_WHILE REAL ", referrer: \"x" NGX_FAKE_TAIL "\"",
      "www.example.test", "168142074224.426959", "www.example.test" },
    // a fake context in the message (no '"' needed) doesn't end the ModSecurity part
    { "nginx, fake context in the matched value", LOG_TYPE_NGINX,
      "1, client: 192.0.2.66, server: evil.example.test", "www.example.test",
      REAL ", referrer: \"x" NGX_FAKE_TAIL "\"",
      "www.example.test", "168142074224.426959", "www.example.test" },
    // no context at all (eg. nginx cut the line before it): a fake marker in the
    // message doesn't hide the fields
    { "nginx, no context, fake context in the matched value", LOG_TYPE_NGINX,
      "1, client: 192.0.2.66, server: evil.example.test", "www.example.test", "",
      "www.example.test", "168142074224.426959", NULL },
    // an empty [hostname] is taken from the ', host: ' of the context; a fake
    // one in the request line or the referrer makes it ambiguous
    { "nginx, empty hostname, host in the context", LOG_TYPE_NGINX, "1", "",
      REAL ", host: \"real.example.test\", referrer: \"x host: \"evil\"\"",
      "real.example.test", "168142074224.426959", "www.example.test" },
    { "nginx, empty hostname, 'host: ' in the request line", LOG_TYPE_NGINX, "1", "",
      ", client: 192.0.2.10, server: www.example.test, request: \"GET /x host: \"evil\" HTTP/1.1\", host: \"real.example.test\"",
      "real.example.test", "168142074224.426959", "www.example.test" },
    { "nginx, empty hostname, fake host in the referrer", LOG_TYPE_NGINX, "1", "",
      REAL ", host: \"real.example.test\", referrer: \"x\", host: \"evil.example.test\" [hostname \"evil\"]\"",
      "", "168142074224.426959", "www.example.test", 0, 0, NULL, 1 },
    { "nginx, empty hostname, fake host in the request line", LOG_TYPE_NGINX, "1", "",
      ", client: 192.0.2.10, server: www.example.test, request: \"GET /x\", host: \"evil\" HTTP/1.1\", host: \"real.example.test\"",
      "", "168142074224.426959", "www.example.test", 0, 0, NULL, 1 },
    // Apache doesn't write a referer without a Referer header, so the real
    // context can be missing, and fields after the only one make it ambiguous
    { "apache, fake fields in the referer", LOG_TYPE_APACHE, NULL, NULL,
      ", referer: " AP_FAKE_TAIL,
      "", "", NULL, 1 },
    { "apache, fake fields and referer in the referer", LOG_TYPE_APACHE, NULL, NULL,
      ", referer: " AP_FAKE_TAIL ", referer: x",
      "", "", NULL, 1 },
    { "apache, no referer", LOG_TYPE_APACHE, NULL, NULL, "",
      "www.example.test", "Zc3-aHFzNBf8HIsK4ZQ", NULL },
};

// lines that aren't in the table: a cut line, and a line without fields
static void build_cut_fake(char *line, size_t size, const char *head, const char *fields, size_t pad) {
    char name[2048];
    snprintf(name, sizeof(name), "v' ) [file \"/evil.conf\"] [line \"1\"] [id \"1\"] [msg \"evil\"] "
             "[hostname \"evil.example.test\"] [uri \"/evil\"] [unique_id \"EVIL\"] [ref \"\"], client: 192.0.2.66, "
             "server: evil.example.test%0*d", (int)pad, 0);
    snprintf(line, size, "%s%s%s, client: 192.0.2.10, server: www.example.test", head, name, fields);
}

static void test_fake_context_special(void) {
    logdata l;
    char line[8192];
    const char *head = "2026/10/20 12:00:00 [error] 59513#59513: *1 ModSecurity: Warning. Matched "
        "\"Operator `Rx' with parameter `x' against variable `ARGS_NAMES:";
    const char *fields = "' ) [file \"/etc/crs/rules/REQUEST-942.conf\"] [line \"10\"] [id \"942100\"] "
        "[msg \"SQL Injection\"] [severity \"2\"] [tag \"attack-sqli\"] [hostname \"www.example.test\"] "
        "[uri \"/\"] [unique_id \"168142074224.426959\"] [ref \"o0,5v10,5\"]";

    // nginx cut the line after the real fields, before the real context: the
    // fake context in the matched value is the only candidate, but the real
    // fields follow it
    const char *qhead = "2026/10/20 12:00:00 [error] 59513#59513: *1 ModSecurity: Warning. Matched "
        "\"Operator `Rx' with parameter `x' against variable `ARGS:q' (Value: `";
    build_cut_fake(line, sizeof(line), qhead, fields, 1);
    size_t endpos = strstr(line, "[ref \"o0,5v10,5\"]") - line + 17;
    build_cut_fake(line, sizeof(line), qhead, fields, 1 + (NGX_MAX_LINE - 10 - endpos));
    line[NGX_MAX_LINE] = '\0';
    CHECK(strstr(line, "[ref \"o0,5v10,5\"]") != NULL && strstr(line, "192.0.2.10") == NULL,
          "cut line: the real fields aren't there, or the real context isn't cut");
    memset(&l, '\0', sizeof(l));
    parse(line, strlen(line), LOG_TYPE_NGINX, &l);
    CHECK(l.entry_is_broken == 1 && has_error(&l, ERR_AMBIGUOUS_PART), "cut line, fake context: broken %d",
          l.entry_is_broken);
    CHECK(l.log_rule_id[0] == '\0' && l.log_rule_file[0] == '\0' && l.log_unique_id[0] == '\0'
          && l.log_hostname[0] == '\0' && l.log_client[0] == '\0', "cut line, fake context: id '%s' file '%s' uid '%s'",
          l.log_rule_id, l.log_rule_file, l.log_unique_id);
    CHECK(l.log_entry_class == LOGMSG_WARNING, "cut line, fake context: class %d", l.log_entry_class);

    // nginx cut the line right after a fake context in the [uri] (the
    // decoded path of libmodsecurity3, it isn't escaped): the fake context is
    // the only candidate, and no field follows it, but the fake [file] and
    // [id] are the second ones
    const char *uhead = "2026/10/20 12:00:00 [error] 59513#59513: *1 ModSecurity: Warning. Matched "
        "\"Operator `Rx' with parameter `x' against variable `ARGS:q' (Value: `1' ) "
        "[file \"/etc/crs/rules/REQUEST-941.conf\"] [line \"10\"] [id \"941160\"] [msg \"XSS\"] "
        "[severity \"2\"] [tag \"attack-xss\"] [hostname \"www.example.test\"] [uri \"/";
    const char *ufakes[] = {
        " [file \"/fake.conf\"] [line \"1\"] [id \"1\"] [msg \"fake\"] [unique_id \"FAKEUID\"] "
        "[ref \"x\"], client: 9.9.9.9, server: evil",
        " [file \"/fake.conf\"] [line \"1\"] [id \"1\"] [msg \"fake\"] [hostname \"fakehost\"] [uri \"/fake\"] "
        "[unique_id \"FAKEUID\"] [ref \"x\"], client: 9.9.9.9, server: evil",
    };
    for (int u = 0; u < 2; u++) {
        size_t pad = NGX_MAX_LINE - strlen(uhead) - strlen(ufakes[u]);
        char apad[2048];
        memset(apad, 'A', pad);
        apad[pad] = '\0';
        snprintf(line, sizeof(line), "%s%s%s\"] [unique_id \"168142074224.426959\"] [ref \"o0,5v10,5\"], "
                 "client: 192.0.2.10, server: www.example.test", uhead, apad, ufakes[u]);
        line[NGX_MAX_LINE] = '\0';
        CHECK(strstr(line, "server: evil") == line + NGX_MAX_LINE - 12, "cut in the uri %d: the line isn't cut there", u);
        memset(&l, '\0', sizeof(l));
        parse(line, strlen(line), LOG_TYPE_NGINX, &l);
        CHECK(l.entry_is_broken == 1
              && has_error(&l, "More [file] or [id] fields in the ModSecurity part, the fields aren't used!"),
              "cut in the uri %d: broken %d", u, l.entry_is_broken);
        CHECK(l.log_rule_file[0] == '\0' && l.log_rule_id[0] == '\0' && l.log_rule_msg[0] == '\0'
              && l.log_unique_id[0] == '\0', "cut in the uri %d: file '%s' id '%s' msg '%s' uid '%s'", u,
              l.log_rule_file, l.log_rule_id, l.log_rule_msg, l.log_unique_id);
        CHECK(l.log_entry_class == LOGMSG_WARNING, "cut in the uri %d: class %d", u, l.log_entry_class);
    }

    // a real cut line: the context is there, the request line is cut
    char req[2048];
    memset(req, 'a', 1500);
    req[1500] = '\0';
    snprintf(line, sizeof(line), "%sq' (Value: `1%s, client: 192.0.2.10, server: www.example.test, request: \"GET /?q=%s",
             head, fields, req);
    line[NGX_MAX_LINE] = '\0';
    memset(&l, '\0', sizeof(l));
    parse(line, strlen(line), LOG_TYPE_NGINX, &l);
    CHECK(!has_error(&l, ERR_AMBIGUOUS_PART) && strcmp(l.log_rule_id, "942100") == 0
          && strcmp(l.log_unique_id, "168142074224.426959") == 0, "real cut line: id '%s' uid '%s'", l.log_rule_id,
          l.log_unique_id);

    // Apache Request body and Audit log lines: the message is before [hostname],
    // and its length is set
    const char *apmsgs[] = {
        "Request body (Content-Length) is larger than the configured limit (13107200).",
        "Audit log: Failed to lock global mutex: Permission denied",
    };
    for (int m = 0; m < 2; m++) {
        snprintf(line, sizeof(line), "[Thu Feb 15 13:07:04.494742 2024] [security2:error] [pid 1:tid 2] "
                 "[client 192.0.2.10:1234] ModSecurity: %s [hostname \"h\"] [uri \"/\"] [unique_id \"u\"]",
                 apmsgs[m]);
        memset(&l, '\0', sizeof(l));
        parse(line, strlen(line), LOG_TYPE_APACHE, &l);
        CHECK(strcmp(l.log_modsec_msg, apmsgs[m]) == 0 && l.log_modsec_msg_length == strlen(apmsgs[m]),
              "apache message %d: '%s' length %zu", m, l.log_modsec_msg, l.log_modsec_msg_length);
    }

    // one context, but not right after the last field: not used, and a warning
    // (the line isn't broken)
    snprintf(line, sizeof(line), "%sq' (Value: `1%s something, client: 192.0.2.10, server: www.example.test, "
             "request: \"GET / HTTP/1.1\"", head, fields);
    memset(&l, '\0', sizeof(l));
    parse(line, strlen(line), LOG_TYPE_NGINX, &l);
    CHECK(l.log_client[0] == '\0' && has_error(&l, "client, server: not right after the fields, values not used")
          && l.entry_is_broken == 0 && strcmp(l.log_rule_id, "942100") == 0,
          "context not after the fields: client '%s' broken %d", l.log_client, l.entry_is_broken);

    // Apache without a Referer header: no real context, a fake one in the
    // matched value is the only candidate, but the real fields follow it
    snprintf(line, sizeof(line), "[Thu Feb 15 13:07:04.494742 2024] [security2:error] [pid 1:tid 2] "
             "[client 192.0.2.10:1234] ModSecurity: Warning. Matched \"Operator `Rx' with parameter `x' against "
             "variable `ARGS:q' (Value: `x\"] [file \"/evil.conf\"] [line \"1\"] [id \"1\"] [msg \"evil\"] "
             "[hostname \"evil\"] [uri \"/evil\"] [unique_id \"EVIL\"] [ref \"\"], referer: z' ) "
             "[file \"/etc/crs/rules/REQUEST-942.conf\"] [line \"10\"] [id \"942100\"] [msg \"SQL Injection\"] "
             "[hostname \"www.example.test\"] [uri \"/\"] [unique_id \"Zc3-aHFzNBf8HIsK4ZQ\"]");
    memset(&l, '\0', sizeof(l));
    parse(line, strlen(line), LOG_TYPE_APACHE, &l);
    CHECK(l.entry_is_broken == 1 && has_error(&l, ERR_AMBIGUOUS_PART), "apache, no referer: broken %d", l.entry_is_broken);
    CHECK(l.log_rule_file[0] == '\0' && l.log_rule_id[0] == '\0' && l.log_hostname[0] == '\0'
          && l.log_unique_id[0] == '\0', "apache, no referer: file '%s' id '%s' host '%s' uid '%s'", l.log_rule_file,
          l.log_rule_id, l.log_hostname, l.log_unique_id);
    CHECK(l.log_entry_class == LOGMSG_WARNING && strcmp(l.log_client, "192.0.2.10:1234") == 0,
          "apache, no referer: class %d client '%s'", l.log_entry_class, l.log_client);

    // an '[id "' in the matched value: the fields aren't used (more [id]),
    // but the end of the part is the real context, so client and server are
    snprintf(line, sizeof(line), "%sq' (Value: `x[id \"1\"]%s, client: 192.0.2.10, server: www.example.test", head,
             fields);
    memset(&l, '\0', sizeof(l));
    parse(line, strlen(line), LOG_TYPE_NGINX, &l);
    CHECK(l.entry_is_broken == 1
          && has_error(&l, "More [file] or [id] fields in the ModSecurity part, the fields aren't used!")
          && l.log_rule_id[0] == '\0', "fake [id]: broken %d id '%s'", l.entry_is_broken, l.log_rule_id);
    CHECK(strcmp(l.log_client, "192.0.2.10") == 0 && strcmp(l.log_server, "www.example.test") == 0,
          "fake [id]: client '%s' server '%s'", l.log_client, l.log_server);

    // Apache: the class is at the start of the message, not in the [uri]
    snprintf(line, sizeof(line), "[Thu Feb 15 13:07:04.494742 2024] [security2:error] [pid 1:tid 2] "
             "[client 192.0.2.10:1234] ModSecurity: Access denied with code 403 (phase 2). Pattern match \"x\" "
             "at ARGS:q. [file \"/etc/crs/rules/REQUEST-942.conf\"] [line \"10\"] [id \"942100\"] "
             "[msg \"SQL Injection\"] [hostname \"h\"] [uri \"/Warning.\"] [unique_id \"u\"]");
    memset(&l, '\0', sizeof(l));
    parse(line, strlen(line), LOG_TYPE_APACHE, &l);
    CHECK(l.log_entry_class == LOGMSG_ACCDENIED && strcmp(l.log_rule_id, "942100") == 0 && l.entry_is_broken == 0,
          "apache, Warning. in the uri: class %d id '%s' broken %d", l.log_entry_class, l.log_rule_id, l.entry_is_broken);
    snprintf(line, sizeof(line), "[Thu Feb 15 13:07:04.494742 2024] [security2:error] [pid 1:tid 2] "
             "[client 192.0.2.10:1234] ModSecurity: Request body (Content-Length) is larger than the configured "
             "limit (13107200). [hostname \"h\"] [uri \"/Rule\"] [unique_id \"u\"]");
    memset(&l, '\0', sizeof(l));
    parse(line, strlen(line), LOG_TYPE_APACHE, &l);
    CHECK(l.log_entry_class == LOGMSG_REQBODY && strcmp(l.log_uri, "/Rule") == 0, "apache, Rule in the uri: class %d uri '%s'",
          l.log_entry_class, l.log_uri);

    // Apache Rule (execution error) line: the message is before '[id "', and
    // its length is set
    snprintf(line, sizeof(line), "[Thu Feb 15 13:07:04.494742 2024] [security2:error] [pid 1:tid 2] "
             "[client 192.0.2.10:1234] ModSecurity: Rule 7f12340000 [id \"942100\"][file \"/x.conf\"][line \"10\"] "
             "- Execution error - PCRE limits exceeded (-8): (null). [hostname \"h\"] [uri \"/\"] [unique_id \"u\"]");
    memset(&l, '\0', sizeof(l));
    parse(line, strlen(line), LOG_TYPE_APACHE, &l);
    CHECK(l.log_entry_class == LOGMSG_ERROR && strcmp(l.log_modsec_msg, "Rule 7f12340000") == 0
          && l.log_modsec_msg_length == strlen("Rule 7f12340000"), "apache rule: class %d msg '%s' length %zu",
          l.log_entry_class, l.log_modsec_msg, l.log_modsec_msg_length);

    // Apache: [client] is in the prefix, not in the message ([remote] in the
    // prefix, a '[client ' in the uri)
    snprintf(line, sizeof(line), "[Thu Feb 15 13:07:04.494742 2024] [security2:error] [pid 1:tid 2] "
             "[remote 192.0.2.100:51234] ModSecurity: Warning. Pattern match \"x\" at ARGS:q. "
             "[file \"/etc/crs/rules/REQUEST-942.conf\"] [line \"10\"] [id \"942100\"] [msg \"SQL Injection\"] "
             "[hostname \"h\"] [uri \"/[client 6.6.6.6]\"] [unique_id \"u\"]");
    memset(&l, '\0', sizeof(l));
    parse(line, strlen(line), LOG_TYPE_APACHE, &l);
    CHECK(l.entry_is_modsecline == 1 && strcmp(l.log_client, "192.0.2.100:51234") == 0,
          "apache, [client in the uri: modsecline %d client '%s'", l.entry_is_modsecline, l.log_client);

    // nginx: an empty [hostname] on a line cut in the context (no context is
    // found): the ', host: ' isn't searched in the ModSecurity part, where a
    // fake one can be in the [uri]
    char hpad[2048];
    memset(hpad, 'B', 1600);
    hpad[1600] = '\0';
    snprintf(line, sizeof(line), "%sq' (Value: `%s' ) [file \"/etc/crs/rules/REQUEST-942.conf\"] [line \"10\"] "
             "[id \"942100\"] [msg \"SQL Injection\"] [hostname \"\"] [uri \"/x, host: \"evil\"] "
             "[unique_id \"168142074224.426959\"] [ref \"v1,2\"], client: 192.0.2.10, server: www.example.test, "
             "request: \"GET / HTTP/1.1\", host: \"real.example.test\"", head, hpad);
    char *cut = strstr(line, "[ref \"v1,2\"], client:");
    CHECK(cut != NULL, "empty hostname, cut line: no [ref]");
    if (cut != NULL) {
        cut[strlen("[ref \"v1,2\"], client:")] = '\0';
    }
    memset(&l, '\0', sizeof(l));
    parse(line, strlen(line), LOG_TYPE_NGINX, &l);
    CHECK(l.log_hostname[0] == '\0', "empty hostname, cut line: hostname '%s'", l.log_hostname);

    // a message without fields: log_client and log_server come from its context
    snprintf(line, sizeof(line), "2026/10/20 12:00:00 [error] 59513#59513: *1 ModSecurity: Request body processing "
             "error, client: 192.0.2.10, server: www.example.test, request: \"GET / HTTP/1.1\", host: \"h\"");
    memset(&l, '\0', sizeof(l));
    parse(line, strlen(line), LOG_TYPE_NGINX, &l);
    CHECK(strcmp(l.log_client, "192.0.2.10") == 0 && strcmp(l.log_server, "www.example.test") == 0,
          "no fields: client '%s' server '%s'", l.log_client, l.log_server);
}

static void test_fake_fields_in_context(void) {
    for (size_t i = 0; i < sizeof(fake_cases) / sizeof(fake_cases[0]); i++) {
        const fake_fields_case *c = &fake_cases[i];
        char line[4096];
        if (c->type == LOG_TYPE_NGINX) {
            snprintf(line, sizeof(line),
                "2026/10/20 12:00:00 [error] 59513#59513: *1 ModSecurity: Warning. Matched "
                "\"Operator `Rx' with parameter `x' against variable `ARGS:q' (Value: `%s' ) "
                "[file \"/etc/crs/rules/REQUEST-942.conf\"] [line \"10\"] [id \"942100\"] "
                "[msg \"SQL Injection\"] [severity \"2\"] [tag \"attack-sqli\"] "
                "[hostname \"%s\"] [uri \"%s\"] [unique_id \"168142074224.426959\"] [ref \"o0,5v10,5\"]%s",
                c->value, c->hostname, c->uri != NULL ? c->uri : "/", c->suffix);
        }
        else {
            snprintf(line, sizeof(line), "%s%s", AP_LINE, c->suffix);
        }

        logdata l;
        memset(&l, '\0', sizeof(l));
        parse(line, strlen(line), c->type, &l);

        // without a context the line is broken ("Can't find client field!")
        int broken = c->ambiguous || c->tail_ambiguous || c->host_ambiguous
                     || (c->server_exp == NULL && c->type == LOG_TYPE_NGINX);
        CHECK(has_error(&l, "Ambiguous 'host: \"\"' field, the value isn't used!") == c->host_ambiguous,
              "%s: host ambiguous error", c->name);
        CHECK(l.entry_is_modsecline == 1 && l.entry_is_broken == broken,
              "%s: modsecline %d broken %d", c->name, l.entry_is_modsecline, l.entry_is_broken);
        CHECK(has_error(&l, ERR_AMBIGUOUS_PART) == c->ambiguous, "%s: ambiguous error %d", c->name,
              has_error(&l, ERR_AMBIGUOUS_PART));
        if (c->ambiguous) {
            // the class and the message are kept
            CHECK(l.log_entry_class == LOGMSG_WARNING && strncmp(l.log_modsec_msg, "Warning. ", 9) == 0,
                  "%s: class %d msg '%.20s'", c->name, l.log_entry_class, l.log_modsec_msg);
            // no field is used, neither the real nor the fake one
            CHECK(l.log_rule_file[0] == '\0' && l.log_rule_id[0] == '\0' && l.log_rule_msg[0] == '\0'
                  && l.log_rule_tags_cnt == 0 && l.log_hostname[0] == '\0' && l.log_uri[0] == '\0'
                  && l.log_unique_id[0] == '\0', "%s: a field is used: file '%s' id '%s' unique_id '%s'", c->name,
                  l.log_rule_file, l.log_rule_id, l.log_unique_id);
            if (c->type == LOG_TYPE_NGINX) {
                CHECK(l.log_client[0] == '\0' && l.log_server[0] == '\0', "%s: client '%s' server '%s'", c->name,
                      l.log_client, l.log_server);
            }
            continue;
        }
        CHECK(l.log_entry_raw_length == strlen(line), "%s: length %zu", c->name, l.log_entry_raw_length);
        CHECK(strcmp(l.log_rule_file, "/etc/crs/rules/REQUEST-942.conf") == 0, "%s: file '%s'", c->name, l.log_rule_file);
        CHECK(strcmp(l.log_rule_line, "10") == 0, "%s: line '%s'", c->name, l.log_rule_line);
        CHECK(strcmp(l.log_rule_id, "942100") == 0, "%s: id '%s'", c->name, l.log_rule_id);
        CHECK(strcmp(l.log_rule_msg, "SQL Injection") == 0, "%s: msg '%s'", c->name, l.log_rule_msg);
        CHECK(l.log_rule_tags_cnt == 1 && strcmp(l.log_rule_tags, "attack-sqli") == 0, "%s: tags %zu '%s'", c->name,
              l.log_rule_tags_cnt, l.log_rule_tags);
        CHECK(strcmp(l.log_hostname, c->hostname_exp) == 0, "%s: hostname '%s'", c->name, l.log_hostname);
        CHECK(strcmp(l.log_uri, c->tail_ambiguous ? "" : "/") == 0, "%s: uri '%s'", c->name, l.log_uri);
        CHECK(has_error(&l, "Ambiguous [hostname] or [uri] field, the values aren't used!") == c->tail_ambiguous,
              "%s: tail ambiguous error", c->name);
        CHECK(strcmp(l.log_unique_id, c->unique_id_exp) == 0, "%s: unique_id '%s'", c->name, l.log_unique_id);
        if (c->type == LOG_TYPE_NGINX && c->server_exp == NULL) {
            CHECK(l.log_client[0] == '\0' && l.log_server[0] == '\0', "%s: client '%s' server '%s' without a context",
                  c->name, l.log_client, l.log_server);
        }
        if (c->type == LOG_TYPE_NGINX && c->server_exp != NULL) {
            CHECK(strcmp(l.log_server, c->server_exp) == 0, "%s: server '%s'", c->name, l.log_server);
            CHECK(strcmp(l.log_client, "192.0.2.66") != 0, "%s: client is the fake", c->name);
        }
        else if (c->type == LOG_TYPE_APACHE) {
            CHECK(strcmp(l.log_client, "192.0.2.10:1234") == 0, "%s: client '%s'", c->name, l.log_client);
        }
    }
}

#define ERR_MARKER "' ModSecurity:' isn't right after the prefix of the server, it isn't used"
#define ERR_MODULE "' ModSecurity:' is in the line of another Apache module, it isn't used"
#define ERR_DATE "Can't find the date at the beginning of the line!"

// a line that isn't a ModSecurity line: exactly one warning if it has a
// ' ModSecurity:' that isn't before the shortest prefix of the server
static void check_marker_warning(const char *line, loglinetype type, logdata *l) {
    size_t min = (type == LOG_TYPE_APACHE) ? 90 : 30;
    const char *p = (strlen(line) > min + 13) ? strstr(line + min, " ModSecurity:") : NULL;

    CHECK(l->log_entry_errors_cnt == (p != NULL) && l->entry_is_broken == 0, "%d errors, broken %d: %.100s",
          l->log_entry_errors_cnt, l->entry_is_broken, line);
    CHECK(l->log_date_iso[0] == '\0' && l->log_date_timestamp == 0 && l->log_client[0] == '\0', "date '%s' client '%s'",
          l->log_date_iso, l->log_client);
    if (p != NULL && l->log_entry_errors_cnt == 1) {
        msclogerr err;
        l->lineerrpool.currptr = l->lineerrpool.pool;
        read_msclog_err(&l->lineerrpool, &err);
        CHECK(strcmp(err.errmsg, ERR_MARKER) == 0 || strcmp(err.errmsg, ERR_MODULE) == 0, "error '%s'", err.errmsg);
        CHECK(*err.startpos == (size_t)(p - line) && *err.endpos == *err.startpos + 13, "positions %zu, %zu: %.100s",
              *err.startpos, *err.endpos, line);
    }
}

#define NGX_PREFIX "2026/10/20 12:00:00 [error] 59513#59513: *1 "
#define NGX_FIELDS "[file \"/etc/crs/rules/REQUEST-942.conf\"] [line \"10\"] [id \"942100\"] [msg \"SQL Injection\"] " NGX_REAL_TAIL
// a path or a Referer with the text of a ModSecurity message
#define NGX_FORGED " ModSecurity: Warning. x [file \"/evil\"] [line \"1\"] [id \"999999\"] [msg \"x\"] " \
    "[hostname \"h\"] [uri \"/\"] [unique_id \"u\"]"

// ' ModSecurity:' counts only right after the prefix of nginx
static void test_nginx_marker(void) {
    static const char *modsec[] = {
        NGX_PREFIX "ModSecurity: Warning. Matched x " NGX_FIELDS REAL,
        NGX_PREFIX "ModSecurity: Access denied with code 403 (phase 2). Matched x " NGX_FIELDS REAL,
        NGX_PREFIX "[client 192.0.2.10] ModSecurity: Access denied with code 403 (phase 2). Matched x " NGX_FIELDS REAL,
        NGX_PREFIX "[client 2001:db8::1] ModSecurity: Access denied with code 403 (phase 2). Matched x " NGX_FIELDS REAL,
        // a client on a unix socket
        NGX_PREFIX "[client unix:] ModSecurity: Access denied with code 403 (phase 2). Matched x " NGX_FIELDS REAL,
        NGX_PREFIX "ModSecurity: Request body processing error" REAL,
        NGX_PREFIX "ModSecurity: Rule 7f12340000 [id \"942100\"][file \"/x.conf\"][line \"10\"] - Execution error" REAL,
        NGX_PREFIX "ModSecurity: Audit log: Failed to lock global mutex" REAL,
        // without a connection number
        "2026/10/20 12:00:00 [notice] 1#0: ModSecurity: Warning. Matched x " NGX_FIELDS,
        "2026/10/20 12:00:00 [error] 1#0: [client 192.0.2.10] ModSecurity: Warning. Matched x " NGX_FIELDS,
    };
    // on these the fields after the ' ModSecurity:' are all there
    static const char *other[] = {
        NGX_PREFIX "open() \"/usr/share/nginx/html/a" NGX_FORGED "\" failed (2: No such file or directory)" REAL,
        NGX_PREFIX "open() \"/x\" failed (2: No such file or directory)" REAL ", referrer: \"" NGX_FORGED FAKE "x\"",
        NGX_PREFIX "\"/a" NGX_FORGED "\" is not found" REAL,
        NGX_PREFIX "[lua] x.lua:1:" NGX_FORGED REAL,
        NGX_PREFIX "[client 192.0.2.10] x" NGX_FORGED REAL,
        NGX_PREFIX "" NGX_FORGED REAL,
        "2026/10/20 12:00:00 [error] 59513#59513: *x" NGX_FORGED REAL,
        "x " NGX_PREFIX "ModSecurity: Warning. x [file \"/evil\"] [id \"999999\"] " NGX_REAL_TAIL REAL,
        "open() failed: " NGX_PREFIX "ModSecurity: Warning. x [file \"/evil\"] [id \"999999\"] " NGX_REAL_TAIL REAL,
    };
    logdata l;

    for (size_t i = 0; i < sizeof(modsec) / sizeof(modsec[0]); i++) {
        parse(modsec[i], strlen(modsec[i]), LOG_TYPE_NGINX, &l);
        CHECK(l.entry_is_modsecline == 1, "nginx marker %zu: not a ModSecurity line", i);
    }
    for (size_t i = 0; i < sizeof(other) / sizeof(other[0]); i++) {
        int rc = parse(other[i], strlen(other[i]), LOG_TYPE_NGINX, &l);
        CHECK(rc == 0 && l.entry_is_modsecline == 0 && l.entry_is_broken == 0 && l.log_rule_id[0] == '\0'
              && l.log_rule_file[0] == '\0', "other nginx line %zu: modsecline %d broken %d id '%s'", i,
              l.entry_is_modsecline, l.entry_is_broken, l.log_rule_id);
        check_marker_warning(other[i], LOG_TYPE_NGINX, &l);
        CHECK(has_error(&l, ERR_MARKER), "other nginx line %zu: no warning", i);
    }

    // every beginning of a line, without a '\0' after it
    const char *line = modsec[3];
    for (size_t n = 0; n <= strlen(line); n++) {
        char *part = malloc(n > 0 ? n : 1);
        memcpy(part, line, n);
        parse(part, n, LOG_TYPE_NGINX, &l);
        CHECK(l.entry_is_modsecline == (strstr(line, "ModSecurity:") + 12 <= line + n), "%zu bytes: modsecline %d", n,
              l.entry_is_modsecline);
        free(part);
    }
}

#define AP_DATE "[Tue Oct 20 12:00:00.000000 2026] "
#define AP_PREFIX AP_DATE "[security2:error] [pid 59513:tid 140736808871616] [client 192.0.2.10:54321] "
// a message of the server about a request
#define AP_OTHER AP_DATE "[authz_core:error] [pid 59513:tid 140736808871616] [client 192.0.2.10:54321] "
#define AP_FIELDS "[file \"/etc/crs/rules/REQUEST-942.conf\"] [line \"10\"] [id \"942100\"] [msg \"SQL Injection\"] " \
    "[hostname \"www.example.test\"] [uri \"/\"] [unique_id \"Zc3-aHFzNBf8HIsK4ZQ\"]"
// a path, a Referer, etc. with the text of a ModSecurity message
#define AP_FORGED " ModSecurity: Warning. x [file \"evil\"] [line \"1\"] [id \"999999\"] [msg \"x\"] " \
    "[hostname \"h\"] [uri \"/\"] [unique_id \"u\"]"
#define AP_DENIED AP_OTHER "AH01630: client denied by server configuration: /var/www/html/deny/a"
// the prefix of a message of another module, whose whole text is of the client
#define AP_MODULE(m) AP_DATE "[" m "] [pid 15:tid 15] [client 192.0.2.10:54321] "
#define AP_COPY "[client 192.0.2.66]" AP_FORGED
// shorter than 90 bytes before ' ModSecurity:'
#define AP_SHORT AP_DATE "[security2:error] [pid 7:tid 9] [client ::1:54321] ModSecurity: Warning. x. " AP_FIELDS

// ' ModSecurity:' counts only right after the prefix of Apache
static void test_apache_marker(void) {
    static const char *modsec[] = {
        AP_PREFIX "[client 192.0.2.10] ModSecurity: Warning. Pattern match \"x\" at ARGS:q. " AP_FIELDS,
        AP_PREFIX "ModSecurity: Warning. Pattern match \"x\" at ARGS:q. " AP_FIELDS,
        AP_DATE "[security2:error] [pid 1:tid 2] [client ::1:54321] [client ::1] ModSecurity: Warning. x. " AP_FIELDS,
        AP_DATE "[:error] [pid 59513] [client 192.0.2.10:54321] [client 192.0.2.10] ModSecurity: Warning. x. " AP_FIELDS,
        // without pid, and with an IPv6 address
        "[Tue Oct 20 12:00:00 2026] [error] [client 2001:db8:1111:2222:3333:4444:5555:6666] "
        "[client 2001:db8:1111:2222:3333:4444:5555:6666] ModSecurity: Warning. x. " AP_FIELDS,
        // custom formats: extra groups, %F and %E
        "[2026-10-20 12:00:00.000000] [security2:error] [R:ayxYc795gwbVw7IsXYwuqAAAAJc] [C:sWCtaAW/pf0] "
        "ModSecurity: Warning. x. " AP_FIELDS,
        AP_DATE "[security2:error] [pid 1:tid 2] [www.example.test] [client 192.0.2.10:1] ModSecurity: Warning. x. "
        AP_FIELDS,
        "[Tue Oct 20 12:00:00 2026] [error] [pid 645] apache2_util.c(286): [client 192.0.2.10:54321] "
        "ModSecurity: Warning. x. " AP_FIELDS,
        "[Tue Oct 20 12:00:00 2026] [error] [pid 645] src/apache2_util.c(286): [client 192.0.2.10:54321] "
        "ModSecurity: Warning. x. " AP_FIELDS,
        "[Tue Oct 20 12:00:00 2026] [error] [pid 645] apache2_util.c(286): (13)Permission denied: "
        "[client 192.0.2.10:54321] ModSecurity: Warning. x. " AP_FIELDS,
        AP_DATE "[security2:error] [pid 59513:tid 140736808871616] (13)Permission denied: ModSecurity: x " AP_FIELDS,
        // the names of ModSecurity, or no name, and short lines
        AP_SHORT,
        AP_DATE "[security3:error] [pid 7:tid 9] [client ::1:54321] ModSecurity: Warning. x. " AP_FIELDS,
        AP_DATE "[security2:trace8] [pid 7:tid 9] [remote ::1:54321] ModSecurity: x " AP_FIELDS,
        "[x] [security2:error] [client ::1] ModSecurity: Warning. x. " AP_FIELDS,
        // ErrorLog syslog, without the header of syslog: no date
        "[security2:error] [pid 427:tid 427] [client 192.0.2.10:37370] ModSecurity: Warning. x. " AP_FIELDS,
        AP_DATE "[-:error] [pid 59513:tid 140736808871616] [client ::1:54321] ModSecurity: Warning. x. " AP_FIELDS,
        // not '[MODULE:LEVEL]'
        AP_PREFIX "[R:ayxYc795gwbVw7IsXYwuqAAAAJc] [www.example.test:443] [tag:errors] [a:b:notice] [a b:error] "
        "[php:Notice] [php:trace9] [1:error] ModSecurity: Warning. x. " AP_FIELDS,
    };
    // on these the fields after the ' ModSecurity:' are all there
    static const char *other[] = {
        AP_DENIED AP_FORGED,
        AP_DENIED "]" AP_FORGED,
        AP_OTHER "AH01630: client denied by server configuration: /x, referer:" AP_FORGED,
        AP_OTHER "AH01618: user a" AP_FORGED " not found: /auth/x",
        AP_OTHER "AH02032: Hostname a]" AP_FORGED " and hostname b differ",
        // a copy of the whole prefix
        AP_DENIED AP_PREFIX "[client 192.0.2.10] ModSecurity: Warning. x [file \"evil\"] [id \"999999\"] "
        "[hostname \"h\"] [uri \"/\"] [unique_id \"u\"]",
        // something before the prefix
        "Oct 20 12:00:00 host httpd[1]: " AP_PREFIX "[client 192.0.2.10]" AP_FORGED,
        "2026-10-20T12:00:00.000000000Z " AP_PREFIX "[client 192.0.2.10]" AP_FORGED,
        " " AP_PREFIX "[client 192.0.2.10]" AP_FORGED,
        // the end of a group isn't certain
        AP_PREFIX "[a [b] c]" AP_FORGED,
        AP_PREFIX "[a [b]" AP_FORGED,
        // not the shapes of %F and %E
        AP_PREFIX "x.c(1) y:" AP_FORGED,
        AP_PREFIX "(13)a [b]:" AP_FORGED,
        AP_PREFIX "word:" AP_FORGED,
        AP_PREFIX " " AP_FORGED,
        // error_log() of PHP, r:err() of mod_lua, LogMessage of mod_log_debug,
        // the stderr of a script
        AP_MODULE("php:notice") AP_COPY,
        AP_MODULE("php7:warn") "[client 192.0.2.66] ModSecurity: x " AP_FIELDS,
        AP_MODULE("lua:error") "x.lua(2): " AP_COPY,
        AP_MODULE("log_debug:info") AP_COPY,
        AP_MODULE("cgi:error") AP_COPY,
        AP_MODULE("mpm_event:trace8") AP_COPY,
        // a copy of the group of ModSecurity after it, and before it
        AP_MODULE("php:notice") "[security2:error] " AP_COPY,
        AP_PREFIX "[php:notice] " AP_COPY,
        // another place in ErrorLogFormat
        AP_DATE "[pid 15:tid 15] [wsgi:error] [client 192.0.2.10:54321] " AP_COPY,
        "[php:notice] [pid 59513:tid 140736808871616] [client 192.0.2.10:54321] [client 192.0.2.10:54321] " AP_COPY,
        // short, without the name of ModSecurity after the date
        AP_DATE "[:error] [pid 7:tid 9] [client ::1:54321] ModSecurity: Warning. x. " AP_FIELDS,
        AP_DATE "[-:error] [pid 7] [client ::1:54321] ModSecurity: Warning. x. " AP_FIELDS,
        "[Tue Oct 20 12:00:00 2026] [error] [client ::1] ModSecurity: Warning. x. " AP_FIELDS,
        "[Tue Oct 20 12:00:00 2026] [error] [client ::1] [security2:error] ModSecurity: Warning. x. " AP_FIELDS,
        "[x] ModSecurity: Warning. x. " AP_FIELDS,
        "[Tue Oct 20 12:00:00 2026] [x] [security2:error] [client ::1] ModSecurity: Warning. x. " AP_FIELDS,
        "[Tue Oct 20 12:00:00 2026] [security22:error] [client ::1] ModSecurity: Warning. x. " AP_FIELDS,
        // the messages of mod_security2 at the start of the server
        AP_DATE "[security2:notice] [pid 25:tid 25] ModSecurity: APR compiled version=\"1.7.6\"; loaded version=\"1.7.6\"",
        AP_DATE "[security2:notice] [pid 25:tid 25] ModSecurity: StatusEngine call: \"2.9.17,Apache/2.4.71\"",
    };
    logdata l;

    for (size_t i = 0; i < sizeof(modsec) / sizeof(modsec[0]); i++) {
        parse(modsec[i], strlen(modsec[i]), LOG_TYPE_APACHE, &l);
        CHECK(l.entry_is_modsecline == 1, "apache marker %zu: not a ModSecurity line", i);
    }
    for (size_t i = 0; i < sizeof(other) / sizeof(other[0]); i++) {
        int rc = parse(other[i], strlen(other[i]), LOG_TYPE_APACHE, &l);
        CHECK(rc == 0 && l.entry_is_modsecline == 0 && l.entry_is_broken == 0 && l.log_rule_id[0] == '\0'
              && l.log_rule_file[0] == '\0', "other apache line %zu: modsecline %d broken %d id '%s'", i,
              l.entry_is_modsecline, l.entry_is_broken, l.log_rule_id);
        check_marker_warning(other[i], LOG_TYPE_APACHE, &l);
    }

    // a short line: the fields are read
    parse(AP_SHORT, strlen(AP_SHORT), LOG_TYPE_APACHE, &l);
    CHECK(strcmp(l.log_client, "::1:54321") == 0 && strcmp(l.log_rule_id, "942100") == 0
          && strcmp(l.log_date_iso, "2026-10-20 12:00:00") == 0 && l.entry_is_broken == 0,
          "short line: client '%s' id '%s' date '%s' broken %d", l.log_client, l.log_rule_id, l.log_date_iso,
          l.entry_is_broken);

    // the 90 byte minimum: only for a prefix without the name of ModSecurity
    static const char *names[] = { "security2:error", "security3:error", ":error", "error" };
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        for (int pos = 89; pos <= 91; pos++) {
            char line[512];
            int head = snprintf(line, sizeof(line), AP_DATE "[%s] [client ", names[i]);
            snprintf(line + head, sizeof(line) - head, "%.*s] ModSecurity: Warning. x. " AP_FIELDS, pos - head - 1,
                     "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx");
            CHECK(strstr(line, " ModSecurity:") - line == pos, "%s: marker not at %d", names[i], pos);
            parse(line, strlen(line), LOG_TYPE_APACHE, &l);
            CHECK(l.entry_is_modsecline == (i < 2 || pos >= 90), "%s, marker at %d: modsecline %d", names[i], pos,
                  l.entry_is_modsecline);
        }
    }
    // a short line that isn't a ModSecurity line: 1, as before
    const char *brief = "[x] [:error] ModSecurity: x";
    int brc = parse(brief, strlen(brief), LOG_TYPE_APACHE, &l);
    CHECK(brc == 1 && l.entry_is_modsecline == 0 && l.log_entry_raw_length == 0 && l.log_entry_errors_cnt == 0,
          "brief line: rc %d modsecline %d", brc, l.entry_is_modsecline);

    // every beginning of a line, without a '\0' after it
    const char *lines[] = { modsec[0], modsec[8], modsec[9], AP_SHORT,
                            "[x] [security2:error] [client ::1] ModSecurity: Warning. x " AP_FIELDS,
                            AP_DATE "[security2:error] [client [2001:db8::1]:54321] ModSecurity: Warning. x " AP_FIELDS,
                            AP_DATE "[:error] [pid 59513:tid 140736808871616] [client ::1:54321] ModSecurity: x "
                            AP_FIELDS };
    for (size_t i = 0; i < sizeof(lines) / sizeof(lines[0]); i++) {
        const char *line = lines[i];
        for (size_t n = 0; n <= strlen(line); n++) {
            char *part = malloc(n > 0 ? n : 1);
            memcpy(part, line, n);
            parse(part, n, LOG_TYPE_APACHE, &l);
            // parse() needs a byte after ' ModSecurity:'
            size_t need = (size_t)(strstr(line, "ModSecurity:") - line) + 12;
            // without the name of ModSecurity, at least 104 bytes
            int own = strstr(line, "[security") != NULL;
            CHECK(l.entry_is_modsecline == (n >= need && (own || n > 103)), "%zu bytes: modsecline %d", n,
                  l.entry_is_modsecline);
            free(part);
        }
    }
}

// the lines of the review of ' ModSecurity:' after the prefix: each one with
// its own end, and with a complete message
static void test_prefix_lines(void) {
#define ID_TAIL " Warning. ... [id \"942100\"] ..."
    static const struct {
        const char *prefix;     // until ' ModSecurity:'
        const char *tail;
        loglinetype type;
        int modsecline;
        const char *date;
        const char *client;
        const char *warning;    // NULL: none
    } lines[] = {
        // something before the prefix: not used, but reported
        { "Oct 20 12:00:00 web1 nginx: 2026/10/20 12:00:00 [error] 59513#59513: *1", ID_TAIL,
          LOG_TYPE_NGINX, 0, "", "", ERR_MARKER },
        { "2026-10-20T12:00:00.000000000Z 2026/10/20 12:00:00 [error] 59513#59513: *1", ID_TAIL,
          LOG_TYPE_NGINX, 0, "", "", ERR_MARKER },
        { "Oct 20 12:00:00 web1 apache2: [Tue Oct 20 12:00:00.000000 2026] [security2:error] "
          "[pid 59513:tid 140736808871616] [client 192.0.2.10:54321] [client 192.0.2.10]", ID_TAIL,
          LOG_TYPE_APACHE, 0, "", "", ERR_MARKER },
        // %{b}a
        { "[Tue Oct 20 12:00:00.000000 2026] [security2:error] [pid 59513:tid 140736808871616] "
          "[client [2001:db8::1]:54321]", ID_TAIL,
          LOG_TYPE_APACHE, 1, "2026-10-20 12:00:00", "[2001:db8::1]:54321", NULL },
        // %t without microseconds, and no date
        { "[Tue Oct 20 12:00:00 2026] [security2:error] [pid 7] [client ::1:54321] [client ::1]", " ...",
          LOG_TYPE_APACHE, 1, "2026-10-20 12:00:00", "::1:54321", NULL },
        { "[security2:error] [pid 427:tid 427] [client 192.0.2.10:37370] [client 192.0.2.10]", " ...",
          LOG_TYPE_APACHE, 1, "", "192.0.2.10:37370", ERR_DATE },
        // '[%m] [%l]' can't be recognised, only '[%m:%l]' (see README)
        { "[Tue Oct 20 12:00:00.000000 2026] [php] [notice] [pid 59513:tid 140736808871616] "
          "[client 192.0.2.10:54321] [client 192.0.2.66]", ID_TAIL,
          LOG_TYPE_APACHE, 1, "2026-10-20 12:00:00", "192.0.2.10:54321", NULL },
        { "[Tue Oct 20 12:00:00.000000 2026] [localhost] [error] [pid 59513:tid 140736808871616] "
          "[client 192.0.2.10:54321] [client 192.0.2.10]", ID_TAIL,
          LOG_TYPE_APACHE, 1, "2026-10-20 12:00:00", "192.0.2.10:54321", NULL },
        { "[Tue Oct 20 12:00:00.000000 2026] [php:notice] [pid 59513:tid 140736808871616] "
          "[client 192.0.2.10:54321] [client 192.0.2.66]", ID_TAIL,
          LOG_TYPE_APACHE, 0, "", "", ERR_MODULE },
        // the first [client], the one with the port, is before the 65th byte
        { "[Tue Oct 20 12:00:00.000000 2026] [security2:error] [client ::1:54321] [client ::1]", "",
          LOG_TYPE_APACHE, 1, "2026-10-20 12:00:00", "::1:54321", NULL },
        // [client] wins over [remote] (the address of the proxy), before or after
        // the 65th byte
        { "[Tue Oct 20 12:00:00.000000 2026] [security2:error] [remote ::2:80] [client ::1:54321]", "",
          LOG_TYPE_APACHE, 1, "2026-10-20 12:00:00", "::1:54321", NULL },
        { "[Tue Oct 20 12:00:00.000000 2026] [security2:error] [client ::1:54321] [remote ::2:80]", "",
          LOG_TYPE_APACHE, 1, "2026-10-20 12:00:00", "::1:54321", NULL },
        { "[Tue Oct 20 12:00:00.000000 2026] [security2:error] [pid 59513:tid 140736808871616] "
          "[remote 192.0.2.80:80] [client 192.0.2.10:54321] [client 192.0.2.10]", ID_TAIL,
          LOG_TYPE_APACHE, 1, "2026-10-20 12:00:00", "192.0.2.10:54321", NULL },
        { "[security2:error] [remote ::2:80] [client ::1]", "", LOG_TYPE_APACHE, 1, "", "::1", ERR_DATE },
        // the first [remote] if there is no [client]
        { "[Tue Oct 20 12:00:00.000000 2026] [security2:error] [remote ::1:54321] [remote ::1]", "",
          LOG_TYPE_APACHE, 1, "2026-10-20 12:00:00", "::1:54321", NULL },
        // a bracketed address before the name of ModSecurity, shorter than 90 bytes
        { "[[2001:db8::2]:443] [security2:error] [client [2001:db8::1]:54321]", "",
          LOG_TYPE_APACHE, 1, "", "[2001:db8::1]:54321", ERR_DATE },
        // the address is at the beginning of the line, before and after the 90th byte
        { "[client 192.0.2.10:54321] [security2:error] [pid 42]", "", LOG_TYPE_APACHE, 1, "", "192.0.2.10:54321", ERR_DATE },
        { "[remote 192.0.2.10:54321] [security2:error] [pid 42]", "", LOG_TYPE_APACHE, 1, "", "192.0.2.10:54321", ERR_DATE },
        { "[client 192.0.2.10:54321] [security2:error] [pid 59513:tid 140736808871616] [R:ayxYc795gwbVw7IsXYwuqAAAAJc]",
          ID_TAIL, LOG_TYPE_APACHE, 1, "", "192.0.2.10:54321", ERR_DATE },
        { "[remote 192.0.2.10:54321] [security2:error] [pid 59513:tid 140736808871616] [R:ayxYc795gwbVw7IsXYwuqAAAAJc]",
          ID_TAIL, LOG_TYPE_APACHE, 1, "", "192.0.2.10:54321", ERR_DATE },
        // without the name of ModSecurity it's searched from there
        { "[Tue Oct 20 12:00:00.000000 2026] [:error] [pid 59513] [client 192.0.2.10:54321] [client 192.0.2.10]", ID_TAIL,
          LOG_TYPE_APACHE, 1, "2026-10-20 12:00:00", "192.0.2.10", NULL },
    };
    logdata l;
    char line[1024];

    for (size_t i = 0; i < sizeof(lines) / sizeof(lines[0]); i++) {
        for (int full = 0; full < 2; full++) {
            const char *tail = !full ? lines[i].tail : lines[i].type == LOG_TYPE_NGINX
                               ? " Warning. Matched x " NGX_FIELDS REAL : " Warning. x. " AP_FIELDS;
            snprintf(line, sizeof(line), "%s ModSecurity:%s", lines[i].prefix, tail);
            int rc = parse(line, strlen(line), lines[i].type, &l);
            CHECK(rc == 0 && l.entry_is_modsecline == lines[i].modsecline, "line %zu/%d: rc %d modsecline %d", i, full,
                  rc, l.entry_is_modsecline);
            CHECK(strcmp(l.log_date_iso, lines[i].date) == 0 && (l.log_date_timestamp != 0) == (lines[i].date[0] != '\0'),
                  "line %zu/%d: date '%s' timestamp %f", i, full, l.log_date_iso, l.log_date_timestamp);
            CHECK(strcmp(l.log_client, lines[i].client) == 0, "line %zu/%d: client '%s'", i, full, l.log_client);
            CHECK(lines[i].warning == NULL ? !has_error(&l, ERR_MARKER) && !has_error(&l, ERR_MODULE) && !has_error(&l, ERR_DATE)
                  : has_error(&l, lines[i].warning), "line %zu/%d: warning", i, full);
            if (!lines[i].modsecline) {
                check_marker_warning(line, lines[i].type, &l);
            }
            if (full) {
                CHECK(l.entry_is_broken == 0 && l.log_entry_errors_cnt == (lines[i].warning != NULL), "line %zu: broken %d errors %d",
                      i, l.entry_is_broken, l.log_entry_errors_cnt);
                CHECK(strcmp(l.log_rule_id, lines[i].modsecline ? "942100" : "") == 0, "line %zu: id '%s'", i, l.log_rule_id);
            }
        }
    }

    // a len bigger than the line: the warning is there, and the line is broken
    // because of the len
    snprintf(line, sizeof(line), "%s ModSecurity:" ID_TAIL, lines[0].prefix);
    int rc = parse_checked(line, strlen(line), strlen(line) + 1, LOG_TYPE_NGINX, &l);
    CHECK(rc == 1 && l.entry_is_modsecline == 0 && l.entry_is_broken == 1 && l.log_entry_errors_cnt == 2
          && has_error(&l, ERR_MARKER), "parse_checked: rc %d broken %d errors %d", rc, l.entry_is_broken,
          l.log_entry_errors_cnt);
    // a line that never was a ModSecurity line: no warning
    snprintf(line, sizeof(line), "%s ModSecurity", lines[2].prefix);
    parse(line, strlen(line), LOG_TYPE_APACHE, &l);
    CHECK(l.entry_is_modsecline == 0 && l.log_entry_errors_cnt == 0, "no marker: errors %d", l.log_entry_errors_cnt);
}

// '[ADDR]' and '[ADDR]:PORT' in a group (%{b}a of ErrorLogFormat)
static void test_ipv6_group(void) {
    // the group, and the client; NULL: the line isn't a ModSecurity line
    static const char *groups[][2] = {
        { "[client [2001:db8::1]:54321]", "[2001:db8::1]:54321" },
        { "[client [2001:db8::1]:54321] [client 2001:db8::1]", "[2001:db8::1]:54321" },
        { "[client [2001:db8::1]:54321] [R:x] [client 2001:db8::1]", "[2001:db8::1]:54321" },
        { "[remote [2001:db8::1]:0]", "[2001:db8::1]:0" },
        { "[client [::1]]", "[::1]" },
        { "[client [::]:1]", "[::]:1" },
        { "[client [64:ff9b::192.0.2.1]:1]", "[64:ff9b::192.0.2.1]:1" },
        { "[client [2001:DB8:1111:2222:3333:4444:5555:6666]:54321]", "[2001:DB8:1111:2222:3333:4444:5555:6666]:54321" },
        // the longest address
        { "[client [0000:0000:0000:0000:0000:ffff:192.168.100.100]]", "[0000:0000:0000:0000:0000:ffff:192.168.100.100]" },
        { "[[2001:db8::2]:443] [client [2001:db8::1]:54321]", "[2001:db8::1]:54321" },
        // a link-local address has the name of the interface; the longest one
        // is 49 bytes with the port
        { "[client [fe80::1%eth0]:54321]", "[fe80::1%eth0]:54321" },
        { "[client [fe80::1%br-a_1.10]:54321]", "[fe80::1%br-a_1.10]:54321" },
        { "[client [fe80::1111:2222:3333:444%abcdefghijklmno]:54321]", "[fe80::1111:2222:3333:444%abcdefghijklmno]:54321" },
        { "[client [fe80::1111:2222:3333:4444%abcdefghijklmno]:54321]", "[fe80::1111:2222:3333:4444%abcdefghijklmno]:54321" },
        { "[client []:1]", NULL },
        { "[client []]", NULL },
        { "[client [::1]", NULL },
        { "[client [::1]:1", NULL },
        { "[client [", NULL },
        { "[client [::1", NULL },
        { "[client [[::1]]:1]", NULL },
        { "[client [[::1]:1]]", NULL },
        { "[client [::1]:1 [::2]:1]", NULL },
        { "[client [::1][::2]]", NULL },
        { "[client [::1]:]", NULL },
        { "[client [::1]:a]", NULL },
        { "[client [::1]:1a]", NULL },
        { "[client [::1]1]", NULL },
        { "[client [::1]:1 x]", NULL },
        { "[client [::1]:1]]", NULL },
        // not an IPv6 address
        { "[client [192.0.2.1]:1]", NULL },
        { "[client [abc]:1]", NULL },
        { "[client [::g]:1]", NULL },
        { "[client [::1 ]:1]", NULL },
        { "[client [::1%]:1]", NULL },
        { "[client [%eth0]:1]", NULL },
        { "[client [::1%a b]:1]", NULL },
        { "[client [::1%a%b]:1]", NULL },
        { "[client [::1%[]:1]", NULL },
        { "[client [12:34:56]]", NULL },
        { "[client [12:34:56]:1]", NULL },
        { "[foo [12:34:56]] [client ::1]", NULL },
        { "[client [1:2:3:4:5:6:7]]", NULL },
        { "[client [1:2:3:4:5:6:7:8:9]]", NULL },
        { "[client [1::2::3]]", NULL },
        { "[client [:::]]", NULL },
        { "[client [2001:db8::12345]]", NULL },
        { "[client [::192.0.2]]", NULL },
        { "[client [12:34:56%eth0]:1]", NULL },
        { "[client [0000:0000:0000:0000:0000:ffff:192.000.002.0001]:1]", NULL },
    };
    logdata l;
    char line[1024];

    for (size_t i = 0; i < sizeof(groups) / sizeof(groups[0]); i++) {
        const char *client = groups[i][1];
        snprintf(line, sizeof(line), AP_DATE "[security2:error] [pid 59513:tid 140736808871616] %s ModSecurity: Warning. x. "
                 AP_FIELDS, groups[i][0]);
        parse(line, strlen(line), LOG_TYPE_APACHE, &l);
        CHECK(l.entry_is_modsecline == (client != NULL), "%s: modsecline %d", groups[i][0], l.entry_is_modsecline);
        if (client != NULL) {
            CHECK(strcmp(l.log_client, client) == 0 && l.log_entry_errors_cnt == 0 && strcmp(l.log_rule_id, "942100") == 0,
                  "%s: client '%s' errors %d id '%s'", groups[i][0], l.log_client, l.log_entry_errors_cnt, l.log_rule_id);
        }
        else {
            check_marker_warning(line, LOG_TYPE_APACHE, &l);
            CHECK(has_error(&l, ERR_MARKER), "%s: no warning", groups[i][0]);
        }
    }

    // one byte more than the buffer of the client: it's cut, and reported
    parse(AP_DATE "[security2:error] [client [fe80:1::1111:2222:3333:444%abcdefghijklmno]:54321] ModSecurity: Warning. x. " AP_FIELDS,
          strlen(AP_DATE "[security2:error] [client [fe80:1::1111:2222:3333:444%abcdefghijklmno]:54321] ModSecurity: Warning. x. "
                 AP_FIELDS), LOG_TYPE_APACHE, &l);
    CHECK(strcmp(l.log_client, "[fe80:1::1111:2222:3333:444%abcdefghijklmno]:5432") == 0 && l.entry_is_broken == 1
          && has_error(&l, "[client] field is truncated!"), "too long client: '%s'", l.log_client);
}

// an Apache line with this date
static void parse_date_line(const char *date, logdata *l) {
    char line[1024];
    snprintf(line, sizeof(line), "[%s] [security2:error] [client ::1:54321] ModSecurity: Warning. x. " AP_FIELDS, date);
    parse(line, strlen(line), LOG_TYPE_APACHE, l);
    CHECK(l->entry_is_modsecline == 1 && l->entry_is_broken == 0 && strcmp(l->log_rule_id, "942100") == 0
          && strcmp(l->log_client, "::1:54321") == 0, "[%s]: broken %d id '%s' client '%s'", date, l->entry_is_broken,
          l->log_rule_id, l->log_client);
}

static void check_no_date(const char *date) {
    logdata l;
    parse_date_line(date, &l);
    CHECK(l.log_date_iso[0] == '\0' && l.log_date_timestamp == 0 && l.log_entry_errors_cnt == 1 && has_error(&l, ERR_DATE),
          "[%s]: date '%s' timestamp %f errors %d", date, l.log_date_iso, l.log_date_timestamp, l.log_entry_errors_cnt);
}

// the timestamp is the same time in the zone of the process as date_iso
static void check_date(const char *date, const char *iso, double fraction) {
    logdata l;
    char back[32];
    parse_date_line(date, &l);
    time_t t = (time_t)l.log_date_timestamp;
    strftime(back, sizeof(back), "%Y-%m-%d %H:%M:%S", localtime(&t));
    CHECK(strcmp(l.log_date_iso, iso) == 0 && strcmp(back, iso) == 0 && l.log_entry_errors_cnt == 0,
          "[%s]: date '%s' timestamp %f (%s) errors %d", date, l.log_date_iso, l.log_date_timestamp, back,
          l.log_entry_errors_cnt);
    CHECK(l.log_date_timestamp - (double)t > fraction - 0.000001 && l.log_date_timestamp - (double)t < fraction + 0.000001,
          "[%s]: timestamp %f", date, l.log_date_timestamp);
}

// the date of an Apache line: %t with or without microseconds, anything else is
// reported
static void test_apache_date(void) {
    static const struct {
        const char *date;
        const char *iso;
        double fraction;
    } good[] = {
        { "Tue Oct 20 12:00:00.000000 2026", "2026-10-20 12:00:00", 0 },
        { "Tue Oct 20 12:00:00 2026", "2026-10-20 12:00:00", 0 },
        { "Tue Oct 20 23:59:59.999999 2026", "2026-10-20 23:59:59", 0.999999 },
        { "Thu Sep 22 14:51:12.636955 2022", "2022-09-22 14:51:12", 0.636955 },
        // %{uz}t and %{z}t: the offset isn't used
        { "Tue Oct 20 12:00:00.250000 2026 +0200", "2026-10-20 12:00:00", 0.25 },
        { "Tue Oct 20 12:00:00 2026 -0930", "2026-10-20 12:00:00", 0 },
        // a blank instead of the first digit of the day
        { "Fri Oct  2 12:00:00.500000 2026", "2026-10-02 12:00:00", 0.5 },
        { "Fri Oct  2 12:00:00 2026", "2026-10-02 12:00:00", 0 },
        { "Fri Oct 02 12:00:00 2026", "2026-10-02 12:00:00", 0 },
        { "Sat Jan 31 00:00:00 2026", "2026-01-31 00:00:00", 0 }, { "Sat Feb 28 00:00:00 2026", "2026-02-28 00:00:00", 0 },
        { "Thu Feb 29 00:00:00 2024", "2024-02-29 00:00:00", 0 }, { "Tue Feb 29 00:00:00 2000", "2000-02-29 00:00:00", 0 },
        { "Tue Mar 31 00:00:00 2026", "2026-03-31 00:00:00", 0 }, { "Thu Apr 30 00:00:00 2026", "2026-04-30 00:00:00", 0 },
        { "Sun May 31 00:00:00 2026", "2026-05-31 00:00:00", 0 }, { "Tue Jun 30 00:00:00 2026", "2026-06-30 00:00:00", 0 },
        { "Fri Jul 31 00:00:00 2026", "2026-07-31 00:00:00", 0 }, { "Mon Aug 31 00:00:00 2026", "2026-08-31 00:00:00", 0 },
        { "Wed Sep 30 00:00:00 2026", "2026-09-30 00:00:00", 0 }, { "Sat Oct 31 00:00:00 2026", "2026-10-31 00:00:00", 0 },
        { "Mon Nov 30 00:00:00 2026", "2026-11-30 00:00:00", 0 }, { "Thu Dec 31 23:59:59 2026", "2026-12-31 23:59:59", 0 },
    };
    static const char *bad[] = {
        "", "x", "2026-10-20 12:00:00.000000", "2026-10-20 12:00:00", "Tue Oct 20 12:00:00.000 2026",
        "Tue Oct 20 12:00:00.0000000 2026", "Tue Oct 20 12:00:00. 2026", "Tue Oct 20 12:00:00", "Tue Oct 20 12:00:00  2026",
        "Tue Oct 20 12:00:00 20261", "Tue Oct 20 12:00:00 2026x", "Tue Oct 20 12:00:00.000000 20261",
        "Tue Oct 20 12:00:00.000000 2026x", " Tue Oct 20 12:00:00 2026", "Tuesday Oct 2 1:0:0 2026",
        // only a complete offset can be after the year
        "Tue Oct 20 12:00:00 2026 garbage", "Tue Oct 20 12:00:00.000000 2026 garbage", "Tue Oct 20 12:00:00 2026 ",
        "Tue Oct 20 12:00:00 2026 0200", "Tue Oct 20 12:00:00 2026 +020", "Tue Oct 20 12:00:00 2026 +02000",
        "Tue Oct 20 12:00:00 2026 +0200 ", "Tue Oct 20 12:00:00 2026 +02:00", "Tue Oct 20 12:00:00 2026  +0200",
        "Tue Oct 20 12:00:00 2026+0200", "Tue Oct 20 12:00:00 2026 CEST",
        // impossible dates
        "Tue Xyz 20 12:00:00 2026", "Xyz Oct 20 12:00:00 2026", "Tue Oct 32 12:00:00 2026", "Tue Oct 00 12:00:00 2026",
        "Tue Oct  0 12:00:00 2026", "Tue Oct    12:00:00 2026", "Tue Oct 2  12:00:00 2026", "Mon Feb 30 12:00:00.000000 2026",
        "Sun Feb 29 12:00:00 2026", "Mon Feb 29 12:00:00 2100", "Fri Apr 31 12:00:00 2026", "Wed Jun 31 12:00:00 2026",
        "Thu Sep 31 12:00:00 2026", "Tue Nov 31 12:00:00 2026", "Tue anF 20 12:00:00 2026", "Tue Oct 20 24:00:00.000000 2026",
        "Tue Oct 20 12:60:00.000000 2026", "Tue Oct 20 12:00:61 2026", "Tue Oct 20  2:00:00 2026",
    };
    char date[64];

    for (size_t i = 0; i < sizeof(good) / sizeof(good[0]); i++) {
        check_date(good[i].date, good[i].iso, good[i].fraction);
    }
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        check_no_date(bad[i]);
    }
    // every beginning of a good one
    for (size_t i = 0; i < 6; i++) {
        for (size_t n = 0; n < strlen(good[i].date); n++) {
            snprintf(date, sizeof(date), "%.*s", (int)n, good[i].date);
            if (n != strlen("Tue Oct 20 12:00:00 2026") + (good[i].date[19] == '.' ? 7 : 0)) {
                check_no_date(date);
            }
        }
    }
}

// the names of Apache are English, and its decimal point is a '.' in every locale
static void test_apache_date_locale(void) {
    static const char *names[] = { "hu_HU.UTF-8", "hu_HU.utf8", "hu_HU", "de_DE.UTF-8", "de_DE.utf8", "de_DE", "fr_FR.UTF-8",
                                   "fr_FR.utf8", "fr_FR" };
    int found = 0;

    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        if (setlocale(LC_ALL, names[i]) != NULL) {
            found = 1;
            check_date("Tue Oct 20 12:00:00.636955 2026", "2026-10-20 12:00:00", 0.636955);
            check_date("Sun May 31 12:00:00 2026", "2026-05-31 12:00:00", 0);
            check_no_date("Tue Okt 20 12:00:00 2026");
        }
    }
    setlocale(LC_ALL, "C");
    if (!found) {
        printf("SKIP: the date in another locale, there is no hu_HU, de_DE or fr_FR locale\n");
    }
}

static void test_apache_date_zone(void) {
    logdata l;
    const char *old = getenv("TZ");
    char saved[256];

    snprintf(saved, sizeof(saved), "%s", old != NULL ? old : "");
    // Central European Time as a rule, so the test doesn't need the zone files
    setenv("TZ", "CET-1CEST,M3.5.0,M10.5.0/3", 1);
    tzset();
    check_date("Tue Jan 20 12:00:00.500000 2026", "2026-01-20 12:00:00", 0.5);
    check_date("Mon Jul 20 12:00:00.500000 2026", "2026-07-20 12:00:00", 0.5);
    parse_date_line("Tue Jan 20 12:00:00 2026", &l);
    CHECK(l.log_date_timestamp == 1768906800, "winter: %f", l.log_date_timestamp);
    // the offset isn't used
    parse_date_line("Mon Jul 20 12:00:00 2026 -0500", &l);
    CHECK(l.log_date_timestamp == 1784541600, "summer: %f", l.log_date_timestamp);
    // there is no 02:30 on this day, the timestamp is 01:30 or 03:30
    parse_date_line("Sun Mar 29 02:30:00 2026", &l);
    CHECK(strcmp(l.log_date_iso, "2026-03-29 02:30:00") == 0 && l.log_entry_errors_cnt == 0
          && (l.log_date_timestamp == 1774744200 || l.log_date_timestamp == 1774747800), "DST gap: date '%s' timestamp %f",
          l.log_date_iso, l.log_date_timestamp);
    // this zone has no leap seconds, the timestamp would be the next second
    check_no_date("Tue Oct 20 12:00:60 2026");
    check_no_date("Sat Dec 31 23:59:60.000000 2016");
    // -1 is a time, not an error of mktime()
    setenv("TZ", "UTC0", 1);
    tzset();
    parse_date_line("Wed Dec 31 23:59:59 1969", &l);
    CHECK(strcmp(l.log_date_iso, "1969-12-31 23:59:59") == 0 && l.log_date_timestamp == -1 && l.log_entry_errors_cnt == 0,
          "epoch -1: date '%s' timestamp %f errors %d", l.log_date_iso, l.log_date_timestamp, l.log_entry_errors_cnt);
    // mktime() can fail (eg. on macOS for this year)
    parse_date_line("Sat Jan 01 00:00:00 0000", &l);
    CHECK(l.log_date_timestamp != -1 && (l.log_date_timestamp != 0) == (l.log_date_iso[0] != '\0'),
          "year 0: date '%s' timestamp %f", l.log_date_iso, l.log_date_timestamp);
    if (old != NULL) {
        setenv("TZ", saved, 1);
    }
    else {
        unsetenv("TZ");
    }
    tzset();
}

int main(void) {
    test_apache_marker();
    test_prefix_lines();
    test_ipv6_group();
    test_apache_date();
    test_apache_date_locale();
    test_apache_date_zone();
    test_nginx_marker();
    test_fake_fields_in_context();
    test_fake_context_special();
    size_t n = sizeof(cases) / sizeof(cases[0]);
    for (size_t i = 0; i < n; i++) {
        const server_case *c = &cases[i];
        char *line = build_line(c);
        loglinetype type = c->raw != NULL ? c->type : LOG_TYPE_NGINX;
        if (c->cut_len > 0) {
            CHECK(strlen(line) == c->cut_len, "%s: line length %zu", c->name, strlen(line));
        }
        else if (c->raw == NULL) {
            CHECK(strlen(line) < NGX_MAX_LINE, "%s: line length %zu", c->name, strlen(line));
        }
        if (c->not_in_line != NULL) {
            CHECK(strstr(line, c->not_in_line) == NULL, "%s: line contains '%s'", c->name, c->not_in_line);
        }

        logdata l;
        memset(&l, '\0', sizeof(l));
        parse(line, strlen(line), type, &l);

        CHECK(l.log_server != NULL && strcmp(l.log_server, c->server) == 0, "%s: log_server '%s'", c->name, l.log_server);
        CHECK(l.log_server == NULL || strstr(l.log_server, "evil") == NULL, "%s: log_server is the fake", c->name);
        CHECK(l.log_client == NULL || strcmp(l.log_client, "192.0.2.66") != 0, "%s: log_client is the fake", c->name);
        // a line cut by nginx has one more error, and it's broken
        int cut = (type == LOG_TYPE_NGINX && strlen(line) >= NGX_MAX_LINE);
        CHECK(l.log_entry_errors_cnt == (c->error != NULL ? 1 : 0) + cut, "%s: errors_cnt %d", c->name, l.log_entry_errors_cnt);
        CHECK(!cut || (l.entry_is_broken == 1 && has_error(&l, "The line was cut by Nginx, the fields can be missing or fakes!")),
              "%s: cut line, broken=%d", c->name, l.entry_is_broken);
        if (c->error != NULL) {
            CHECK(has_error(&l, c->error), "%s: missing error '%s'", c->name, c->error);
            // the rest of the line is still parsed
            CHECK(l.log_rule_id != NULL && strcmp(l.log_rule_id, "942100") == 0, "%s: log_rule_id", c->name);
            CHECK(l.log_uri != NULL && l.log_uri[0] != '\0', "%s: log_uri", c->name);
        }
        if (c->hostname_exp != NULL) {
            CHECK(strcmp(l.log_hostname, c->hostname_exp) == 0, "%s: log_hostname '%s'", c->name, l.log_hostname);
        }
        if (c->client_exp != NULL) {
            CHECK(strcmp(l.log_client, c->client_exp) == 0, "%s: log_client '%s'", c->name, l.log_client);
        }
        if (c->modsecline >= 0) {
            CHECK(l.entry_is_modsecline == c->modsecline, "%s: entry_is_modsecline %d", c->name, l.entry_is_modsecline);
        }
        if (c->broken >= 0) {
            CHECK(l.entry_is_broken == c->broken, "%s: entry_is_broken %d", c->name, l.entry_is_broken);
        }
        free(line);
    }
    printf("test_log_server: %zu cases\n", n);
    return test_result("test_log_server");
}
