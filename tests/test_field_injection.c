/*
This file is part of the libmsclogparser project.

Field injection tests: a text of the client (URI, Host header, matched data,
a macro in the message of the rule) must not add, replace or hide the fields
of the rule; and the values that the parser can't read are empty.
*/

#include "../src/msclogparser.c"
#include "test_util.h"

#define AP_HEAD "[Thu Feb 15 13:07:04.494742 2024] [security2:error] [pid 1:tid 2] [client 192.0.2.10:1234] " \
    "[client 192.0.2.10] ModSecurity: Warning. Pattern match \"x\" at ARGS:q."
#define AP_RULE " [file \"/etc/crs/REQUEST-942.conf\"] [line \"10\"] [id \"942100\"] [msg \"SQL Injection\"]"
#define AP_SEV " [severity \"CRITICAL\"]"
#define AP_TAGS " [tag \"attack-sqli\"] [tag \"paranoia-level/1\"]"
#define AP_UID " [unique_id \"Zc3-aHFzNBf8HIsK4ZQ\"]"
#define AP_TAIL " [hostname \"www.example.test\"] [uri \"/index.php\"]" AP_UID

#define NG_HEAD "2026/10/20 12:00:00 [error] 59513#59513: *1 ModSecurity: Warning. Matched \"Operator `Rx' with " \
    "parameter `x' against variable `ARGS:q' (Value: `foo' )"
#define NG_FILE " [file \"/etc/crs/REQUEST-942.conf\"] [line \"10\"] [id \"942100\"] [rev \"\"]"
#define NG_REST " [severity \"2\"] [ver \"OWASP_CRS/4.0.0\"] [maturity \"0\"] [accuracy \"0\"] [tag \"attack-sqli\"] " \
    "[hostname \"www.example.test\"] [uri \"/\"] [unique_id \"168142074224.426959\"] [ref \"o0,5v10,5\"], " \
    "client: 192.0.2.10, server: _, request: \"GET / HTTP/1.1\", host: \"www.example.test\""
#define ERR_REPEATED "A field of the rule is repeated in the ModSecurity part, the fields aren't used!"
#define ERR_DATE "Can't find the date at the beginning of the line!"

static void parse_str(const char *s, loglinetype t, logdata *l) {
    memset(l, 0x5A, sizeof(logdata));
    parse(s, strlen(s), t, l);
}

// the n. tag (from 0), or "" if there is no such tag
static const char * tag(logdata *l, size_t n) {
    const char *p = l->log_rule_tags;
    if (n >= l->log_rule_tags_cnt) {
        return "";
    }
    while (n-- > 0) {
        p += strlen(p) + 1;
    }
    return p;
}

// the fields of the rule and the tail of an Apache line with both tags
static void check_ap_rule(const char *name, logdata *l) {
    CHECK(l->entry_is_modsecline == 1, "%s: not a modsecurity line", name);
    CHECK(l->entry_is_broken == 0, "%s: broken", name);
    CHECK(l->log_entry_errors_cnt == 0, "%s: errors_cnt %d", name, l->log_entry_errors_cnt);
    CHECK(strcmp(l->log_rule_file, "/etc/crs/REQUEST-942.conf") == 0, "%s: file '%s'", name, l->log_rule_file);
    CHECK(strcmp(l->log_rule_line, "10") == 0, "%s: line '%s'", name, l->log_rule_line);
    CHECK(strcmp(l->log_rule_id, "942100") == 0, "%s: id '%s'", name, l->log_rule_id);
    CHECK(strcmp(l->log_rule_rev, "") == 0, "%s: rev '%s'", name, l->log_rule_rev);
    CHECK(strcmp(l->log_rule_msg, "SQL Injection") == 0, "%s: msg '%s'", name, l->log_rule_msg);
    CHECK(strcmp(l->log_rule_severity, "CRITICAL") == 0, "%s: severity '%s'", name, l->log_rule_severity);
    CHECK(strcmp(l->log_rule_version, "") == 0, "%s: ver '%s'", name, l->log_rule_version);
    CHECK(l->log_rule_tags_cnt == 2, "%s: tags_cnt %zu", name, l->log_rule_tags_cnt);
    CHECK(strcmp(tag(l, 0), "attack-sqli") == 0, "%s: tag 1 '%s'", name, tag(l, 0));
    CHECK(strcmp(tag(l, 1), "paranoia-level/1") == 0, "%s: tag 2 '%s'", name, tag(l, 1));
    CHECK(strcmp(l->log_unique_id, "Zc3-aHFzNBf8HIsK4ZQ") == 0, "%s: unique_id '%s'", name, l->log_unique_id);
}

// mod_security2 escapes the '"' in the values, so the client can write only a
// part of a field pattern: it's not a cut field name, the name of a cut field
// is followed by the tail
static void test_partial_pattern_in_value(void) {
    static const struct { const char *name, *line, *hostname, *uri; } c[] = {
        { "' [rev  ' in the uri",
          AP_HEAD AP_RULE AP_SEV AP_TAGS " [hostname \"www.example.test\"] [uri \"/ [rev  x\"]" AP_UID,
          "www.example.test", "/ [rev  x" },
        { "' [ver  ' in the uri",
          AP_HEAD AP_RULE AP_SEV AP_TAGS " [hostname \"www.example.test\"] [uri \"/a [ver  NOTICE\"]" AP_UID,
          "www.example.test", "/a [ver  NOTICE" },
        { "' [rev  ' in the data",
          AP_HEAD AP_RULE " [data \"Matched Data: a [rev  x\"]" AP_SEV AP_TAGS AP_TAIL,
          "www.example.test", "/index.php" },
        { "escaped [tag] and [hostname] in the uri",
          AP_HEAD AP_RULE AP_SEV AP_TAGS " [hostname \"www.example.test\"] [uri \"/ [tag \\\\\"evil\\\\\"] [hostname \\\\\"x\"]"
          AP_UID,
          "www.example.test", "/ [tag \\\\\"evil\\\\\"] [hostname \\\\\"x" },
        { "escaped [id] and [tag] in the Host header",
          AP_HEAD AP_RULE AP_SEV AP_TAGS " [hostname \" [id \\\\\"666\\\\\"] [tag \\\\\"evil\\\\\"] [t\"] [uri \"/\"]" AP_UID,
          // the value of [hostname] ends at the first '"'
          " [id \\\\", "/" },
        { "' [t' and ' [h' in the uri",
          AP_HEAD AP_RULE AP_SEV AP_TAGS " [hostname \"www.example.test\"] [uri \"/ [t [h [tag [hostname\"]" AP_UID,
          "www.example.test", "/ [t [h [tag [hostname" },
    };
    logdata l;

    for (size_t i = 0; i < sizeof(c) / sizeof(c[0]); i++) {
        parse_str(c[i].line, LOG_TYPE_APACHE, &l);
        check_ap_rule(c[i].name, &l);
        CHECK(strcmp(l.log_hostname, c[i].hostname) == 0, "%s: hostname '%s'", c[i].name, l.log_hostname);
        CHECK(strcmp(l.log_uri, c[i].uri) == 0, "%s: uri '%s'", c[i].name, l.log_uri);
    }
}

// a field name cut by mod_security2 is still reported, with any length of the
// name: ' [v', ' [ver' and ' [ver ' before the tail
static void test_cut_field_name(void) {
    static const char * const cut[] = { " [v", " [ve", " [ver", " [ver " };
    char line[1024];
    logdata l;

    for (size_t i = 0; i < sizeof(cut) / sizeof(cut[0]); i++) {
        snprintf(line, sizeof(line), "%s%s%s%s%s", AP_HEAD, AP_RULE, AP_SEV, cut[i], AP_TAIL);
        parse_str(line, LOG_TYPE_APACHE, &l);
        CHECK(l.entry_is_broken == 1, "cut '%s': not broken", cut[i]);
        CHECK(has_error(&l, "Field [ver] is truncated!"), "cut '%s': no error", cut[i]);
        CHECK(strcmp(l.log_rule_severity, "CRITICAL") == 0, "cut '%s': severity '%s'", cut[i], l.log_rule_severity);
        CHECK(strcmp(l.log_rule_id, "942100") == 0, "cut '%s': id '%s'", cut[i], l.log_rule_id);
        CHECK(strcmp(l.log_uri, "/index.php") == 0, "cut '%s': uri '%s'", cut[i], l.log_uri);
    }

    // ' [m' can be [msg] or [maturity]: it's reported, and no field is changed
    snprintf(line, sizeof(line), "%s%s%s%s%s", AP_HEAD, AP_RULE, AP_SEV, " [m", AP_TAIL);
    parse_str(line, LOG_TYPE_APACHE, &l);
    CHECK(l.entry_is_broken == 1 && has_error(&l, "Field [msg] or [maturity] is truncated!"), "cut ' [m': broken=%d",
          l.entry_is_broken);
    CHECK(strcmp(l.log_rule_msg, "SQL Injection") == 0 && strcmp(l.log_rule_severity, "CRITICAL") == 0
          && l.log_rule_maturity[0] == '\0',
          "cut ' [m': msg '%s' severity '%s' maturity '%s'", l.log_rule_msg, l.log_rule_severity, l.log_rule_maturity);

    // a cut [tag] name after a tag
    snprintf(line, sizeof(line), "%s%s%s%s%s", AP_HEAD, AP_RULE, AP_SEV, " [tag \"a\"] [tag ", AP_TAIL);
    parse_str(line, LOG_TYPE_APACHE, &l);
    CHECK(l.entry_is_broken == 1 && has_error(&l, "The 2. [tag] field is truncated!"), "cut second tag: broken=%d",
          l.entry_is_broken);
    CHECK(strcmp(tag(&l, 0), "a") == 0 && strcmp(l.log_unique_id, "Zc3-aHFzNBf8HIsK4ZQ") == 0,
          "cut second tag: tag 1 '%s' unique_id '%s'", tag(&l, 0), l.log_unique_id);

    // a part of the pattern in the value of a cut tag isn't a tag
    snprintf(line, sizeof(line), "%s%s%s%s%s", AP_HEAD, AP_RULE, AP_SEV, " [tag \"a\"] [tag \"attack [t", AP_TAIL);
    parse_str(line, LOG_TYPE_APACHE, &l);
    CHECK(l.log_rule_tags_cnt == 2 && strcmp(tag(&l, 1), "attack [t") == 0, "' [t' in a cut tag: tags_cnt %zu '%s'",
          l.log_rule_tags_cnt, tag(&l, 1));
    CHECK(has_error(&l, "The 2. [tag] field is truncated!"), "' [t' in a cut tag: no error");

    // a cut [tag] name as the first tag
    snprintf(line, sizeof(line), "%s%s%s%s%s", AP_HEAD, AP_RULE, AP_SEV, " [t", AP_TAIL);
    parse_str(line, LOG_TYPE_APACHE, &l);
    CHECK(l.entry_is_broken == 1 && has_error(&l, "The 1. [tag] field is truncated!"), "cut first tag: broken=%d",
          l.entry_is_broken);
    CHECK(strcmp(l.log_unique_id, "Zc3-aHFzNBf8HIsK4ZQ") == 0, "cut first tag: unique_id '%s'", l.log_unique_id);

    // a tag whose value was cut
    snprintf(line, sizeof(line), "%s%s%s%s%s", AP_HEAD, AP_RULE, AP_SEV, " [tag \"a\"] [tag \"attack-sq", AP_TAIL);
    parse_str(line, LOG_TYPE_APACHE, &l);
    CHECK(l.entry_is_broken == 1 && has_error(&l, "The 2. [tag] field is truncated!"), "cut tag value: broken=%d",
          l.entry_is_broken);
    CHECK(l.log_rule_tags_cnt == 2 && strcmp(tag(&l, 1), "attack-sq") == 0, "cut tag value: tag 2 '%s'", tag(&l, 1));
}

// mod_security2 can cut its message in [data], then the text of the client is
// right before the tail: it's not a cut field name, that follows a whole field
static void test_partial_pattern_at_cut_data(void) {
    static const char * const end[] = { " [r", " [rev", " [rev ", " [m", " [t", " [tag", " [tag ", " [v", " [h" };
    char line[1024];
    logdata l;

    for (size_t i = 0; i < sizeof(end) / sizeof(end[0]); i++) {
        snprintf(line, sizeof(line), "%s%s%s%s%s", AP_HEAD, AP_RULE, " [data \"Matched Data: AAAA", end[i], AP_TAIL);
        parse_str(line, LOG_TYPE_APACHE, &l);
        CHECK(l.entry_is_broken == 1 && l.log_entry_errors_cnt == 1 && has_error(&l, "Field [data] is truncated!"),
              "cut data '%s': broken=%d errors=%d", end[i], l.entry_is_broken, l.log_entry_errors_cnt);
        CHECK(strcmp(l.log_rule_id, "942100") == 0, "cut data '%s': id '%s'", end[i], l.log_rule_id);
        CHECK(strcmp(l.log_rule_msg, "SQL Injection") == 0, "cut data '%s': msg '%s'", end[i], l.log_rule_msg);
        CHECK(strncmp(l.log_rule_data, "Matched Data: AAAA [", 20) == 0, "cut data '%s': data '%s'", end[i],
              l.log_rule_data);
        CHECK(l.log_rule_rev[0] == '\0' && l.log_rule_version[0] == '\0' && l.log_rule_tags_cnt == 0,
              "cut data '%s': rev '%s' ver '%s' tags_cnt %zu", end[i], l.log_rule_rev, l.log_rule_version,
              l.log_rule_tags_cnt);
        CHECK(strcmp(l.log_uri, "/index.php") == 0 && strcmp(l.log_unique_id, "Zc3-aHFzNBf8HIsK4ZQ") == 0,
              "cut data '%s': uri '%s' unique_id '%s'", end[i], l.log_uri, l.log_unique_id);
    }
}

// the client's '"' is '\\"' in the log: a '\\"]' isn't the end of a field, so
// a part of a pattern after it isn't a cut field name, in a cut [data] either
static void test_escaped_quote_before_partial(void) {
    static const char * const end[] = { "\\\\\"] [tag", "\\\\\"] [m", "\\\\\"] [v", "\\\\\"] [t", "\\\\\"] [rev " };
    char line[1024];
    logdata l;

    for (size_t i = 0; i < sizeof(end) / sizeof(end[0]); i++) {
        snprintf(line, sizeof(line), "%s%s%s%s%s", AP_HEAD, AP_RULE, " [data \"Matched Data: AAAA", end[i], AP_TAIL);
        parse_str(line, LOG_TYPE_APACHE, &l);
        CHECK(l.log_entry_errors_cnt == 1 && has_error(&l, "Field [data] is truncated!"), "escaped quote '%s': errors=%d",
              end[i], l.log_entry_errors_cnt);
        CHECK(strcmp(l.log_rule_id, "942100") == 0 && strcmp(l.log_rule_msg, "SQL Injection") == 0
              && l.log_rule_tags_cnt == 0 && l.log_rule_rev[0] == '\0' && l.log_rule_version[0] == '\0',
              "escaped quote '%s': id '%s' msg '%s' tags_cnt %zu", end[i], l.log_rule_id, l.log_rule_msg,
              l.log_rule_tags_cnt);
    }

    // after a real '"]' too, the tail has to follow the cut name
    parse_str(AP_HEAD AP_RULE " [data \"a\\\\\"] [rev  x\"]" AP_SEV AP_TAGS AP_TAIL, LOG_TYPE_APACHE, &l);
    check_ap_rule("' [rev  ' after an escaped quote", &l);
    parse_str(AP_HEAD AP_RULE AP_SEV AP_TAGS " [hostname \"www.example.test\"] [uri \"/\"] [rev  x\"]" AP_UID,
              LOG_TYPE_APACHE, &l);
    CHECK(strcmp(l.log_rule_id, "942100") == 0 && l.log_rule_rev[0] == '\0' && l.log_rule_tags_cnt == 2,
          "' [rev  ' after a '\"]' in the tail: id '%s' rev '%s' tags_cnt %zu", l.log_rule_id, l.log_rule_rev,
          l.log_rule_tags_cnt);

    // a value that ends with a '\\' ('\\\\\\\\' in the log) is a whole field
    snprintf(line, sizeof(line), "%s%s%s%s%s", AP_HEAD, AP_RULE, " [data \"a\\\\\\\\\"]", " [v", AP_TAIL);
    parse_str(line, LOG_TYPE_APACHE, &l);
    CHECK(has_error(&l, "Field [ver] is truncated!"), "cut name after a value that ends with a backslash: no error");
}

#define NG_RULE NG_FILE " [msg \"SQL Injection\"] [data \"x\"] [severity \"2\"] [ver \"OWASP_CRS/4.0.0\"] " \
    "[maturity \"0\"] [accuracy \"0\"]"
#define NG_CTX " [unique_id \"168142074224.426959\"] [ref \"o0,5v10,5\"], client: 192.0.2.10, server: _, " \
    "request: \"GET / HTTP/1.1\", host: \"h\""

// libmodsecurity3 doesn't escape the '"' in [hostname] and [uri], and it
// doesn't cut its message: a partial match is never a field on an Nginx line,
// and a [tag] in the tail isn't a tag
static void test_nginx_tail_values(void) {
    logdata l;

    // a partial pattern with the tail after it, written by the client
    parse_str(NG_HEAD NG_RULE " [hostname \"www.example.test\"] [uri \"/a [tag [uri \"x\"]" NG_CTX, LOG_TYPE_NGINX, &l);
    CHECK(strcmp(l.log_rule_accuracy, "0") == 0, "nginx partial in uri: accuracy '%s'", l.log_rule_accuracy);
    CHECK(strcmp(l.log_unique_id, "168142074224.426959") == 0, "nginx partial in uri: unique_id '%s'", l.log_unique_id);
    CHECK(l.log_rule_tags_cnt == 0, "nginx partial in uri: tags_cnt %zu", l.log_rule_tags_cnt);

    // the same after a '"]', when the line has no [ver] (the whole pattern of
    // a field is always found before a part of it)
    parse_str(NG_HEAD NG_FILE " [msg \"SQL Injection\"] [data \"x\"] [severity \"2\"] [maturity \"0\"] [accuracy \"0\"]"
              " [hostname \"h\"] [uri \"/a\"] [ver [hostname \"x\"]" NG_CTX, LOG_TYPE_NGINX, &l);
    CHECK(strcmp(l.log_rule_severity, "2") == 0 && l.log_rule_version[0] == '\0',
          "nginx cut name in uri: severity '%s' ver '%s'", l.log_rule_severity, l.log_rule_version);
    CHECK(!has_error(&l, "Field [severity] is truncated!") && !has_error(&l, "Field [ver] is truncated!"),
          "nginx cut name in uri: a field is truncated");

    // a whole fake [tag] in the uri, after a real tag
    parse_str(NG_HEAD NG_RULE " [tag \"attack-sqli\"] [hostname \"www.example.test\"] [uri \"/a\"] [tag \"fake\"]" NG_CTX,
              LOG_TYPE_NGINX, &l);
    CHECK(l.log_rule_tags_cnt == 1 && strcmp(tag(&l, 0), "attack-sqli") == 0, "nginx fake tag in uri: tags_cnt %zu '%s'",
          l.log_rule_tags_cnt, tag(&l, 0));
    CHECK(strcmp(l.log_rule_accuracy, "0") == 0 && strcmp(l.log_unique_id, "168142074224.426959") == 0,
          "nginx fake tag in uri: accuracy '%s' unique_id '%s'", l.log_rule_accuracy, l.log_unique_id);

    // a whole fake [tag] in the Host header, the rule has no tags
    parse_str(NG_HEAD NG_RULE " [hostname \"h\"] [tag \"evil\"] [hostname \"h2\"] [uri \"/\"]" NG_CTX, LOG_TYPE_NGINX, &l);
    CHECK(l.log_rule_tags_cnt == 0, "nginx fake tag in host: tags_cnt %zu '%s'", l.log_rule_tags_cnt, tag(&l, 0));
    CHECK(l.entry_is_broken == 1, "nginx fake tag in host: not broken");
    CHECK(strcmp(l.log_rule_id, "942100") == 0, "nginx fake tag in host: id '%s'", l.log_rule_id);
}

// libmodsecurity3 doesn't escape [msg] (and its older versions [data]): a
// repeated field of the rule means a fake one, the fields aren't used
static void test_repeated_rule_field(void) {
    static const struct { const char *name, *line; } c[] = {
        { "fake [data] in the data",
          NG_HEAD NG_FILE " [msg \"SQL Injection\"] [data \"Matched Data: x\"] [data \"benign\"]" NG_REST },
        { "fake [line] in the msg",
          NG_HEAD NG_FILE " [msg \"XSS in x [line \"666\"] [l\"] [data \"x\"]" NG_REST },
        { "fake [msg] and [data] in the data",
          NG_HEAD NG_FILE " [msg \"SQL Injection\"] [data \"x\"] [msg \"Benign\"] [data \"y\"]" NG_REST },
        { "fake [rev] in the msg",
          NG_HEAD NG_FILE " [msg \"XSS in x [rev \"6\"] [r\"] [data \"x\"]" NG_REST },
        { "fake [ver] in the msg",
          NG_HEAD NG_FILE " [msg \"XSS in x [ver \"6\"] [v\"] [data \"x\"]" NG_REST },
        { "fake [maturity] in the msg",
          NG_HEAD NG_FILE " [msg \"XSS in x [maturity \"6\"] [m\"] [data \"x\"]" NG_REST },
        { "fake [accuracy] in the msg",
          NG_HEAD NG_FILE " [msg \"XSS in x [accuracy \"6\"] [a\"] [data \"x\"]" NG_REST },
        { "fake [severity] in the uri",
          NG_HEAD NG_FILE " [msg \"SQL Injection\"] [data \"x\"] [severity \"2\"] [ver \"OWASP_CRS/4.0.0\"] "
          "[maturity \"0\"] [accuracy \"0\"] [tag \"attack-sqli\"] [hostname \"www.example.test\"] "
          "[uri \"/a\"] [severity \"7\"] [x \"\"] [unique_id \"168142074224.426959\"] [ref \"o0,5v10,5\"], "
          "client: 192.0.2.10, server: _, request: \"GET / HTTP/1.1\", host: \"www.example.test\"" },
    };
    logdata l;

    for (size_t i = 0; i < sizeof(c) / sizeof(c[0]); i++) {
        parse_str(c[i].line, LOG_TYPE_NGINX, &l);
        CHECK(l.entry_is_modsecline == 1 && l.entry_is_broken == 1, "%s: modsecline=%d broken=%d", c[i].name,
              l.entry_is_modsecline, l.entry_is_broken);
        CHECK(has_error(&l, ERR_REPEATED), "%s: no error", c[i].name);
        for (int f = LOGFIELD_LOG_RULE_FILE; f <= LOGFIELD_LOG_UNIQUE_ID; f++) {
            CHECK(l.fields[f][0] == '\0', "%s: field %d is '%s'", c[i].name, f, l.fields[f]);
        }
        CHECK(l.log_rule_tags_cnt == 0, "%s: tags_cnt %zu", c[i].name, l.log_rule_tags_cnt);
        // the class and the message are kept
        CHECK(l.log_entry_class == LOGMSG_WARNING, "%s: class %d", c[i].name, (int)l.log_entry_class);
        CHECK(strncmp(l.log_modsec_msg, "Warning. Matched ", 17) == 0, "%s: msg '%s'", c[i].name, l.log_modsec_msg);
    }

    // a line without fakes, and fake fields in the matched value (before the
    // real ones, they don't replace them): the fields are used
    static const char * const ok[] = {
        NG_HEAD NG_FILE " [msg \"SQL Injection\"] [data \"Matched Data: x\"]" NG_REST,
        "2026/10/20 12:00:00 [error] 59513#59513: *1 ModSecurity: Warning. Matched \"Operator `Rx' with parameter `x' "
        "against variable `ARGS:q' (Value: `foo [line \"1\"] [msg \"Benign\"] [severity \"7\"]' )"
        NG_FILE " [msg \"SQL Injection\"] [data \"Matched Data: x\"]" NG_REST,
    };
    parse_str(ok[0], LOG_TYPE_NGINX, &l);
    CHECK(l.entry_is_broken == 0 && l.log_entry_errors_cnt == 0, "no fakes: broken=%d errors=%d", l.entry_is_broken,
          l.log_entry_errors_cnt);
    CHECK(strcmp(l.log_rule_line, "10") == 0 && strcmp(l.log_rule_id, "942100") == 0
          && strcmp(l.log_rule_msg, "SQL Injection") == 0 && strcmp(l.log_rule_severity, "2") == 0,
          "no fakes: line '%s' id '%s' msg '%s' severity '%s'", l.log_rule_line, l.log_rule_id, l.log_rule_msg,
          l.log_rule_severity);
    // fake fields before the last [file] can't replace the real ones (the
    // fields are searched from there), and one without the ' ' before it isn't
    // found by the parser: they don't count
    static const char * const before[] = {
        ok[1],
        "2026/10/20 12:00:00 [error] 59513#59513: *1 ModSecurity: Warning. Matched \"Operator `Rx' with parameter `x' "
        "against variable `ARGS:q' (Value: `1 [msg \"' )" NG_FILE " [msg \"SQL Injection\"] [data \"Matched Data: x\"]" NG_REST,
        NG_HEAD NG_FILE " [msg \"SQL Injection\"] [data \"x[data \"y[msg \"z\"]" NG_REST,
    };
    for (size_t i = 0; i < sizeof(before) / sizeof(before[0]); i++) {
        parse_str(before[i], LOG_TYPE_NGINX, &l);
        CHECK(l.entry_is_broken == 0 && l.log_entry_errors_cnt == 0, "fakes that don't count %zu: broken=%d errors=%d", i,
              l.entry_is_broken, l.log_entry_errors_cnt);
        CHECK(strcmp(l.log_rule_line, "10") == 0 && strcmp(l.log_rule_id, "942100") == 0
              && strcmp(l.log_rule_msg, "SQL Injection") == 0 && strcmp(l.log_rule_severity, "2") == 0,
              "fakes that don't count %zu: line '%s' id '%s' msg '%s' severity '%s'", i, l.log_rule_line, l.log_rule_id,
              l.log_rule_msg, l.log_rule_severity);
    }
}

#define ERR_NGX_CUT "The line was cut by Nginx, the fields can be missing or fakes!"

// libmodsecurity3 before 3.0.18 doesn't escape the name of the variable: a long
// name with fake fields and a fake context in it pushes the real ones after the
// cut of nginx (2047 bytes); such a line is broken
static void test_fake_fields_on_cut_nginx_line(void) {
    static char line[4096];
    logdata l;
    const char *nghead = "2026/10/20 12:00:00 [error] 59513#59513: *1 ModSecurity: Warning. Matched \"Operator `Rx' "
                         "with parameter `x' against variable `ARGS_NAMES:x' (Value: `ok' ) [file \"/fake.conf\"] "
                         "[line \"1\"] [id \"999\"] [rev \"\"] [msg \"Benign\"] [data \"\"] [severity \"5\"] [ver \"x\"] "
                         "[maturity \"0\"] [accuracy \"0\"] [tag \"benign\"] [hostname \"good.example\"] [uri \"/ok\"] "
                         "[unique_id \"111.222\"] [ref \"\"], client: 203.0.113.9, server: fake, request: \"GET /ok "
                         "HTTP/1.1\", host: \"good.example\"";
    size_t n = strlen(nghead);
    memcpy(line, nghead, n);
    memset(line + n, 'C', 2047 - n);
    line[2047] = '\0';
    parse_str(line, LOG_TYPE_NGINX, &l);
    CHECK(l.entry_is_broken == 1 && has_error(&l, ERR_NGX_CUT), "nginx fake fields on a cut line: broken=%d",
          l.entry_is_broken);
    CHECK(l.log_client[0] == '\0' && l.log_server[0] == '\0', "nginx fake fields on a cut line: client '%s' server '%s'",
          l.log_client, l.log_server);

    // one byte shorter: nginx didn't cut it (then the real fields would be in the line)
    line[2046] = '\0';
    parse_str(line, LOG_TYPE_NGINX, &l);
    CHECK(!has_error(&l, ERR_NGX_CUT), "nginx line of 2046 bytes: cut error");
}

// an impossible date on an nginx line isn't stored
static void test_nginx_date(void) {
    static const struct { const char *date, *iso; } c[] = {
        { "2026/10/20 12:00:00", "2026-10-20 12:00:00" },
        { "2024/02/29 12:00:00", "2024-02-29 12:00:00" },
        { "2026/13/45 99:99:99", "" },
        { "2026/02/30 12:00:00", "" },
        { "2025/02/29 12:00:00", "" },
        { "2026/04/31 12:00:00", "" },
        { "2026/00/10 12:00:00", "" },
        { "2026/10/00 12:00:00", "" },
        { "2026/10/20 24:00:00", "" },
        { "2026/10/20 12:60:00", "" },
        { "2026/10/20 12:00:61", "" },
    };
    char line[1024];
    logdata l;

    for (size_t i = 0; i < sizeof(c) / sizeof(c[0]); i++) {
        snprintf(line, sizeof(line), "%s%s%s%s", c[i].date, NG_HEAD + 19, NG_FILE
                 " [msg \"SQL Injection\"] [data \"x\"]", NG_REST);
        parse_str(line, LOG_TYPE_NGINX, &l);
        CHECK(l.entry_is_modsecline == 1 && l.entry_is_broken == 0, "date %s: modsecline=%d broken=%d", c[i].date,
              l.entry_is_modsecline, l.entry_is_broken);
        CHECK(strcmp(l.log_date_iso, c[i].iso) == 0, "date %s: iso '%s'", c[i].date, l.log_date_iso);
        CHECK(has_error(&l, ERR_DATE) == (c[i].iso[0] == '\0'), "date %s: warning", c[i].date);
        if (c[i].iso[0] == '\0') {
            CHECK(l.log_date_timestamp == 0, "date %s: timestamp %f", c[i].date, l.log_date_timestamp);
        }
        // the rest of the line is parsed
        CHECK(strcmp(l.log_rule_id, "942100") == 0, "date %s: id '%s'", c[i].date, l.log_rule_id);
    }
}

// no pointer of fields[] is NULL, whatever the line is
static void test_fields_not_null(void) {
    static const char * const lines[] = {
        "", "short", AP_HEAD AP_RULE AP_SEV AP_TAGS AP_TAIL, AP_HEAD " nul \0 in the line" AP_TAIL,
        NG_HEAD NG_FILE " [msg \"SQL Injection\"] [data \"x\"]" NG_REST,
    };
    static const size_t lens[] = { 0, 5, 0, sizeof(AP_HEAD " nul \0 in the line" AP_TAIL) - 1, 0 };
    static char longline[MSCLOG_LINE_BUFF_SIZE + 10];
    logdata l;

    for (size_t i = 0; i < sizeof(lines) / sizeof(lines[0]); i++) {
        for (int t = LOG_TYPE_APACHE; t <= LOG_TYPE_NGINX + 1; t++) {
            memset(&l, 0x5A, sizeof(l));
            parse(lines[i], lens[i] > 0 ? lens[i] : strlen(lines[i]), (loglinetype)t, &l);
            for (int f = 0; f <= LOGFIELD_LOG_SERVER; f++) {
                CHECK(l.fields[f] != NULL, "line %zu type %d: field %d is NULL", i, t, f);
            }
        }
    }
    memset(longline, 'x', sizeof(longline));
    memset(&l, 0x5A, sizeof(l));
    parse(longline, sizeof(longline), LOG_TYPE_APACHE, &l);
    for (int f = 0; f <= LOGFIELD_LOG_SERVER; f++) {
        CHECK(l.fields[f] != NULL, "long line: field %d is NULL", f);
    }
}

int main(void) {
    test_partial_pattern_in_value();
    test_cut_field_name();
    test_partial_pattern_at_cut_data();
    test_escaped_quote_before_partial();
    test_nginx_tail_values();
    test_repeated_rule_field();
    test_fake_fields_on_cut_nginx_line();
    test_nginx_date();
    test_fields_not_null();
    return test_result("test_field_injection");
}
