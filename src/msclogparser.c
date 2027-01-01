/*
This file is part of the libmsclogparser project.

Copyright (c) 2023-2026 Digitalwave

Authors: Ervin Hegedüs <airween@digitalwave.hu>

This program is free software; you can redistribute it and/or modify
it under the terms of the GNU Affero General Public License version 3
as published by the Free Software Foundation with the addition of the
following permission added to Section 15 as permitted in Section 7(a):
FOR ANY PART OF THE COVERED WORK IN WHICH THE COPYRIGHT IS OWNED BY
DIGITALWAVE. DIGITALWAVE DISCLAIMS THE WARRANTY OF NON INFRINGEMENT
OF THIRD PARTY RIGHTS

This program is distributed in the hope that it will be useful, but
WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY
or FITNESS FOR A PARTICULAR PURPOSE.

See the GNU Affero General Public License for more details.

You should have received a copy of the GNU Affero General Public License
along with this program; if not, see http://www.gnu.org/licenses or write to
the Free Software Foundation, Inc., 51 Franklin Street, Fifth Floor,
Boston, MA, 02110-1301 USA, or download the license from the following URL:
https://www.gnu.org/licenses/agpl-3.0.html

The interactive user interfaces in modified source and object code versions
of this program must display Appropriate Legal Notices, as required under
Section 5 of the GNU Affero General Public License.

In accordance with Section 7(b) of the GNU Affero General Public License, a
covered work must show that the log processing was by libmsclogparser.

You can be released from the requirements of the license by purchasing
a commercial license. Buying such a license is mandatory as soon as you
develop commercial activities involving the library without
disclosing the source code of your own applications.

These activities include: offering paid services to customers as an ASP,
parsing logs on the fly in a web application, shipping libmsclogparser
with a closed source product.

For more information, please contact Digitalwave at this address:

modsecurity@digitalwave.hu
*/

#include <stddef.h>
#include <string.h>
#include <stdlib.h>

#define __USE_XOPEN
#define _GNU_SOURCE
#include <time.h>
#include <sys/socket.h>
#include <arpa/inet.h>

#include "msclogparser.h"

#include <stdio.h>

/* Internal stack buffer sizes, not part of the ABI: they can be overridden
 * at compile time, e.g. -DMSCLOG_TBUFF_SIZE=65536 */
#ifndef MSCLOG_TBUFF_SIZE
#define MSCLOG_TBUFF_SIZE 4096
#endif
#ifndef MSCLOG_TLEN_SIZE
#define MSCLOG_TLEN_SIZE 2048
#endif

typedef enum match_type {
    MATCH_FIRST = 1,
    MATCH_LAST
} match_type;

typedef enum ap_log_msg_type {
    AP_LOG_REGULAR = 1,
    AP_LOG_REQUEST,
    AP_LOG_RULE
} ap_log_msg_type;

// padding after the error message, so the positions that follow it are
// aligned for size_t (the pool itself is suitably aligned)
static size_t mscl_errpad(size_t offset) {
    return (sizeof(size_t) - offset % sizeof(size_t)) % sizeof(size_t);
}

void read_msclog_err(msclogpool *pool, msclogerr *err) {
    err->errmsg = pool->currptr;
    pool->currptr += strlen(err->errmsg) + 1;
    pool->currptr += mscl_errpad(pool->currptr - pool->pool);

    err->startpos = (size_t *)pool->currptr;
    pool->currptr += sizeof(size_t);

    err->endpos = (size_t *)pool->currptr;
    pool->currptr += sizeof(size_t);

    return;
}

// fields point to this if the data pool is full (never NULL, callers use strlen())
static char mscl_emptystr[1] = "";

static void set_error(logdata *l, const char *errmsg, size_t pos0, size_t pos1);
static void set_warning(logdata *l, const char *errmsg, size_t pos0, size_t pos1);

// the length of the UTF-8 character starting with c
static size_t utf8_char_len(unsigned char c) {
    return (c >= 0xF0) ? 4 : (c >= 0xE0) ? 3 : (c >= 0xC0) ? 2 : 1;
}

// a limit stopped copying str at len, next is the first byte it left out: if that
// continues a multibyte UTF-8 character, the length without the part of the character
static size_t utf8_cut_len(const char *str, size_t len, char next) {
    if (((unsigned char)next & 0xC0) != 0x80) {
        return len;
    }
    size_t i = len;

    // step back over the continuation bytes, to the first byte of the last character
    while (i > 0 && len - i < 3 && ((unsigned char)str[i-1] & 0xC0) == 0x80) { i--; }
    if (i == 0) {
        return len;
    }
    return (len - i + 1 < utf8_char_len((unsigned char)str[i-1])) ? i - 1 : len;
}

// a fixed offset can land inside a character at the start of a value: the number
// of bytes at str+pos that still belong to a character started before pos
static size_t utf8_cut_start(const char *str, size_t pos) {
    size_t back = 1, skip = 0;

    if (pos == 0) {
        return 0;
    }
    while (back < pos && back < 4 && ((unsigned char)str[pos-back] & 0xC0) == 0x80) { back++; }
    size_t need = utf8_char_len((unsigned char)str[pos-back]);
    while (back + skip < need && ((unsigned char)str[pos+skip] & 0xC0) == 0x80) { skip++; }

    return skip;
}

static char * mscl_stradd(logdata *l, const char *src, size_t srclen) {
    // the pool is full, nothing to store
    if (l->datapool.offset >= MSCLOGPOOL_SIZE) {
        return mscl_emptystr;
    }
    // truncate the string if the pool would overflow
    size_t avail = MSCLOGPOOL_SIZE - l->datapool.offset;
    if (srclen >= avail) {
        srclen = avail - 1;
        set_error(l, "Data pool is full, value is truncated!", 0, l->log_entry_raw_length);
        srclen = utf8_cut_len(src, srclen, src[srclen]);
    }
    char * ptr = l->datapool.currptr;
    memcpy(l->datapool.currptr, src, srclen);
    l->datapool.offset += srclen + 1;
    l->datapool.pool[l->datapool.offset-1] = '\0';
    l->datapool.currptr = l->datapool.pool + l->datapool.offset;

    return ptr;
}

// store a slice of the message taken at a fixed offset: the offset can fall inside
// a character at either end of the slice, don't keep the part of it
static char * mscl_stradd_slice(logdata *l, const char *msg, size_t pos, size_t len) {
    size_t skip = utf8_cut_start(msg, pos);

    if (skip > len) { skip = len; }
    pos += skip;
    len -= skip;

    return mscl_stradd(l, msg + pos, utf8_cut_len(msg + pos, len, msg[pos + len]));
}

static void set_error(logdata *l, const char *errmsg, size_t pos0, size_t pos1) {
    l->entry_is_broken = 1;
    size_t len = strlen(errmsg);
    // room for the message, its NUL, the alignment padding before the positions
    // (read_msclog_err), and the two positions
    size_t needed = len + 1 + (sizeof(size_t) - 1) + sizeof(size_t) * 2;

    /* Bounds check: skip if error pool would overflow */
    if (l->lineerrpool.offset + needed > MSCLOGPOOL_SIZE) {
        return;
    }

    strcpy(l->lineerrpool.currptr, errmsg);
    l->lineerrpool.offset += len+1;
    l->lineerrpool.offset += mscl_errpad(l->lineerrpool.offset);
    l->lineerrpool.currptr = l->lineerrpool.pool + l->lineerrpool.offset;

    memcpy(l->lineerrpool.currptr, &pos0, sizeof(size_t));
    l->lineerrpool.offset += sizeof(size_t);
    l->lineerrpool.currptr = l->lineerrpool.pool + l->lineerrpool.offset;

    memcpy(l->lineerrpool.currptr, &pos1, sizeof(size_t));
    l->lineerrpool.offset += sizeof(size_t);
    l->lineerrpool.currptr = l->lineerrpool.pool + l->lineerrpool.offset;

    l->log_entry_errors_cnt++;

    return;
}

static void copy_str_from_line(logdata *l, const char *line, char **dest, size_t pos, size_t end, size_t maxlen, size_t (*errpos)[2], int * is_broken) {

    size_t t = 0;
    size_t tpos = pos;

    // try to find the end of the field name
    while(pos < end && line[pos] != ' ') { pos++; }
    // now we are here:
    // ' [file "/usr/..."'
    //        ^- here
    if (line[pos] == ' ') pos++;    // step over the space, if it
    if (line[pos] == '"') pos++;    // step over the ", if it

    // the pool is full, the field can't be stored
    if (l->datapool.offset >= MSCLOGPOOL_SIZE) {
        (*dest) = mscl_emptystr;
        *is_broken = 1; (*errpos)[0] = tpos; (*errpos)[1] = tpos;
        return;
    }
    // leave place for the terminating '\0' in the pool
    if (maxlen > MSCLOGPOOL_SIZE - l->datapool.offset - 1) {
        maxlen = MSCLOGPOOL_SIZE - l->datapool.offset - 1;
    }

    // copy the characters till we reach the end
    while(pos < end && t < maxlen) {
        l->datapool.currptr[t++] = line[pos++];
    }
    l->datapool.currptr[t] = '\0';
    // t is the length of the copied string, t-1 is the last char
    // remove trailing ' ', ']' and '"' if exists
    while (t > 0 && l->datapool.currptr[t-1] == ' ') t--;
    if (t > 0 && l->datapool.currptr[t-1] == ']') { t--; } else { *is_broken = 1; (*errpos)[0] = tpos; (*errpos)[1] = tpos+t-1; }
    if (t > 0 && l->datapool.currptr[t-1] == '"') { t--; } else { *is_broken = 1; (*errpos)[0] = tpos; (*errpos)[1] = tpos+t-1; }
    // the limit cut the value: don't keep a part of a character. This is after the
    // closing delimiter checks, a value left ending in '"' or ']' stays truncated
    if (pos < end) { t = utf8_cut_len(l->datapool.currptr, t, line[pos]); }
    l->datapool.currptr[t] = '\0';

    (*dest) = l->datapool.currptr;
    l->datapool.offset += t+1;
    l->datapool.currptr = l->datapool.pool + l->datapool.offset;

    return;
}

// 1 if line starts with the layout, where '0' stands for any digit, '_' for a
// digit or a blank, and 'a' for any letter; it doesn't read after the '\0' of
// line
static int has_layout(const char *line, const char *layout) {
    for (; *layout != '\0'; line++, layout++) {
        if (*layout == '_' && *line == ' ') {
            continue;
        }
        if (*layout == '0' || *layout == '_' ? (*line < '0' || *line > '9')
            : *layout == 'a' ? !((*line >= 'a' && *line <= 'z') || (*line >= 'A' && *line <= 'Z'))
            : *line != *layout) {
            return 0;
        }
    }
    return 1;
}

// the value of the n digits at s, a blank is 0
static int digits_value(const char *s, size_t n) {
    int value = 0;
    for (size_t i = 0; i < n; i++) {
        value = value * 10 + (s[i] == ' ' ? 0 : s[i] - '0');
    }
    return value;
}

// the index of the name of 3 letters at s in names, or -1
static int name_index(const char *s, const char *names) {
    for (int i = 0; names[i*3] != '\0'; i++) {
        if (memcmp(s, names + i*3, 3) == 0) {
            return i;
        }
    }
    return -1;
}

static const char mdays[] = { 31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };

static int parse_date_apache(const char * line, logdata *l) {

    // check if the date and time field boundaries are right: with microseconds
    // (the default of Apache), or without them (%t of ErrorLogFormat)
    // [Thu Sep 22 14:51:12.636955 2022]
    // [Thu Sep 22 14:51:12 2022]
    // 0         0         0         0 2
    size_t yearpos = has_layout(line, "[aaa aaa _0 00:00:00.000000 0000") ? 28
                     : has_layout(line, "[aaa aaa _0 00:00:00 0000") ? 21 : 0;
    // the offset of the time zone can be after the year (%{z}t, %{uz}t), it
    // isn't used
    const char *end = line + yearpos + 4;
    int ok = yearpos > 0 && (*end == ']' || has_layout(end, " +0000]") || has_layout(end, " -0000]"));
    struct tm tm, norm;
    time_t epoch = (time_t)-1;

    memset(&tm, 0, sizeof(struct tm));
    tm.tm_isdst = -1;
    if (ok) {
        int year = digits_value(line + yearpos, 4);
        tm.tm_year = year - 1900;
        tm.tm_mon = name_index(line + 5, "JanFebMarAprMayJunJulAugSepOctNovDec");
        tm.tm_mday = digits_value(line + 9, 2);
        tm.tm_hour = digits_value(line + 12, 2);
        tm.tm_min = digits_value(line + 15, 2);
        tm.tm_sec = digits_value(line + 18, 2);
        ok = name_index(line + 1, "SunMonTueWedThuFriSat") >= 0 && tm.tm_mon >= 0
             && tm.tm_mday >= 1 && tm.tm_mday <= mdays[tm.tm_mon]
             && (tm.tm_mon != 1 || tm.tm_mday < 29 || (year % 4 == 0 && year % 100 != 0) || year % 400 == 0)
             && tm.tm_hour <= 23 && tm.tm_min <= 59 && tm.tm_sec <= 60;
    }
    if (ok) {
        // mktime() normalizes its argument: a second 60 stays only if the time
        // zone has leap seconds, otherwise the timestamp is the next second. -1
        // is a time too (1969-12-31 23:59:59 UTC), tm_wday is set only on success
        norm = tm;
        norm.tm_wday = -1;
        epoch = mktime(&norm);
        ok = norm.tm_wday >= 0 && (tm.tm_sec < 60 || norm.tm_sec == 60);
    }
    // no date (eg. 'ErrorLog syslog'), another format, or an impossible date: a
    // wrong one would look like a real one
    if (!ok) {
        set_warning(l, "Can't find the date at the beginning of the line!", 0, l->log_entry_raw_length);
        return 1;
    }

    char date[80] = {0};
    snprintf(date, sizeof(date), "%04d-%02d-%02d %02d:%02d:%02d", tm.tm_year+1900, tm.tm_mon+1, tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec);
    l->log_date_iso = mscl_stradd(l, date, 19);
    l->log_date_timestamp = epoch;
    if (yearpos == 28) {
        l->log_date_timestamp += (float)(digits_value(line + 21, 6) / 1e6);
    }

    return 0;
}

static int parse_date_nginx(const char * line, logdata *l) {

    // 2022/12/20 17:04:13
    // 0         0       8
    struct tm tm;

    char datetime[20] = {0};

    strncpy(datetime, line+0, 19);

    memset(&tm, 0, sizeof(struct tm));
    tm.tm_isdst = -1;
    // strptime() stops at the first value that is out of range, and leaves the
    // rest of tm unset; it doesn't check the day against the month
    const char *end = strptime(datetime, "%Y/%m/%d %H:%M:%S", &tm);
    int year = tm.tm_year + 1900;
    int ok = end != NULL && *end == '\0' && year >= 0 && year <= 9999
             && tm.tm_mon >= 0 && tm.tm_mon <= 11 && tm.tm_mday >= 1 && tm.tm_mday <= mdays[tm.tm_mon]
             && (tm.tm_mon != 1 || tm.tm_mday < 29 || (year % 4 == 0 && year % 100 != 0) || year % 400 == 0)
             && tm.tm_sec <= 60;
    time_t epoch = (time_t)-1;
    if (ok) {
        // like in parse_date_apache(): -1 is a time too, tm_wday is set only
        // on success
        struct tm norm = tm;
        norm.tm_wday = -1;
        epoch = mktime(&norm);
        ok = norm.tm_wday >= 0 && (tm.tm_sec < 60 || norm.tm_sec == 60);
    }
    // an impossible date: a wrong one would look like a real one
    if (!ok) {
        set_warning(l, "Can't find the date at the beginning of the line!", 0, l->log_entry_raw_length);
        return 1;
    }

    char date[80] = {0};
    snprintf(date, sizeof(date), "%04d-%02d-%02d %02d:%02d:%02d", tm.tm_year+1900, tm.tm_mon+1, tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec);
    l->log_date_iso = mscl_stradd(l, date, 19);
    l->log_date_timestamp = epoch;

    return 0;
}

static int find_pattern(char * line, size_t offset, size_t maxlen, const char *pattern, size_t minlen, size_t (*matches)[2], match_type mtype) {
    int      matchcnt      = 0;

    // get length of pattern, initialize minpatt
    size_t   pattlen = strlen(pattern);
    char     minpatt[minlen+1];

    memcpy(minpatt, pattern, minlen);
    minpatt[minlen] = '\0';

    // find first occurrence of pattern or subpattern (if minlen LT pattlen)
    // if we do not find it, return to caller
    const char *p = strstr(line+offset, pattern);
    // once the whole pattern isn't found, it can't be found from a later offset
    // either: without this flag a long run of partial matches costs O(n^2)
    int pattgone = (p == NULL);
    if (p == NULL) {
        if (minlen < pattlen) {
            p = strstr(line+offset, minpatt);
            if (p == NULL) {
                return matchcnt;
            }
        }
        else {
            return matchcnt;
        }
    }
    // found the pattern or subpattern, set the new offset
    offset = offset+(p - (line+offset));
    matchcnt++;
    (*matches)[0] = offset;
    (*matches)[1] = pattlen;

    // in other cases: minlen < pattlen
    //   OR
    // mtype == MATCH_LAST
    // other case: minlen == pattlen AND mtype == MATCH_FIRST

    // first, find the last pattern if minlen == pattlen
    if (minlen == pattlen) {
        // if pattlen == minlen and we need the first match, return
        if (mtype == MATCH_FIRST) {
            return matchcnt;
        }
        else {
            do {
                p = strstr(line+offset+pattlen, minpatt);
                if (p != NULL) {
                    matchcnt++;
                    offset = offset+(p - (line+offset));
                    (*matches)[0] = offset;
                    (*matches)[1] = pattlen;
                }
            } while (p != NULL);
            return matchcnt;
        }
    }
    else {
        size_t   bestmatchlen  = 0;
        size_t   matchlen      = 0;
        do {
            if (pattern[matchlen] != '\0' && line[offset] == pattern[matchlen]) {
                matchlen++;
                offset++;
            }
            else {
                if (matchlen > bestmatchlen) {
                    bestmatchlen = matchlen;
                }
                // found the best matched pattern
                if (matchlen >= minlen && matchlen >= bestmatchlen) {
                    (*matches)[0] = offset-matchlen;
                    (*matches)[1] = matchlen;
                    matchcnt++;
                    if (mtype == MATCH_FIRST) {
                        return matchcnt;
                    }
                }
                // not found but was some partial matches
                if (matchlen > 0) {
                    offset--;
                }
                matchlen = 0;
                if (bestmatchlen < minlen-1) {
                    bestmatchlen = 0;
                }
                // find new offset
                p = pattgone ? NULL : strstr(line+offset, pattern);
                if (p == NULL) {
                    pattgone = 1;
                    p = strstr(line+offset, minpatt);
                    if (p == NULL && minlen < pattlen) {
                        offset = maxlen;
                    }
                    else {
                        offset = offset+(p - (line+offset));
                    }
                }
                else {
                    offset = offset+(p - (line+offset));
                }
            }
        } while (offset < maxlen && line[offset] != '\0');

        // special case if the pattern at the end of the line
        if (matchlen >= minlen && matchlen >= bestmatchlen) {
            (*matches)[0] = offset-matchlen;
            (*matches)[1] = matchlen;
            matchcnt++;
        }
    }

    return matchcnt;
}

static void parse_ap_warning_message(logdata *l) {

    // parse one of these structures:

    // 1.
    // REASON '.'
    // eg: 'detected XSS using libinjection' '.'

    // 2.
    // REASON ' at ' TARGET '.'
    // eg: 'Invalid URL Encoding: Non-hexadecimal digits used at REQUEST_URI.'

    // 3.
    // REASON '"' OPERAND '"' ' at ' TARGET '.'
    // eg: 'String match within "/accept-charset/ /content-encoding/ /proxy/ /lock-token/ /content-range/ /if/" at TX:header_name_accept-charset.'
    // sub-versions:
    // 3/a and 3/b
    // REASON '"' OPERAND '"' ' at ' TARGET '.' Hash parameter hash value...
    // REASON '"' OPERAND '"' ' at ' TARGET '.' No hash parameter

    // 4.
    // REASON '"' OPERAND '"' ' at ' TARGET_NAME. [offset ...]
    // eg: 'CC# match "..." at TARGET. [offset N]

    // ' against ' used for regex messages
    // REASON '"' PATTERN '"' ' against ' '"' TARGET_NAME '"' required.
    size_t matches[2];
    memset(matches, '\0', sizeof(size_t)*2);
    int mcnt;

    // set msgpos to last pos of "Warning. "
    // ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~^ to here
    size_t msgpos = 9;

    // defensive guard: if the message is shorter than "Warning. " itself,
    // l->log_modsec_msg_length - 9 would underflow (size_t is unsigned)
    // and lead to an out-of-bounds access below. This should not normally
    // happen if the caller only invokes this function after a successful
    // parse_regular() call, but guard against it regardless.
    if (l->log_modsec_msg_length < msgpos) {
        set_error(l, "Warning message is too short to parse!", 0, l->log_modsec_msg_length);
        return;
    }

    mcnt = find_pattern(l->log_modsec_msg, msgpos, l->log_modsec_msg_length, "\"", 1, &matches, MATCH_FIRST);
    if (mcnt == 0) {
        mcnt = find_pattern(l->log_modsec_msg, msgpos, l->log_modsec_msg_length, " at ", 4, &matches, MATCH_FIRST);
        if (mcnt == 0) {
            // first case above - there is no '"' and no ' at ' therefore no '" at '
            // eg 'detected XSS using libinjection.'
            size_t startpos = 9; // length of "Warning. "
            size_t slen = l->log_modsec_msg_length - startpos;
            if (slen > 0 && l->log_modsec_msg[l->log_modsec_msg_length-1] == '.') {
                // skip '.'
                slen--;
            }
            l->log_modsec_reason = mscl_stradd_slice(l, l->log_modsec_msg, startpos, slen);
        }
        else {
            // second case above
            // eg 'Invalid URL Encoding: Non-hexadecimal digits used at REQUEST_URI.'
            //                                          matches[0]--^  ^--matches[0] + matches[1]
            size_t startpos = 9; // length of "Warning. "
            size_t slen = matches[0] - startpos;
            l->log_modsec_reason = mscl_stradd_slice(l, l->log_modsec_msg, startpos, slen);
            startpos = matches[0]+matches[1];
            slen = l->log_modsec_msg_length - startpos;
            if (slen > 0 && l->log_modsec_msg[l->log_modsec_msg_length-1] == '.') {
                // skip '.'
                slen--;
            }
            l->log_modsec_target_name = mscl_stradd(l, l->log_modsec_msg + startpos, slen);
        }
    }
    else {
        // third or forth case above
        // eg 'String match within "/accept-charset/ /content-encoding/ /proxy/ /lock-token/ /content-range/ /if/" at TX:header_name_accept-charset.'
        // matches[0] points here -^
        size_t startpos = 9; // len of "Warning. "
        size_t quotepos = matches[0];
        // +1 is because of the space, eg: 'Matched phrase "...' after 'phrase ' or 'within '
        size_t slen = (quotepos > 10) ? quotepos - 10 : 0;
        l->log_modsec_reason = mscl_stradd_slice(l, l->log_modsec_msg, startpos, slen);
        msgpos = matches[0] + matches[1];
        memset(matches, '\0', sizeof(size_t)*2);
        mcnt = find_pattern(l->log_modsec_msg, msgpos, l->log_modsec_msg_length, "\" at ", 5, &matches, MATCH_FIRST);
        size_t endoffset = 1;
        if (mcnt == 0) {
            mcnt = find_pattern(l->log_modsec_msg, msgpos, l->log_modsec_msg_length, "\" against \"", 11, &matches, MATCH_FIRST);
            // '" against "' occurrs only in regex message, and follows the " required." at the end, with length of 10 + '"' before := 11
            endoffset = 11;
        }
        if (mcnt == 1) {
            // explicit 1 match
            // the operand starts after the leading '"'
            startpos = quotepos + 1;
            // slen is new match[0] (prev. of found pos) - startpos
            slen = matches[0] - startpos;
            l->log_modsec_operand = mscl_stradd(l, l->log_modsec_msg + startpos, slen);
            // check whether the last char is a '.'. This means there is the end of the warning message
            if (l->log_modsec_msg[l->log_modsec_msg_length-1] == '.') {
                startpos = matches[0] + matches[1];
                slen = (l->log_modsec_msg_length > startpos + endoffset) ? l->log_modsec_msg_length - startpos - endoffset : 0;
                l->log_modsec_target_name = mscl_stradd_slice(l, l->log_modsec_msg, startpos, slen);
            }
            else {
                msgpos = matches[0] + matches[1];
                memset(matches, '\0', sizeof(size_t)*2);
                mcnt = find_pattern(l->log_modsec_msg, msgpos, l->log_modsec_msg_length, ". ", 2, &matches, MATCH_FIRST);
                if (mcnt == 1) {
                    slen = matches[0]-msgpos;
                    l->log_modsec_target_name = mscl_stradd(l, l->log_modsec_msg + msgpos, slen);
                }
            }
        }
        else {
            // mcnt == 0  -> didn't find
            // mcnt > 1   -> more matches, it's not clear which is the correct position
        }
    }
}

static void parse_ngx_warning_message(logdata *l) {

    // parse one of these structures:

    // 1.
    // REASON '.'
    // eg: 'detected XSS using libinjection' '.'

    // 2.
    // Matched "Operator `OP' with parameter `PARAM' against variable `VARIABLE' (Value: `VALUE' )
    // eg: 'Warning. Matched "Operator `Rx' with parameter `^[\d.:]+$' against variable `REQUEST_HEADERS:Host' (Value: `1.2.3.4' )'
    //     'Warning. Matched "Operator `PmFromFile' with parameter `unix-shell.data' against variable `ARGS:' (Value: `/bin/bash'' (Value: `' (Value: `/bin/bash'' )

    // 3.
    // Access denied with code CODE (phase PHASE). Matched "Operator `OP' with parameter `PARAM' against variable `VARIABLE' (Value: `VALUE' )
    // eg: 'Access denied with code 403 (phase 2). Matched "Operator `Ge' with parameter `5' against variable `TX:ANOMALY_SCORE' (Value: `8' )'

    // in case of "Access denied..." the modsecdenymsg is already filled, only need to parse the rest
    // this means we can start by "Matched...", so 2nd and 3rd cases almost are the same

    size_t offset = (l->log_entry_class == LOGMSG_ACCDENIED) ? 39 : 9;  // 'Access denied with code 403 (phase 2). ' || 'Warning. '
    size_t matches[2];
    memset(matches, '\0', sizeof(size_t)*2);
    int mcnt;

    // defensive guard: the message must be longer than the prefix above,
    // otherwise the offsets below point after the end of the message
    if (l->log_modsec_msg_length <= offset) {
        set_error(l, "Warning message is too short to parse!", 0, l->log_modsec_msg_length);
        return;
    }

    mcnt = find_pattern(l->log_modsec_msg, offset, l->log_entry_raw_length, "Matched \"Operator `", 19, &matches, MATCH_FIRST);
    if (mcnt == 0) {
        // fist case above
        // copy the message without 'Warning. '
        l->log_modsec_reason = mscl_stradd_slice(l, l->log_modsec_msg, 9, l->log_modsec_msg_length-10);
    }
    else {
        size_t startpos = matches[0] + matches[1]; // 'Matched "Operator `'
        memset(&matches, '\0', sizeof(size_t)*2);
        mcnt = find_pattern(l->log_modsec_msg, startpos, l->log_entry_raw_length, "' with parameter `", 18, &matches, MATCH_FIRST);
        if (mcnt == 1) {
            size_t slen = matches[0]-startpos;
            l->log_modsec_operator = mscl_stradd(l, l->log_modsec_msg+startpos, slen);

            startpos = matches[0] + matches[1];
            memset(&matches, '\0', sizeof(size_t)*2);
            // find "' against variable `"
            mcnt = find_pattern(l->log_modsec_msg, startpos, l->log_modsec_msg_length, "' against variable `", 20, &matches, MATCH_FIRST);
            if (mcnt > 0) {
                slen = matches[0]-startpos;
                l->log_modsec_operand = mscl_stradd(l, l->log_modsec_msg+startpos, slen);

                startpos = matches[0] + matches[1];
                memset(&matches, '\0', sizeof(size_t)*2);
                mcnt = find_pattern(l->log_modsec_msg, startpos, l->log_modsec_msg_length, "' (Value: `", 11, &matches, MATCH_LAST);
                if (mcnt > 0) {
                    slen = matches[0]-startpos;
                    l->log_modsec_target_name = mscl_stradd(l, l->log_modsec_msg+startpos, slen);

                    startpos = matches[0] + matches[1];
                    memset(&matches, '\0', sizeof(size_t)*2);
                    mcnt = find_pattern(l->log_modsec_msg, startpos, l->log_modsec_msg_length, "' )", 3, &matches, MATCH_LAST);
                    if (mcnt > 0) {
                        slen = matches[0]-startpos;
                        l->log_modsec_target_value = mscl_stradd(l, l->log_modsec_msg+startpos, slen);
                    }
                    else {
                        set_error(l, "Can't find \"' )\"", startpos, l->log_modsec_msg_length);
                    }
                }
                else {
                    set_error(l, "Can't find \"' (Value: `\"", startpos, l->log_modsec_msg_length);
                }
            }
            else {
                set_error(l, "Can't find \"' against variable '\"", startpos, l->log_modsec_msg_length);
            }
        }
        else {
            set_error(l, "Can't find pattern \"' with parameter `\"", startpos, l->log_modsec_msg_length);
        }
    }
}

// mod_security2 formats the message with the fields of the rule into a fixed
// buffer, and appends ' [hostname "..."] [uri "..."] [unique_id "..."]' to it
// (internal_log_ex(), apache2/apache2_util.c). So a field name that was cut
// (a partial match of its pattern, eg. ' [v') is followed right by this tail,
// and it follows a whole field, which ends with '"]'.
// Anywhere else a partial match is a text of a value: the client can write
// eg. ' [rev  ' or ' [tag \"x\"]' into the URI, the Host header or the matched
// data (also at the end of a [data] that the buffer cut), where the '"' is
// escaped, so it's never a whole pattern, and it can't follow a real '"]':
// the '"' of the client is '\\"' in the log (mod_security2 writes '\"', and
// Apache doubles the '\'), while a '\' at the end of a value is '\\\\', so
// the number of the '\'s before the closing '"' can be divided by 4.
// libmodsecurity3 doesn't cut its message, and it doesn't escape the '"' in
// [hostname] and [uri]: on an Nginx line a partial match is never a field.
// start is the position of the partial match, len is its length; the match of
// ' [ver ' takes the ' ' of the tail too
static int cut_field_name(const char *line, size_t start, size_t len, loglinetype linetype) {
    size_t pos = start + len;
    if (linetype != LOG_TYPE_APACHE || start < 2 || line[start-2] != '"' || line[start-1] != ']') {
        return 0;
    }
    size_t slashes = 0;
    while (slashes + 2 < start && line[start-3-slashes] == '\\') {
        slashes++;
    }
    if (slashes % 4 != 0) {
        return 0;
    }
    if (line[pos] == '[' && line[pos-1] == ' ') {
        pos--;
    }
    return strncmp(line + pos, " [hostname \"", 12) == 0;
}

// tailpos: the position of the first ' [hostname "' after [file], or fieldend
static void find_tags(char *line, const size_t *offset, logdata *l, size_t fieldend, size_t tailpos, loglinetype linetype) {

    size_t matches[2] = { *offset, 0 };
    int mcnt = 1;
    char *tagbck = NULL;
    size_t pos = *offset;

    while (pos < fieldend && mcnt > 0) {
        int k = matches[0]+2;
        pos = matches[0] + matches[1];

        memset(matches, '\0', sizeof(size_t)*2);
        mcnt = find_pattern(line, pos, fieldend, " [tag \"", 3, &matches, MATCH_FIRST);
        // not a tag: it's in the tail ([hostname] or [uri], sent by the
        // client), or it's a partial match that isn't a cut field name
        if (mcnt > 0 && (matches[0] >= tailpos
                         || (matches[1] < 7 && !cut_field_name(line, matches[0], matches[1], linetype)))) {
            memset(matches, '\0', sizeof(size_t)*2);
            mcnt = 0;
        }
        // if there is no more '[tag]' field, we have to find the '[hostname]'
        if (mcnt == 0) {
            size_t tempcnt = find_pattern(line, pos, fieldend, " [hostname \"", 3, &matches, MATCH_FIRST);
            // if there is no '[hostname]', the line is broken
            if (tempcnt == 0) {
                set_error(l, "Can't find [hostname] field!", pos, fieldend);
                break;
            }
        }

        // the tags are read as a sequence from the pool, so stop if it's full
        if (l->datapool.offset >= MSCLOGPOOL_SIZE) {
            set_error(l, "Data pool is full, [tag] fields are dropped!", k, fieldend);
            break;
        }

        size_t errpos[2] = { 0, 0 };
        int is_broken = 0;
        copy_str_from_line(l, line, &l->log_rule_tags, k, matches[0], 50, &errpos, &is_broken);
        if (l->log_rule_tags_cnt == 0) {
            // save the first ptr
            tagbck = l->log_rule_tags;
        }
        l->log_rule_tags_cnt++;
        if (is_broken == 1) {
            char err[50];
            snprintf(err, sizeof(err), "The %zu. [tag] field is truncated!", l->log_rule_tags_cnt);
            set_error(l, err, errpos[0], errpos[1]);
            break;
        }
    }
    if (tagbck != NULL) {
        // restore l->log_rule_tags to the first tag
        l->log_rule_tags = tagbck;
    }
}

// fieldend: the end of the ModSecurity part, where the line is terminated
// while the fields are parsed (see parse_copy()); fulllen: the length of the
// whole line, the nginx context follows that '\0' if it's bigger, see
// modsec_part_end()
static void parse_tail(loglinetype linetype, char *line, size_t *startpos, logdata *l, size_t *tailstart,
                       size_t fieldend, size_t fulllen) {

    // parse tail part of logline
    // Nginx:
    // [hostname "1.2.3.4"] [uri "/"] [unique_id "168142074224.426959"]
    // Apache:
    // [hostname "your.fqdn.name"] [uri "/uri.html"] [unique_id "AAbbTur0ZpO6NHHJAvMHLgAAAIQ"]

    size_t matches[2];
    int k, t;
    // [uri] and [unique_id] follow [hostname]: they are searched from there,
    // so a '[uri "' in the message can't replace the real one
    size_t hostlast = 0;
    size_t tlen = MSCLOG_TLEN_SIZE;
    int mcnt;
    char tbuff[tlen+1];

    memset(&matches, '\0', sizeof(size_t)*2);
    mcnt = find_pattern(line, *startpos, fieldend, "[hostname \"", 11, &matches, MATCH_LAST);
    if (mcnt > 0) {
        k = matches[0] + matches[1];
        t = 0;
        while(k < fieldend && line[k] != '"' && line[k] != '\0' && t < tlen) {
            tbuff[t++] = line[k++];
        }
        if (k == fieldend) {
            set_error(l, "[hostname] field is truncated!", *startpos, fieldend);
            return;
        }
        if (t == tlen && line[k] != '"' && line[k] != '\0') {
            set_error(l, "[hostname] field is truncated!", matches[0] + matches[1], k);
            t = utf8_cut_len(tbuff, t, line[k]);
        }
        tbuff[t] = '\0';
        l->log_hostname = mscl_stradd(l, tbuff, t);
        *startpos = k;
        hostlast = matches[0];
        if (tailstart != NULL) {
            *tailstart = matches[0];
        }
    }
    else {
        // broken line
        set_error(l, "Can't find [hostname] field!", *startpos, fieldend);
        return;
    }

    memset(&matches, '\0', sizeof(size_t)*2);
    int uniquefirst = 0;
    mcnt = find_pattern(line, hostlast, fieldend, "[unique_id \"", 12, &matches, MATCH_LAST);
    if (mcnt > 0) {
        k = matches[0] + matches[1];
        t = 0;
        while(k < fieldend && line[k] != '"' && t < tlen) {
            tbuff[t++] = line[k++];
        }
        if (k == fieldend) {
            set_error(l, "[unique_id] field is truncated!", *startpos, fieldend);
            return;
        }
        if (t == tlen && line[k] != '"') {
            set_error(l, "[unique_id] field is truncated!", matches[0] + matches[1], k);
            t = utf8_cut_len(tbuff, t, line[k]);
        }
        tbuff[t] = '\0';
        l->log_unique_id = mscl_stradd(l, tbuff, t);
        uniquefirst = matches[0];
    }
    else {
        // broken line
        set_error(l, "Can't find [unique_id] field!", hostlast, fieldend);
        return;
    }

    memset(&matches, '\0', sizeof(size_t)*2);
    mcnt = find_pattern(line, hostlast, fieldend, "[uri \"", 6, &matches, MATCH_FIRST);
    if (mcnt > 0) {
        k = matches[0] + matches[1];
        t = 0;
        while(k < uniquefirst && t < tlen) {
            tbuff[t++] = line[k++];
        }
        if (k > uniquefirst) {
            set_error(l, "[uri] field is truncated!", uniquefirst, fieldend);
            return;
        }
        if (k < uniquefirst) {
            // the buffer is full, the trailing '"]' is not copied
            set_error(l, "[uri] field is truncated!", matches[0] + matches[1], uniquefirst);
            t = utf8_cut_len(tbuff, t, line[k]);
        }
        else {
            // t is the length of the copied string, t-1 is the last char
            // remove trailing ' ', ']' and '"' if exists
            while (t > 0 && tbuff[t-1] == ' ') t--;
            if (t > 0 && tbuff[t-1] == ']') { t--; } else { set_error(l, "[uri] field is truncated!", hostlast, fieldend); }
            if (t > 0 && tbuff[t-1] == '"') { t--; } else { set_error(l, "[uri] field is truncated!", hostlast, fieldend); }
        }
        tbuff[t] = '\0';
        l->log_uri = mscl_stradd(l, tbuff, t);
    }
    else {
        // broken line
        set_error(l, "Can't find [uri] field!", hostlast, fieldend);
        return;
    }

    // Nginx [hostname "..."] field: with ModSecurity-nginx built against
    // libmodsecurity3 >= 3.0.13 the connector sets it from the client's Host
    // header, or from the server block's server_name if there is no Host header
    // (src/ngx_http_modsecurity_access.c); with older versions libmodsecurity3
    // uses the server IP address. So it isn't the name of the server block that
    // served the request: an unknown Host lands in the default block, but the
    // log shows the invented name. That name is in log_server, see
    // parse_ngx_context().
    // If [hostname] is empty, eg. log is chunked, we have to process the
    // ', host: "..."' field; it's in the nginx context, after the ModSecurity
    // part (after the '\0' at its end, if the context was found: fulllen is
    // bigger). Without a context (eg. the line was cut in it) it isn't
    // searched: the ModSecurity part can contain a fake one (the [uri] of
    // libmodsecurity3 isn't escaped). The request line before it and the
    // referrer after it aren't escaped either, so a fake one can be on both
    // sides: if there is more than one, none of them is used
    if (linetype == LOG_TYPE_NGINX && strlen(l->log_hostname) == 0) {
        size_t end = fieldend;
        if (fulllen <= end) {
            set_error(l, "Can't find 'host: \"\"' field!", hostlast, end);
            return;
        }
        size_t from = end + 1;
        end = fulllen;
        // with MATCH_LAST find_pattern() returns the number of the matches
        memset(&matches, '\0', sizeof(size_t)*2);
        mcnt = find_pattern(line, from, end, ", host: \"", 9, &matches, MATCH_LAST);
        if (mcnt > 1) {
            set_error(l, "Ambiguous 'host: \"\"' field, the value isn't used!", from, end);
            return;
        }
        if (mcnt == 1) {
            k = matches[0] + matches[1];
            t = 0;
            while(k < end && line[k] != '"' && t < tlen) {
                tbuff[t++] = line[k++];
            }
            if (t == tlen && k < end && line[k] != '"') {
                set_error(l, "[host] field is truncated!", matches[0] + matches[1], k);
                t = utf8_cut_len(tbuff, t, line[k]);
            }
            tbuff[t] = '\0';
            l->log_hostname = mscl_stradd(l, tbuff, t);
        }
        else {
            // broken line
            set_error(l, "Can't find 'host: \"\"' field!", hostlast, end);
            return;
        }
    }

    return;
}


// Nginx appends its own context to the message of the ModSecurity connector,
// see ngx_http_log_error() and ngx_http_log_error_handler() in
// src/http/ngx_http_request.c:
//
//   MSG[ while ACTION], client: ADDR, server: NAME[, request: "LINE"]
//       [, subrequest: "URI"][, upstream: "URL"][, host: "HOST"]
//       [, referrer: "REFERER"]
//
// ADDR is the textual address of the peer (no ' ' or ','), it goes to
// log_client. NAME is the first server_name of the server block that served
// the request (eg. "_" in a default block, empty if it has no server_name),
// so unlike [hostname] it doesn't depend on the client, it goes to log_server.
// LINE, HOST and REFERER are written with "%V", without escaping, and the
// ModSecurity message before the context (variable name, matched value,
// [uri]) isn't escaped either, so a client can put a fake
// ', client: X, server: Y' before and after the real one. Therefore neither
// the first nor the last occurrence can be trusted: log_client and log_server
// are set only if there is exactly one ', client: ADDR, server: ' in the
// line, otherwise both stay empty - an injection can hide the values, but
// can't replace them. In that case one error is recorded (the line is not
// marked broken, the parsing goes on).
// The whole line is cut at NGX_MAX_ERROR_STR (2048) bytes with the LF, and
// a cut line can lose the real context but keep a fake one (eg. in a long
// variable name, which isn't limited), so a line of that length isn't used
// either (also one error).
#define NGX_MAX_ERROR_STR 2048

// a line of len bytes (without the LF) was cut by nginx
static int ngx_line_cut(size_t len) {
    return len >= NGX_MAX_ERROR_STR - 1;
}

// records an error that doesn't make the line broken
static void set_warning(logdata *l, const char *errmsg, size_t pos0, size_t pos1) {
    int broken = l->entry_is_broken;
    set_error(l, errmsg, pos0, pos1);
    l->entry_is_broken = broken;
}

// ctxpos: the position of the real context (modsec_part_end()), or the length
// of the line if it isn't known; valid: the number of the ', client: ADDR,
// server: ' parts (modsec_part_end() counts them); trusted: ctxpos is the
// single candidate (right after the last field), it's used whatever valid is;
// otherwise the one valid part must be at ctxpos, so a fake one in the message
// isn't used if the real context is missing (eg. the line was cut before it)
static void parse_ngx_context(char *line, size_t ctxpos, int valid, int trusted, logdata *l) {

    size_t addrpos, addrend, valpos, k;

    if (ngx_line_cut(l->log_entry_raw_length)) {
        set_warning(l, "client, server: line truncated, values not used", 0, l->log_entry_raw_length);
        return;
    }
    // a trusted context (the single candidate after the last field) is used,
    // even if there are more ', client: ' parts (fakes after it); otherwise
    // (eg. a message without fields) the one ', client: ADDR, server: ' must
    // be at ctxpos
    if (!trusted) {
        if (valid > 1) {
            set_warning(l, "client, server: ambiguous context, values not used", 0, l->log_entry_raw_length);
            return;
        }
        if (valid != 1 || ctxpos >= l->log_entry_raw_length) {
            return;
        }
    }

    addrpos = k = ctxpos + 10;
    while(k < l->log_entry_raw_length && line[k] != ' ' && line[k] != ',') {
        k++;
    }
    addrend = k;
    valpos = k + 10;

    if (addrend - addrpos < 256) {
        l->log_client = mscl_stradd(l, line+addrpos, addrend-addrpos);
    }

    // NAME ends at the next field or at the end of line
    k = valpos;
    while(k < l->log_entry_raw_length && line[k] != ',' && k - valpos < 256) {
        k++;
    }
    if (k - valpos < 256) {
        l->log_server = mscl_stradd(l, line+valpos, k-valpos);
    }

    return;
}

// the ModSecurity message: from pos (the ' ' after 'ModSecurity:') to end
static void set_modsec_msg(const char *line, size_t pos, size_t end, logdata *l) {
    char tbuff[MSCLOG_TBUFF_SIZE];
    int pi = 0;
    size_t msgstart = pos+1 + utf8_cut_start(line, pos+1);
    for(size_t k = msgstart; k < end && pi < MSCLOG_TBUFF_SIZE-1; k++) {
        tbuff[pi++] = line[k];
    }
    if (msgstart+pi < end) {
        set_error(l, "ModSecurity message is truncated!", pos+1, end);
    }
    // a part of a UTF-8 character at the end (cut by the buffer, or by end)
    // isn't stored
    pi = utf8_cut_len(tbuff, pi, line[msgstart+pi]);
    tbuff[pi] = '\0';
    l->log_modsec_msg = mscl_stradd(l, tbuff, pi);
    // the pool can truncate the message too
    l->log_modsec_msg_length = strlen(l->log_modsec_msg);
}

static int parse_regular(char * line, size_t *pos, logdata *l, loglinetype linetype, size_t fieldend, size_t fulllen) {

    size_t matches[2], prevstart;
    int mcnt = 0;

    // find the ' [file ' pattern, usually it exists
    // its position is the end of the ModSec message
    memset(matches, '\0', sizeof(size_t)*2);
    mcnt = find_pattern(line, *pos, fieldend, " [file \"", 8, &matches, MATCH_LAST);
    if (mcnt > 0) {
        set_modsec_msg(line, *pos, matches[0], l);
    }
    else {
        // if no ' [file ' pattern, the line is broken
        set_error(l, "Can't find [file] field!", *pos, fieldend);
        return 1;
    }
    // store the previous match position (+2 is because we leave the leading ' [')
    prevstart = matches[0]+2; // +2 -> leading space + [
    // the tail starts at the first ' [hostname "' after [file]
    const char *tail = strstr(line + matches[0], " [hostname \"");
    size_t tailpos = (tail != NULL && (size_t)(tail - line) < fieldend) ? (size_t)(tail - line) : fieldend;
    char fields[][20] = {
        " [line \"",          // 0
        " [id \"",            // 1
        " [rev \"",
        " [msg \"",
        " [data \"",
        " [severity \"",
        " [ver \"",
        " [maturity \"",
        " [accuracy \"",
        " [tag \"",           // 9
        " [hostname \"",      // 10 - this exists in any case
        ""
    };

    int          fi = 0;     // field index
    char      **tmp = NULL;  // temporary pointer
    size_t   maxlen = 0;     // max length of token
    size_t  lastpos = matches[0] + matches[1];
    int           k;         // position in line
    char tfield[20] = {0};
    char   *cutname = NULL;  // the value of a cut field name, not used

    // find the pattern in the line from the current position,
    // and copy the value if it found
    while(lastpos-1 < fieldend && fields[fi][0] != '\0') {
        // if last matches was success, copy the string to its value
        memset(matches, '\0', sizeof(size_t)*2);
        match_type mt = ((fi == 9) ? MATCH_FIRST : MATCH_LAST);
        mcnt = find_pattern(line, lastpos-1, fieldend, fields[fi], 3, &matches, mt);
        if (mcnt > 0) {
            // if the found pattern is shorter than given, it's a field only
            // if it's a cut field name (see cut_field_name()); if not, it's
            // a text of a value. A [tag] in the tail isn't a field either
            if ((strlen(fields[fi]) > matches[1] && !cut_field_name(line, matches[0], matches[1], linetype))
                || (fi == 9 && matches[0] >= tailpos)) {
                fi++;
                continue;
            }
            k = prevstart;
            // based on first char of previous position we choose the current field
            // prev. position in first case is where we found the ' [file ' pattern
            switch (line[k]) {
                case 'f':
                    tmp = &l->log_rule_file;
                    strcpy(tfield, "[file]");
                    maxlen = 256;
                    break;

                case 'l':
                    tmp = &l->log_rule_line;
                    strcpy(tfield, "[line]");
                    maxlen = 20;
                    break;

                case 'i':
                    tmp = &l->log_rule_id;
                    strcpy(tfield, "[id]");
                    maxlen = 20;
                    break;

                case 'r':
                    tmp = &l->log_rule_rev;
                    strcpy(tfield, "[rev]");
                    maxlen = 20;
                    break;

                case 'm':
                    if (line[k+1] == 's') {
                        tmp = &l->log_rule_msg;
                        strcpy(tfield, "[msg]");
                        maxlen = 512;
                    }
                    else if (line[k+1] == 'a') {
                        tmp = &l->log_rule_maturity;
                        strcpy(tfield, "[maturity]");
                        maxlen = 20;
                    }
                    else {
                        // a cut name (' [m'): the value is empty, it isn't
                        // stored in any of the two fields
                        tmp = &cutname;
                        strcpy(tfield, "[msg] or [maturity]");
                        maxlen = 20;
                    }
                    break;

                case 'd':
                    tmp = &l->log_rule_data;
                    strcpy(tfield, "[data]");
                    maxlen = 1024;
                    break;

                case 's':
                    tmp = &l->log_rule_severity;
                    strcpy(tfield, "[severity]");
                    maxlen = 20;
                    break;

                case 'v':
                    tmp = &l->log_rule_version;
                    strcpy(tfield, "[ver]");
                    maxlen = 50;
                    break;

                case 'a':
                    tmp = &l->log_rule_accuracy;
                    strcpy(tfield, "[accuracy]");
                    maxlen = 20;
                    break;

                default:
                    tmp = NULL;
                    maxlen = 0;
                    break;
            }
            // line[k] still points to previous position
            // eg. ' [file ' in first case
            //        ^- here (because +2)
            if (maxlen > 0) {  // check that some of switch cases above matched
                size_t errpos[2] = { 0, 0 };
                int is_broken = 0;
                copy_str_from_line(l, line, tmp, k, matches[0], maxlen, &errpos, &is_broken);
                if (is_broken == 1) {
                    char err[50];
                    snprintf(err, sizeof(err), "Field %s is truncated!", tfield);
                    if (errpos[1] < errpos[0]) {
                        // this means there is no value
                        // 3 is the minimal length to recognize the field
                        // see above the find_pattern() call 5th parameter
                        errpos[1] = errpos[0] + 3;
                    }
                    set_error(l, err, errpos[0], errpos[1]);
                    //l->entry_is_broken = 0;   // these fields are not mandatory
                }
            }
            else {
                set_error(l, "Unknown character!", k, k);
                return 1;
            }

            prevstart = matches[0]+2;
            lastpos = matches[0] + matches[1];
            *pos = lastpos;
        }

        // if we reach the ' [tag ' or ' [hostname ' field, jump out of the cycle
        if (fi >= 9 && mcnt > 0) {
            break;
        }

        fi++;
    }

    // if we are on first [tag]
    if (fi == 9) {
        find_tags(line, &prevstart, l, fieldend, tailpos, linetype);
    }
    prevstart--;
    *pos = prevstart;

    parse_tail(linetype, line, pos, l, NULL, fieldend, fulllen);

    return 0;
}

static void parse_rule_error(char * line, size_t *pos, logdata *l, loglinetype linetype, size_t fieldend) {

    size_t matches[2], prevstart;
    int mcnt = 0;
    char tbuff[MSCLOG_TBUFF_SIZE];

    // find the ' [id ' pattern, usually it exists
    // its position is the end of the ModSec message
    memset(matches, '\0', sizeof(size_t)*2);
    mcnt = find_pattern(line, *pos, fieldend, "[id \"", 5, &matches, MATCH_LAST);
    if (mcnt > 0) {
        // matches[0]-1 because of the leading space in front of '[id '; it
        // sets log_modsec_msg_length too
        set_modsec_msg(line, *pos, matches[0]-1, l);
    }
    else {
        // if no ' [id ' pattern, the line is broken
        set_error(l, "Can't find [id] field!", *pos, fieldend);
        return;
    }
    // store the previous match position (+1 is because we leave the leading '[')
    prevstart = matches[0]+1;
    char fields[][20] = {
        "[file ",
        "[line ",
        ""
    };

    int          fi = 0;      // field index
    char     **tmp = NULL;   // the logdata field to fill
    size_t   maxlen = 0;      // max length of token
    size_t  lastpos = matches[0] + matches[1];     
    int           k;          // pos in line
    char tfield[20] = {0};

    // find the pattern in the line from the current position,
    // and copy the value if it found
    while(fields[fi][0] != '\0') {
        // if last matches was success, copy the string to its value
        memset(matches, '\0', sizeof(size_t)*2);
        mcnt = find_pattern(line, lastpos-1, fieldend, fields[fi], 3, &matches, MATCH_FIRST);
        if (mcnt > 0) {
            k = prevstart;
            // based on first char of previous position we choose the current field
            // prev. position in first case is where we found the ' [id ' pattern
            switch (line[k]) {
                case 'i':
                    tmp = &l->log_rule_id;
                    strcpy(tfield, "[id]");
                    maxlen = 20;
                    break;

                case 'f':
                    tmp = &l->log_rule_file;
                    strcpy(tfield, "[file]");
                    maxlen = 256;
                    break;

                case 'l':
                    tmp = &l->log_rule_line;
                    strcpy(tfield, "[line]");
                    maxlen = 20;
                    break;

                default:
                    tmp = NULL;
                    strcpy(tfield, "[UNKNOWN]");
                    maxlen = 0;
                    break;
            }
            // line[k] still points to previous position
            // eg. ' [id ' in first case
            //        ^- here
            // but later it points
            //     '[file '
            //       ^- here
            if (maxlen > 0) {
                size_t errpos[2] = { 0, 0 };
                int is_broken = 0;
                copy_str_from_line(l, line, tmp, k, matches[0], maxlen, &errpos, &is_broken);
                if (is_broken == 1) {
                    char err[50];
                    snprintf(err, sizeof(err), "Field %s is truncated!", tfield);
                    set_error(l, err, errpos[0], errpos[1]);
                    //break;
                }
                prevstart = matches[0]+1;
                lastpos = matches[0] + matches[1];
                *pos = lastpos;
            }
            else {
                set_error(l, "Unknown character!", k, k);
                return;
            }
        }
        else {
            l->entry_is_broken = 1;
            char err[50] = {0};
            snprintf(err, sizeof(err), "Can't find field: %.19s!", fields[fi]);
            set_error(l, err, *pos, fieldend);
            return;
        }
        fi++;
    }

    memset(matches, '\0', sizeof(size_t)*2);
    mcnt = find_pattern(line, lastpos-1, fieldend, "]", 1, &matches, MATCH_FIRST);
    if (mcnt == 1) {
        k = prevstart;
        tmp = &l->log_rule_line;
        maxlen = 20;

        size_t errpos[2] = { 0, 0 };
        int is_broken = 0;
        copy_str_from_line(l, line, tmp, k, matches[0]+1, maxlen, &errpos, &is_broken);
        if (is_broken == 1) {
            set_error(l, "Field [line] is truncated!", errpos[0], errpos[1]);
        }

        prevstart = matches[0]+1;  // cppcheck-suppress unreadVariable
        lastpos = matches[0] + matches[1];
        *pos = lastpos;
    }
    else {
        // broken line, no trailing ']'
        set_error(l, "Can't find trailing ']' character!", lastpos-1, fieldend);
        return;
    }

    size_t hostpos = 0;
    parse_tail(linetype, line, pos, l, &hostpos, fieldend, fieldend);
    if (l->entry_is_broken == 1) {
        return;
    }

    int li = 0;
    k = lastpos+3;
    k += utf8_cut_start(line, k);
    while(k < hostpos && li < MSCLOG_TBUFF_SIZE-1) {
        tbuff[li++] = line[k++];
    }
    if (k < hostpos) {
        set_error(l, "Rule error message is truncated!", lastpos+3, hostpos);
        li = utf8_cut_len(tbuff, li, line[k]);
    }
    // remove trailing spaces
    while(li > 0 && tbuff[li-1] == ' ') li--;
    tbuff[li] = '\0';
    l->log_modsec_process_error = mscl_stradd(l, tbuff, li);

    return;
}

// line is a copy of the caller's line, it can be modified
// the number of some fields in a terminated string (the ModSecurity part, or
// a part of the line), counted in one pass that stops only at the '['s; every
// check of the fields (modsec_part_end(), parse_copy()) uses it
typedef struct field_counts {
    int file;       // ' [file "'
    int id;         // '[id "'
    int hostname;   // '[hostname "'
    int uri;        // '[uri "'
    int unique_id;  // '[unique_id "'
    int ref;        // '[ref "'
    int repeated;   // a field of the rule (other than [file], [id] and [tag]) is there more than once after the last [file]
} field_counts;

// the fields of the rule that a message has at most once, besides [file] and
// [id] (see msre_format_metadata() of mod_security2 and RuleMessage::_details()
// of libmodsecurity3); only [tag] can be repeated
// They are counted like the parser searches them: with the ' ' before them,
// and after the last ' [file "' (the fields are searched from there, a fake
// one before it, eg. in the matched value, can't replace a real one)
static const char * const mscl_single_fields[] = {
    "[line \"", "[rev \"", "[msg \"", "[data \"", "[severity \"", "[ver \"", "[maturity \"", "[accuracy \""
};
#define MSCL_SINGLE_FIELDS (sizeof(mscl_single_fields) / sizeof(mscl_single_fields[0]))

static field_counts count_fields(const char *s) {
    field_counts c = { 0, 0, 0, 0, 0, 0, 0 };
    int single[MSCL_SINGLE_FIELDS] = { 0 };
    const char *start = s;
    while ((s = strchr(s, '[')) != NULL) {
        for (size_t i = 0; i < MSCL_SINGLE_FIELDS && s > start && s[-1] == ' '; i++) {
            if (s[1] == mscl_single_fields[i][1]
                && strncmp(s, mscl_single_fields[i], strlen(mscl_single_fields[i])) == 0 && ++single[i] > 1) {
                c.repeated = 1;
            }
        }
        if (s[1] == 'f' && strncmp(s, "[file \"", 7) == 0 && s > start && s[-1] == ' ') {
            c.file++;
            // only the fields after the last [file] count
            memset(single, 0, sizeof(single));
            c.repeated = 0;
        }
        else if (s[1] == 'i' && strncmp(s, "[id \"", 5) == 0) {
            c.id++;
        }
        else if (s[1] == 'h' && strncmp(s, "[hostname \"", 11) == 0) {
            c.hostname++;
        }
        else if (s[1] == 'u' && strncmp(s, "[uri \"", 6) == 0) {
            c.uri++;
        }
        else if (s[1] == 'u' && strncmp(s, "[unique_id \"", 12) == 0) {
            c.unique_id++;
        }
        else if (s[1] == 'r' && strncmp(s, "[ref \"", 6) == 0) {
            c.ref++;
        }
        s++;
    }
    return c;
}

// The server appends its own context to the ModSecurity message, and it
// contains values of the request that aren't escaped: nginx writes
// '[ while ACTION], client: ADDR, server: NAME[, request: "LINE"]...
// [, host: "HOST"][, referrer: "REFERER"]' (see parse_ngx_context()),
// Apache 2.4 writes ', referer: REFERER'. Most fields are searched from the
// end of the line (MATCH_LAST), so a fake field in eg. the Referer header
// would replace the real one: the fields are searched only in the ModSecurity
// part, before the context.
// The real context follows the last field of the message: [unique_id "..."]
// (ModSecurity v2) or [ref "..."] (libmodsecurity3), whose values never
// contain a '"', and on nginx an optional ' while ACTION' (a fixed text of
// nginx, eg. 'sending to client'). Such a marker is a candidate. A fake one
// can be both in the context and in the message: libmodsecurity3 doesn't
// escape the '"' in the variable name and value of the match message, [msg],
// [hostname] and [uri]. So neither the first nor the last candidate can be
// trusted: if there is more than one, the end of the ModSecurity part is
// ambiguous, and the fields aren't used (an injection can hide the fields,
// but can't replace them); the class and the message are kept.
// The real context can be missing: Apache doesn't write ', referer: '
// without a Referer header, and nginx cuts the line at NGX_MAX_ERROR_STR;
// then a fake one in the message can be the only candidate. But it's followed
// by the rest of the real message, with its fields: so on these lines a
// single candidate is ambiguous if a field follows it. An nginx line that
// isn't cut always has its context, so its single candidate is the real one,
// and fields after it are fakes in the context, which aren't searched.
typedef struct modsec_part {
    size_t fieldend;    // the end of the last field, the fields are before it
    size_t ctxpos;      // the position of the context marker, or len
    int    candidates;  // the number of the candidates
    int    ambiguous;   // more candidates, or a doubtful one on a cut line
    int    valid;       // nginx: the number of the ', client: ADDR, server: '
    size_t lastmarker;  // the position of the last marker, or len
} modsec_part;

// the position after the last field ([unique_id "..."] or [ref "..."]) if
// the context marker at pos follows it (with a ' while ACTION' between them
// on nginx), else 0
static size_t last_field_end(const char *line, size_t from, size_t pos, loglinetype t) {
    size_t e = pos;
    if (t == LOG_TYPE_NGINX) {
        // ' while ACTION': ACTION doesn't contain '"', '[', ']' or ','
        size_t k = pos;
        while (k > from && pos - k < 256 && line[k-1] != '"' && line[k-1] != '[' && line[k-1] != ']'
               && line[k-1] != ',') {
            k--;
        }
        if (pos - k > 7 && strncmp(line + k, " while ", 7) == 0) {
            e = k;
        }
    }
    if (e < from + 2 || line[e-2] != '"' || line[e-1] != ']') {
        return 0;
    }
    // the opening '"' of the value
    size_t q = e - 2;
    while (q > from && line[q-1] != '"') {
        q--;
    }
    if (q == from) {
        return 0;
    }
    q--;
    if ((q >= from + 11 && strncmp(line + q - 11, "[unique_id ", 11) == 0)
        || (q >= from + 5 && strncmp(line + q - 5, "[ref ", 5) == 0)) {
        return e;
    }
    return 0;
}

// finds the end of the ModSecurity part after from (after ' ModSecurity:'):
// with one candidate it's the end of the last field; without a candidate,
// if the line has fields ([file ", [id " or [unique_id "), the context is
// missing (eg. nginx cut the line), so there is nothing to cut off: it's len
// (a fake marker in a value can't hide the fields); a message without fields
// ends at the first marker
static modsec_part modsec_part_end(const char *line, size_t from, size_t len, loglinetype t) {
    const char *marker = (t == LOG_TYPE_NGINX) ? ", client: " : ", referer: ";
    size_t mlen = strlen(marker);
    modsec_part part = { len, len, 0, 0, 0, len };
    size_t first = len;
    const char *p = line + from;

    while ((p = strstr(p, marker)) != NULL) {
        size_t pos = (size_t)(p - line);
        int valid = 1;
        part.lastmarker = pos;
        if (t == LOG_TYPE_NGINX) {
            // ', client: ADDR, server: ', ADDR doesn't contain ' ' or ','
            size_t k = pos + mlen;
            while (k < len && line[k] != ' ' && line[k] != ',') {
                k++;
            }
            valid = (k > pos + mlen && strncmp(line + k, ", server: ", 10) == 0);
        }
        if (valid) {
            part.valid++;
            size_t e = last_field_end(line, from, pos, t);
            if (e > 0) {
                if (part.candidates == 0) {
                    part.fieldend = e;
                    part.ctxpos = pos;
                }
                part.candidates++;
            }
            if (first == len) {
                first = pos;
            }
        }
        p++;
    }
    if (part.candidates == 0 && first < len) {
        field_counts c = count_fields(line + from);
        if (c.file == 0 && c.id == 0 && c.unique_id == 0) {
            part.fieldend = first;
            part.ctxpos = first;
        }
    }
    if (part.candidates > 1) {
        part.ambiguous = 1;
    }
    else if (part.candidates == 1 && (t == LOG_TYPE_APACHE || ngx_line_cut(len))) {
        field_counts c = count_fields(line + part.ctxpos);
        if (c.file > 0 || c.id > 0 || c.unique_id > 0 || c.ref > 0) {
            part.ambiguous = 1;
        }
    }
    return part;
}

// the first occurrence of the pattern in the first len bytes of line, or NULL;
// line doesn't have to be terminated (memmem() isn't standard C)
static const char * mscl_find(const char *line, size_t len, const char *pattern, size_t plen) {
    const char *p = line, *end = line + len;
    while (plen > 0 && (size_t)(end - p) >= plen) {
        p = memchr(p, pattern[0], (size_t)(end - p) - plen + 1);
        if (p == NULL) {
            return NULL;
        }
        if (memcmp(p, pattern, plen) == 0) {
            return p;
        }
        p++;
    }
    return NULL;
}

// the window of a pattern of n bytes at the start of the message
#define MSG_START_WINDOW(n) ((n) + 6)

// find_pattern() for the first match in line[pos, pos+window) (not after
// len): find_pattern() uses strstr(), so it finds the first match after its
// maxlen too
static int find_in_window(const char *line, size_t pos, size_t window, size_t len, const char *pattern,
                          size_t plen, size_t (*matches)[2]) {
    size_t n = 0;
    if (pos < len) {
        n = (window < len - pos) ? window : len - pos;
    }
    const char *p = mscl_find(line + pos, n, pattern, plen);
    if (p == NULL) {
        return 0;
    }
    (*matches)[0] = (size_t)(p - line);
    (*matches)[1] = plen;
    return 1;
}

static int ap_own_prefix(const char *line, size_t len);
static size_t ap_group_end(const char *line, size_t pos, size_t len);

// the fields of an Apache line after ' ModSecurity:' (toffset); it returns 1
// if the line can't be parsed
static int parse_apache_part(char *line, size_t toffset, size_t len, logdata *l, size_t fieldend) {
    loglinetype t = LOG_TYPE_APACHE;
    size_t matches[2];
    int mcnt;

    // catch the [client ...] field, or [remote ...] (it can be a proxy) if there
    // is no [client ...]; its first possible position is 65, and it's in the
    // prefix of Apache, before ' ModSecurity:' (toffset - 13), not in the
    // message. A prefix that names the module of ModSecurity can be shorter, so
    // there it's the first one of the prefix: that has the port, the second one
    // is of mod_security2
    size_t prefixlen = toffset - 13;
    size_t from = ap_own_prefix(line, prefixlen) ? 0 : 65;
    size_t window = (prefixlen > from) ? prefixlen - from : 0;
    memset(matches, '\0', sizeof(size_t)*2);
    mcnt = find_in_window(line, from, window, len, "[client ", 8, &matches);
    if (mcnt != 1) {
        mcnt = find_in_window(line, from, window, len, "[remote ", 8, &matches);
    }
    if (mcnt != 1) {
        set_error(l, "Can't find [client] or [remote] field!", 0, len);
        return 1;
    }
    size_t pos = matches[0] + matches[1];

    // the value ends at the ']' of the group; '[ADDR]:PORT' with a link-local
    // address, the longest name of an interface (15 bytes) and a port of 5
    // digits just fits
    size_t end = ap_group_end(line, matches[0], len);
    size_t ci = 0;
    size_t k = pos;
    char client[50];
    while(k < end && ci < sizeof(client)-1) {
        client[ci++] = line[k++];
    }
    if (k < end) {
        set_error(l, "[client] field is truncated!", pos, k);
        ci = utf8_cut_len(client, ci, line[k]);
    }
    client[ci] = '\0';
    l->log_client = mscl_stradd(l, client, ci);

    //ap_log_msg_type log_msg_type;
    memset(matches, '\0', sizeof(size_t)*2);
    // order of most frequent patterns:
    // "Warning" - Warning. Pattern match...
    // "Access" - Access denied with code...
    // "Request" - Request body (Content-Length) is larger
    // "Rule" - Rule 7fxx ... - Execution error - PCRE limits exceeded (-8)
    // based on next substring it determines what do we have to look for

    // structure of Warning and Access lines are the same
    // the class is at the start of the message: in the first few bytes after
    // ' ModSecurity:' (MSG_START_WINDOW: the pattern, and room for a ' ' and a
    // character before it), not anywhere in it, eg. in the [uri]
    mcnt = find_in_window(line, toffset, MSG_START_WINDOW(8), fieldend, "Warning.", 8, &matches);
    if (mcnt == 0) {
        mcnt = find_in_window(line, toffset, MSG_START_WINDOW(6), fieldend, "Access", 6, &matches);
    }
    else {
        l->log_entry_class = LOGMSG_WARNING;
    }
    if (mcnt == 1 && toffset == matches[0]-1) {
        int regular_ok = parse_regular(line, &toffset, l, LOG_TYPE_APACHE, fieldend, len);
        if (l->log_entry_class == LOGMSG_UNKNOWN) {
            l->log_entry_class = LOGMSG_ACCDENIED;
        }
        // only safe to parse the warning message if parse_regular()
        // actually found the '[file ...]' field and set
        // l->log_modsec_msg / l->log_modsec_msg_length; otherwise
        // log_modsec_msg_length stays 0 and the size_t arithmetic in
        // parse_ap_warning_message() underflows, causing an
        // out-of-bounds access (segfault).
        if (regular_ok == 0 && l->log_entry_class == LOGMSG_WARNING) {
            parse_ap_warning_message(l);
        }
    }
    else {
        mcnt = find_in_window(line, toffset, MSG_START_WINDOW(4), fieldend, "Rule", 4, &matches);
        if (mcnt == 1) {
            l->log_entry_class = LOGMSG_ERROR;
            parse_rule_error(line, &toffset, l, LOG_TYPE_APACHE, fieldend);
        }
        else {
            mcnt = find_in_window(line, toffset, MSG_START_WINDOW(12), fieldend, "Request body", 12,
                                  &matches);
            if (mcnt == 1) {
                l->log_entry_class = LOGMSG_REQBODY;
                size_t offs = toffset;
                size_t hostpos = 0;
                parse_tail(t, line, &offs, l, &hostpos, fieldend, fieldend);
                if (hostpos > 0) {
                    // the message is before [hostname]
                    set_modsec_msg(line, toffset, hostpos-1, l);
                }
            }
            else {
                mcnt = find_in_window(line, toffset, MSG_START_WINDOW(9), fieldend, "Audit log", 9,
                                      &matches);
                if (mcnt == 1) {
                    l->log_entry_class = LOGMSG_AUDITLOG;
                    size_t offs = toffset;
                    size_t hostpos = 0;
                    parse_tail(t, line, &offs, l, &hostpos, fieldend, fieldend);
                    if (hostpos > 0) {
                        // the message is before [hostname]
                        set_modsec_msg(line, toffset, hostpos-1, l);
                    }
                }
            }
        }
    }

    return 0;
}

// the position of ' ModSecurity:' is checked from here, the prefix of the server
static size_t modsec_offset(loglinetype t) {
    // Apache: [Thu Sep 22 14:51:12.636955 2022] [security2:info] [pid 1:tid 1] [client 1.2.3.4:1]
    // Nginx:  2022/12/20 17:04:13 [info] 1#1: *1
    return (t == LOG_TYPE_APACHE) ? 90 : 30;
}

// a line of len bytes is too short to have ' ModSecurity:' after the prefix;
// not for an Apache line that names the module of ModSecurity (ap_own_prefix())
static int too_short_for_marker(size_t len, loglinetype t) {
    return len <= modsec_offset(t) + 13;
}


// the number of the digits of line from pos (not after len)
static size_t count_digits(const char *line, size_t pos, size_t len) {
    size_t k = pos;
    while (k < len && line[k] >= '0' && line[k] <= '9') {
        k++;
    }
    return k - pos;
}

// nginx writes a line of its error log as
//   YYYY/MM/DD HH:MM:SS [LEVEL] PID#TID: [*CID ]MESSAGE
// (ngx_log_error_core(), src/core/ngx_log.c), and the message of the
// ModSecurity connector starts with 'ModSecurity:', or with
// '[client ADDR] ModSecurity:' (the log of a disruptive action). Anywhere else
// ' ModSecurity:' is a text of another message; a message of the server can
// quote text chosen by the client (eg. the path or the Referer).
// The position of the ' ' before this 'ModSecurity:', or len
static size_t ngx_marker(const char *line, size_t len) {
    static const char date[] = "0000/00/00 00:00:00 [";
    size_t k, n;

    if (len < sizeof(date) - 1) {
        return len;
    }
    // '0' stands for any digit
    for (k = 0; k < sizeof(date) - 1; k++) {
        if (date[k] == '0' ? count_digits(line, k, k+1) == 0 : line[k] != date[k]) {
            return len;
        }
    }
    // LEVEL
    while (k < len && line[k] >= 'a' && line[k] <= 'z') {
        k++;
    }
    if (len - k < 2 || line[k] != ']' || line[k+1] != ' ') {
        return len;
    }
    k += 2;
    // PID#TID:
    n = count_digits(line, k, len);
    k += n;
    if (n == 0 || k >= len || line[k] != '#') {
        return len;
    }
    k++;
    n = count_digits(line, k, len);
    k += n;
    if (n == 0 || k >= len || line[k] != ':') {
        return len;
    }
    k++;
    // *CID, there is none if the message isn't about a connection
    if (len - k > 2 && line[k] == ' ' && line[k+1] == '*') {
        n = count_digits(line, k+2, len);
        if (n > 0) {
            k += 2 + n;
        }
    }
    // [client ADDR]
    if (len - k > 9 && memcmp(line + k, " [client ", 9) == 0) {
        n = k + 9;
        while (n < len && line[n] != ' ' && line[n] != ']') {
            n++;
        }
        if (n > k + 9 && n < len && line[n] == ']') {
            k = n + 1;
        }
    }
    if (len - k < 13 || memcmp(line + k, " ModSecurity:", 13) != 0) {
        return len;
    }
    return k;
}

// the position after ' FILE(LINE):' at pos, or pos if there isn't one there
// (%F of ErrorLogFormat)
static size_t ap_skip_source(const char *line, size_t pos, size_t len) {
    size_t k = pos + 1, n;

    if (pos >= len || line[pos] != ' ') {
        return pos;
    }
    while (k < len && ((line[k] >= 'a' && line[k] <= 'z') || (line[k] >= 'A' && line[k] <= 'Z')
                       || (line[k] >= '0' && line[k] <= '9') || line[k] == '_' || line[k] == '-' || line[k] == '.'
                       || line[k] == '/')) {
        k++;
    }
    if (k == pos + 1 || k >= len || line[k] != '(') {
        return pos;
    }
    n = count_digits(line, k + 1, len);
    k += 1 + n;
    if (n == 0 || len - k < 2 || line[k] != ')' || line[k+1] != ':') {
        return pos;
    }
    return k + 2;
}

// the position after ' (CODE)TEXT:' at pos, or pos if there isn't one there
// (%E of ErrorLogFormat, the status of the system)
static size_t ap_skip_status(const char *line, size_t pos, size_t len) {
    size_t k, n;

    if (len - pos < 2 || line[pos] != ' ' || line[pos+1] != '(') {
        return pos;
    }
    n = count_digits(line, pos + 2, len);
    k = pos + 2 + n;
    if (n == 0 || k >= len || line[k] != ')') {
        return pos;
    }
    while (k < len && line[k] != ':' && line[k] != '[' && line[k] != ']') {
        k++;
    }
    return (k < len && line[k] == ':') ? k + 1 : pos;
}

// the position after '[ADDR]' or '[ADDR]:PORT' at pos, or pos if there isn't one
// there: an IPv6 address as %{b}a of ErrorLogFormat writes it
// (log_formatted_address(), server/log.c). The name of the interface follows a
// link-local address (fe80::1%eth0, apr_sockaddr_ip_get())
static size_t ap_skip_ipv6(const char *line, size_t pos, size_t len) {
    size_t k = pos + 1, n = 0;
    char addr[46] = {0};            // INET6_ADDRSTRLEN
    unsigned char bin[16];

    while (k < len && n < sizeof(addr)-1 && line[k] != ']' && line[k] != '%' && line[k] != '\0') {
        addr[n++] = line[k++];
    }
    if (inet_pton(AF_INET6, addr, bin) != 1) {
        return pos;
    }
    if (k < len && line[k] == '%') {
        n = ++k;
        while (k < len && ((line[k] >= 'a' && line[k] <= 'z') || (line[k] >= 'A' && line[k] <= 'Z')
                           || (line[k] >= '0' && line[k] <= '9') || line[k] == '_' || line[k] == '-'
                           || line[k] == '.')) {
            k++;
        }
        if (k == n) {
            return pos;
        }
    }
    if (k >= len || line[k] != ']') {
        return pos;
    }
    k++;
    n = count_digits(line, k + 1, len);
    return (n > 0 && line[k] == ':') ? k + 1 + n : k;
}

// the position of the ']' that ends the group whose '[' is at pos, or len if
// its end isn't certain: only the '[' of one IPv6 address can be in a group,
// right before its end
static size_t ap_group_end(const char *line, size_t pos, size_t len) {
    size_t k = pos + 1;

    while (k < len && line[k] != ']' && line[k] != '[') {
        k++;
    }
    if (k < len && line[k] == '[') {
        k = ap_skip_ipv6(line, k, len);
    }
    return (k < len && line[k] == ']') ? k : len;
}

// a group of n bytes (without the '[' and ']') as 'MODULE:LEVEL': 0 if it isn't
// one, 1 if MODULE is ModSecurity, 2 if it's another module. MODULE is the name
// of a module of Apache without '_module' (a C identifier), LEVEL is a level
// name of Apache (priorities[], server/log.c). mod_security2 is 'security2',
// the connector of libmodsecurity3 is 'security3'; a message without a module
// is '[:error]' ('[-:error]' with %-m), and '[error]' on Apache 2.2.
static int ap_module_group(const char *s, size_t n) {
    static const char levels[][8] = {
        "emerg", "alert", "crit", "error", "warn", "notice", "info", "debug",
        "trace1", "trace2", "trace3", "trace4", "trace5", "trace6", "trace7", "trace8"
    };
    size_t k = 0, i;

    while (k < n && ((s[k] >= 'a' && s[k] <= 'z') || (s[k] >= 'A' && s[k] <= 'Z') || s[k] == '_'
                     || (k > 0 && s[k] >= '0' && s[k] <= '9'))) {
        k++;
    }
    if (k == 0 || k >= n || s[k] != ':') {
        return 0;
    }
    for (i = 0; i < sizeof(levels) / sizeof(levels[0]); i++) {
        if (strlen(levels[i]) == n - k - 1 && memcmp(s + k + 1, levels[i], n - k - 1) == 0) {
            return (k == 9 && (memcmp(s, "security2", 9) == 0 || memcmp(s, "security3", 9) == 0)) ? 1 : 2;
        }
    }
    return 0;
}

// 1 if the prefix (the first len bytes of line) names the module of ModSecurity
// in its first or second group, and has a [client] (or [remote]) field
static int ap_own_prefix(const char *line, size_t len) {
    size_t k = 0;
    int own = 0;

    for (int i = 0; i < 2 && !own && k < len && line[k] == '['; i++) {
        size_t e = ap_group_end(line, k, len);
        if (e == len) {
            return 0;
        }
        own = ap_module_group(line + k + 1, e - k - 1) == 1;
        k = e + 2;
    }
    // a run of groups: '[client ' can be at the beginning of the line too
    return own && (memcmp(line, "[client ", 8) == 0 || memcmp(line, "[remote ", 8) == 0
                   || mscl_find(line, len, " [client ", 9) != NULL || mscl_find(line, len, " [remote ", 9) != NULL);
}

// Apache writes the prefix of its error log as set by ErrorLogFormat, by
// default
//   [DATE] [MODULE:LEVEL] [pid PID:tid TID] [client ADDR:PORT] MESSAGE
// and the message of mod_security2 starts with '[client ADDR] ModSecurity:'
// (or with 'ModSecurity:'). So ' ModSecurity:' has to follow a run of '[...]'
// groups that starts at the beginning of the line; only the source file and the
// status of the system, which have no brackets, can be between them. Anywhere
// else it's a text of another message; a message of the server can quote text
// chosen by the client (eg. the path or the Referer). A '[' in a group makes
// its end uncertain, such a line isn't accepted (except the one of an IPv6
// address, see ap_group_end()).
// Another module can write text of the client as its whole message (eg.
// error_log() of PHP), then the run looks right. So a '[MODULE:LEVEL]' group of
// another module makes it not a ModSecurity line. By default it's the group
// after the date, but ErrorLogFormat can put it anywhere, so every group of the
// run is checked: one of another module is enough, even next to a
// '[security2:error]' (that's a copy in the message, the server writes its own
// group before the message). '[MODULE] [LEVEL]' isn't recognised: it can't be
// told apart from '[SERVER] [LEVEL]' (%v, eg. '[localhost] [error]').
// The position of the ' ' before this 'ModSecurity:', or len; other is set to 1
// if the line names another module
static size_t ap_marker(const char *line, size_t len, int *other) {
    size_t k = 0;

    if (len == 0 || line[0] != '[') {
        return len;
    }
    for (;;) {
        // line[k] is the '[' of a group
        size_t e = ap_group_end(line, k, len);
        if (e == len) {
            return len;
        }
        if (ap_module_group(line + k + 1, e - k - 1) == 2) {
            *other = 1;
            return len;
        }
        k = ap_skip_source(line, e + 1, len);
        k = ap_skip_status(line, k, len);
        if (len - k >= 13 && memcmp(line + k, " ModSecurity:", 13) == 0) {
            return k;
        }
        if (len - k < 2 || line[k] != ' ' || line[k+1] != '[') {
            return len;
        }
        k++;
    }
}

// the position of ' ModSecurity:' in the first len bytes of line, or len if it
// isn't a ModSecurity line, or it's too short: only the one right after the
// prefix of the server counts (ap_marker(), ngx_marker()), and on Apache it
// can't be before modsec_offset() if the prefix doesn't name the module of
// ModSecurity (without a module name a short message of another module can't
// be told apart); parse_copy() and the rejected lines (reject_line()) use
// it, so they decide the same way.
// If there is a ' ModSecurity:' in the line, but it isn't accepted, a warning is
// added: the line can be a rule hit, eg. with a syslog header before the
// prefix, and the caller has to know that it isn't read
static size_t modsec_marker(const char *line, size_t len, loglinetype t, logdata *l) {
    size_t offset = modsec_offset(t);
    int tooshort = too_short_for_marker(len, t);
    int other = 0;
    size_t pos;

    if (t == LOG_TYPE_NGINX) {
        pos = tooshort ? len : ngx_marker(line, len);
    }
    else {
        pos = ap_marker(line, len, &other);
        if (pos < len && !ap_own_prefix(line, pos) && (pos < offset || tooshort)) {
            pos = len;
        }
    }
    if (pos < len || tooshort) {
        return pos;
    }
    const char *p = mscl_find(line + offset, len - offset, " ModSecurity:", 13);
    if (p != NULL) {
        pos = (size_t)(p - line);
        set_warning(l, other ? "' ModSecurity:' is in the line of another Apache module, it isn't used"
                             : "' ModSecurity:' isn't right after the prefix of the server, it isn't used",
                    pos, pos + 13);
    }
    return len;
}

// empties the pools, and sets every field to an empty string (parse() has
// cleared the counters and the flags)
static void init_logdata(logdata *l) {
    l->lineerrpool.currptr = l->lineerrpool.pool;
    l->lineerrpool.offset = 0;

    l->datapool.currptr = l->datapool.pool;
    l->datapool.offset = 0;

    // initialize string pointers with an empty string
    // the timestamp is a double (log_date_timestamp), its place in fields[]
    // isn't used: an empty string too, so a caller can walk the whole array
    l->fields[LOGFIELD_LOG_DATE_TIMESTAMP] = mscl_emptystr;
    l->log_date_iso               = mscl_stradd(l, "", 0);
    l->log_client                 = mscl_stradd(l, "", 0);
    l->log_modsec_msg             = mscl_stradd(l, "", 0);
    l->log_modsec_reason          = mscl_stradd(l, "", 0);
    l->log_modsec_operator        = mscl_stradd(l, "", 0);
    l->log_modsec_operand         = mscl_stradd(l, "", 0);
    l->log_modsec_target_name     = mscl_stradd(l, "", 0);
    l->log_modsec_target_value    = mscl_stradd(l, "", 0);
    l->log_modsec_process_error   = mscl_stradd(l, "", 0);
    l->log_rule_file              = mscl_stradd(l, "", 0);
    l->log_rule_line              = mscl_stradd(l, "", 0);
    l->log_rule_id                = mscl_stradd(l, "", 0);
    l->log_rule_rev               = mscl_stradd(l, "", 0);
    l->log_rule_msg               = mscl_stradd(l, "", 0);
    l->log_rule_data              = mscl_stradd(l, "", 0);
    l->log_rule_severity          = mscl_stradd(l, "", 0);
    l->log_rule_version           = mscl_stradd(l, "", 0);
    l->log_rule_maturity          = mscl_stradd(l, "", 0);
    l->log_rule_accuracy          = mscl_stradd(l, "", 0);
    l->log_rule_tags              = mscl_stradd(l, "", 0);
    l->log_hostname               = mscl_stradd(l, "", 0);
    l->log_uri                    = mscl_stradd(l, "", 0);
    l->log_unique_id              = mscl_stradd(l, "", 0);
    l->log_server                 = mscl_stradd(l, "", 0);
}

static int parse_copy(char * line, size_t len, loglinetype t, logdata * l) {

    init_logdata(l);
    // parse() has removed the line ending, and terminated the copy

    // first find the " ModSecurity:" string, if exists in the line
    size_t mpos = modsec_marker(line, len, t, l);
    // a short line that isn't a ModSecurity line: 1, without an error
    if (mpos == len && too_short_for_marker(len, t)) {
        return 1;
    }

    l->log_entry_raw_length = len;
    // continue only if it is there
    if (mpos < len) {
        l->entry_is_modsecline = 1;
        // the fields are parsed only in the ModSecurity part: the line is
        // terminated before the server's context until then (strstr() needs
        // it), see modsec_part_end(), and the parsers get its end (fieldend);
        // log_entry_raw_length is the length of the whole line all the time
        modsec_part part = modsec_part_end(line, mpos + 13, len, t);
        size_t partend = part.fieldend;
        if (part.ambiguous) {
            // the line is parsed until the first candidate, but only the class
            // and the message are used, see below
            set_error(l, "Ambiguous end of the ModSecurity part, the fields aren't used!", part.ctxpos, len);
        }
        char partendchr = line[partend];
        line[partend] = '\0';
        // a message has one [file] and one [id]: more of them mean fakes (in
        // the message, or in the [uri] of libmodsecurity3), eg. on a line that
        // nginx cut right after a fake context, so that one is its only
        // candidate, and no field follows it
        // (the end of the part is still trusted, so is the context after it)
        field_counts fc = count_fields(line + mpos + 13);
        int fakefields = 0;
        if (!part.ambiguous && (fc.file > 1 || fc.id > 1)) {
            fakefields = 1;
            set_error(l, "More [file] or [id] fields in the ModSecurity part, the fields aren't used!", mpos + 13,
                      partend);
        }
        // the same for the other fields of the rule: libmodsecurity3 writes
        // [msg] without escaping (a macro in it can expand to a text of the
        // client), and its older versions [data] too, so eg. a fake
        // ' [line "1"]' there would replace the real one, and the real fields
        // before it would be read as the value of [file]
        else if (!part.ambiguous && fc.repeated) {
            fakefields = 1;
            set_error(l, "A field of the rule is repeated in the ModSecurity part, the fields aren't used!", mpos + 13,
                      partend);
        }
        // Nginx cut the line: the variable name and the matched value of
        // libmodsecurity3 aren't escaped before 3.0.18, so a long value with fake fields
        // and a fake context in it can push the real ones after the cut
        if (t == LOG_TYPE_NGINX && ngx_line_cut(len)) {
            set_error(l, "The line was cut by Nginx, the fields can be missing or fakes!", 0, len);
        }
        if (t == LOG_TYPE_APACHE) {
            parse_date_apache(line, l);
        }
        else if (t == LOG_TYPE_NGINX) {
            parse_date_nginx(line, l);
        }
        // continue from the position
        // toffset points here:
        // '... ModSecurity: '
        //              ~~~^
        size_t toffset = mpos + 13;
        size_t msgpos = toffset;
        int rc = 0;
        if (t == LOG_TYPE_APACHE) {
            rc = parse_apache_part(line, toffset, len, l, partend);
        }
        else {
            parse_regular(line, &toffset, l, LOG_TYPE_NGINX, partend, len);
        }

        // the context is parsed on the whole line
        line[partend] = partendchr;
        // libmodsecurity3 writes [hostname] (the Host header) and [uri] without
        // escaping the '"', so a fake '[hostname "' or '[uri "' can be in the
        // message or in the other one, eg. [uri "/a[hostname "evil"] [uri
        // "/fake"]: if the ModSecurity part has more than one of them, the
        // line is broken, and the two values aren't used ([unique_id] is
        // still found, its value never contains a '"')
        if (fc.hostname > 1 || fc.uri > 1) {
            set_error(l, "Ambiguous [hostname] or [uri] field, the values aren't used!", 0, partend);
            l->log_hostname = mscl_emptystr;
            l->log_uri = mscl_emptystr;
        }
        if (part.ambiguous || fakefields) {
            // the fields of the rule and the tail may be fakes
            for (int f = LOGFIELD_LOG_RULE_FILE; f <= LOGFIELD_LOG_UNIQUE_ID; f++) {
                l->fields[f] = mscl_emptystr;
            }
            l->log_rule_tags_cnt = 0;
            // the message is kept; if the first candidate is in it (no [file]
            // before), it's the text until that
            if (l->log_modsec_msg[0] == '\0' && part.fieldend > msgpos + 1) {
                set_modsec_msg(line, msgpos, part.fieldend, l);
            }
        }
        if (rc != 0) {
            return rc;
        }

        if (t == LOG_TYPE_NGINX) {
            // log_client and log_server
            // a single, not ambiguous candidate is the real context, even if
            // there are more (fake) ', client: ' parts after it
            parse_ngx_context(line, part.ambiguous ? len : part.ctxpos, part.valid,
                              part.candidates == 1 && !part.ambiguous, l);
            // one ', client: ADDR, server: ', but not right after the fields
            // (eg. an unknown text between them): it isn't used, say why
            if (!part.ambiguous && part.valid == 1 && part.ctxpos >= len && !ngx_line_cut(len)) {
                set_warning(l, "client, server: not right after the fields, values not used", 0, len);
            }
            // classify the message only if the nginx context is in the line,
            // after the fields (toffset)
            size_t matches[2];
            int mcnt;
            if (part.lastmarker < len && part.lastmarker >= toffset) {
                // possible messages:
                // 
                // Matched "Operator `OP' with parameter `PARAM' against variable `VARIABLE' (Value: `VALUE' )
                // Access denied with code CODE (phase PHASE). Matched "Operator `OP' with parameter `PARAM' against variable `VARIABLE' (Value: `VALUE' )
                // detected XSS using libinjection.
                // detected SQLi using libinjection.
                memset(&matches, '\0', sizeof(size_t)*2);
                mcnt = find_pattern(l->log_modsec_msg, 0, 8, "Access ", 7, &matches, MATCH_FIRST);
                if (mcnt == 1 && matches[0] == 0) {
                    l->log_entry_class = LOGMSG_ACCDENIED;
                    size_t startpos = matches[0]+matches[1];
                    memset(&matches, '\0', sizeof(size_t)*2);
                    mcnt = find_pattern(l->log_modsec_msg, startpos, 50, "Matched", 7, &matches, MATCH_FIRST);
                    if (mcnt == 1) {
                        parse_ngx_warning_message(l);
                    }
                }
                else {
                    mcnt = find_pattern(l->log_modsec_msg, 0, 9, "Warning.", 8, &matches, MATCH_FIRST);
                    if (mcnt == 1 && matches[0] == 0) {
                        l->log_entry_class = LOGMSG_WARNING;
                        parse_ngx_warning_message(l);
                    }
                }
            }
            else {
                set_error(l, "Can't find client field!", toffset, len);
            }
        }
    }

    return 0;
}


// a line that isn't parsed: the fields are initialized (empty), the length is
// set, and the error is reported (it makes the line broken); if
// check_modsec, a ModSecurity line is still marked as one, so the caller
// doesn't drop it as an unrelated line
static int reject_line(const char *line, size_t len, loglinetype t, logdata *l, const char *errmsg, size_t errpos,
                       int check_modsec) {
    init_logdata(l);
    l->log_entry_raw_length = len;
    set_error(l, errmsg, errpos, len);
    if (check_modsec) {
        l->entry_is_modsecline = modsec_marker(line, len, t, l) < len;
    }
    return 1;
}

// The parser needs a line terminated with '\0', and it writes the '\0' to
// line[len]. It works on a copy in l->linebuf, so the caller's line isn't
// modified, and it doesn't have to be terminated. The values are stored in the
// data pool, none of them points to the copy.
// The counters, flags and field pointers are cleared first, so the caller can
// reuse the same logdata for every line without clearing it.
int parse (const char * line, size_t len, loglinetype t, logdata * l) {
    memset(l, '\0', offsetof(logdata, datapool));
    // the line ending doesn't count in the limit: remove it before the check
    // (parse_copy() removes the same characters)
    while (len > 0 && (line[len-1] == '\0' || line[len-1] == '\n' || line[len-1] == '\r')) {
        len--;
    }
    if (t != LOG_TYPE_APACHE && t != LOG_TYPE_NGINX) {
        return reject_line(line, len, LOG_TYPE_APACHE, l, "Unknown log type!", 0, 0);
    }
    if (len >= sizeof(l->linebuf)) {
        return reject_line(line, len, t, l, "The line is too long, it can't be parsed!", 0, 1);
    }
    // the parser works on a '\0' terminated string, it would stop at a '\0' in
    // the line: such a line isn't parsed either, the same way as a too long one
    const char *nul = memchr(line, '\0', len);
    if (nul != NULL) {
        return reject_line(line, len, t, l, "The line contains a NUL character, it can't be parsed!",
                           (size_t)(nul - line), 1);
    }

    memcpy(l->linebuf, line, len);
    l->linebuf[len] = '\0';

    return parse_copy(l->linebuf, len, t, l);
}

// parse() for a line of linelen bytes, where len comes from the caller (eg. a
// script): if it's bigger than the line, the whole line is parsed (parse()
// never reads after its end), and an error is added
int parse_checked (const char * line, size_t linelen, size_t len, loglinetype t, logdata * l) {
    if (len <= linelen) {
        return parse(line, len, t, l);
    }
    parse(line, linelen, t, l);
    char msg[128];
    snprintf(msg, sizeof(msg), "The given length (%zu) is bigger than the line (%zu bytes)!", len, linelen);
    set_error(l, msg, linelen, len);
    return 1;
}
