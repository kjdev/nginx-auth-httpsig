/*
 * Copyright (c) Tatsuya Kamijo
 * Copyright (c) Bengo4.com, Inc.
 *
 * ngx_auth_httpsig_directory.c - host allow-list normalization/matching
 * and Cache-Control-derived TTL clamping for the dynamic key
 * directory. No nginx string helpers beyond ngx_core primitives are
 * assumed (ngx_atoi/ngx_strlchr are deliberately not used, so this
 * file also builds against the unit-test shim).
 */

#include <ngx_config.h>
#include <ngx_core.h>

#include "ngx_auth_httpsig_directory.h"
#include "ngx_auth_httpsig_str.h"


/* Leaves three orders of magnitude of headroom below the largest
 * representable time_t, so "value = value * 10 + digit" can never
 * itself overflow (signed overflow is undefined behavior) even on the
 * step that reaches the cap. */
#define NGX_AUTH_HTTPSIG_TTL_PARSE_CAP \
        ((time_t) (NGX_MAX_INT_T_VALUE / 1000))


static ngx_flag_t ngx_auth_httpsig_directory_is_host_char(u_char c);
static ngx_flag_t ngx_auth_httpsig_directory_is_ipv6_char(u_char c);
static ngx_flag_t ngx_auth_httpsig_directory_is_port_suffix(
    const u_char *p, size_t len);
static void ngx_auth_httpsig_directory_trim(ngx_str_t *s);
static ngx_flag_t ngx_auth_httpsig_directory_token_is(
    const ngx_str_t *token, const char *name);
static time_t ngx_auth_httpsig_directory_parse_uint(u_char *p, size_t len,
    size_t *consumed);
static ngx_int_t ngx_auth_httpsig_directory_parse_directive(
    const ngx_str_t *token, const char *name, time_t *value);
static ngx_flag_t ngx_auth_httpsig_directory_media_type_matches(
    const ngx_str_t *type, const ngx_str_t *media_type);
static void ngx_auth_httpsig_directory_apply_directive(
    const ngx_str_t *token, ngx_flag_t *forbid, ngx_flag_t *have_maxage,
    time_t *maxage_val, ngx_flag_t *have_smaxage, time_t *smaxage_val);


ngx_int_t
ngx_auth_httpsig_directory_normalize_host(ngx_pool_t *pool,
    const ngx_str_t *in, ngx_str_t *out,
    ngx_auth_httpsig_host_reason_t *reason)
{
    u_char *p;
    size_t i, len;

    if (pool == NULL || in == NULL || out == NULL) {
        return NGX_ERROR;
    }

    if (in->len == 0) {
        if (reason != NULL) {
            *reason = NGX_AUTH_HTTPSIG_HOST_EMPTY;
        }

        return NGX_ERROR;
    }

    p = in->data;

    for (i = 0; i + 3 <= in->len; i++) {
        if (p[i] == ':' && p[i + 1] == '/' && p[i + 2] == '/') {
            if (reason != NULL) {
                *reason = NGX_AUTH_HTTPSIG_HOST_HAS_SCHEME;
            }

            return NGX_ERROR;
        }
    }

    for (i = 0; i < in->len; i++) {
        if (p[i] == '*') {
            if (reason != NULL) {
                *reason = NGX_AUTH_HTTPSIG_HOST_WILDCARD;
            }

            return NGX_ERROR;
        }
    }

    i = 0;

    if (p[0] == '[') {
        i = 1;

        while (i < in->len && p[i] != ']') {
            if (!ngx_auth_httpsig_directory_is_ipv6_char(p[i])) {
                if (reason != NULL) {
                    *reason = NGX_AUTH_HTTPSIG_HOST_INVALID_CHAR;
                }

                return NGX_ERROR;
            }

            i++;
        }

        if (i >= in->len || i == 1) {
            if (reason != NULL) {
                *reason = NGX_AUTH_HTTPSIG_HOST_INVALID_CHAR;
            }

            return NGX_ERROR;
        }

        i++;
    }

    for (; i < in->len; i++) {
        if (!ngx_auth_httpsig_directory_is_host_char(p[i])) {
            if (reason != NULL) {
                *reason = NGX_AUTH_HTTPSIG_HOST_INVALID_CHAR;
            }

            return NGX_ERROR;
        }
    }

    len = in->len;

    out->data = ngx_pnalloc(pool, len);
    if (out->data == NULL) {
        return NGX_ERROR;
    }

    for (i = 0; i < len; i++) {
        out->data[i] = ngx_tolower(p[i]);
    }

    out->len = len;

    /* The default HTTPS port carries no matching information (this
     * fetch path is HTTPS-only); ":8443" and other
     * non-default ports are left intact. */
    if (out->len > 4 && ngx_memcmp(out->data + out->len - 4, ":443", 4) == 0) {
        out->len -= 4;
    }

    return NGX_OK;
}


void
ngx_auth_httpsig_directory_hostname(const ngx_str_t *host, ngx_str_t *out)
{
    u_char *p;
    size_t i;

    out->data = host->data;
    out->len = host->len;

    if (host->len == 0) {
        return;
    }

    p = host->data;

    if (p[0] == '[') {
        for (i = 1; i < host->len; i++) {
            if (p[i] == ']') {
                break;
            }
        }

        if (i == host->len) {
            /* No closing bracket: not a well-formed
             * normalize_host() result, so leave `out` as the
             * unchanged input rather than guessing. */
            return;
        }

        i++;

        /* Only a well-formed ":<digits>" (or nothing) may follow the
         * closing bracket; anything else means `host` was not
         * produced by normalize_host(), so leave it unchanged rather
         * than guessing which prefix is the real hostname. */
        if (i == host->len
            || ngx_auth_httpsig_directory_is_port_suffix(p + i,
                                                         host->len - i))
        {
            out->len = i;
        }

        return;
    }

    for (i = 0; i < host->len; i++) {
        if (p[i] == ':') {
            if (ngx_auth_httpsig_directory_is_port_suffix(p + i,
                                                          host->len - i))
            {
                out->len = i;
            }

            return;
        }
    }
}


/* Reports whether [p, p + len) is ":" followed by one or more digits. */
static ngx_flag_t
ngx_auth_httpsig_directory_is_port_suffix(const u_char *p, size_t len)
{
    size_t i;

    if (len < 2 || p[0] != ':') {
        return 0;
    }

    for (i = 1; i < len; i++) {
        if (p[i] < '0' || p[i] > '9') {
            return 0;
        }
    }

    return 1;
}


ngx_flag_t
ngx_auth_httpsig_directory_prefix_ok(const ngx_str_t *prefix)
{
    size_t i, seg;

    if (prefix == NULL || prefix->len == 0 || prefix->data[0] != '/') {
        return 0;
    }

    for (i = 0; i < prefix->len; i++) {
        u_char c = prefix->data[i];

        if (c <= ' ' || c >= 0x7f || c == '%' || c == '?' || c == '#'
            || c == '\\' || c == ';')
        {
            return 0;
        }
    }

    for (i = 1; i <= prefix->len; ) {
        seg = i;

        while (i < prefix->len && prefix->data[i] != '/') {
            i++;
        }

        if ((i - seg == 1 && prefix->data[seg] == '.')
            || (i - seg == 2 && prefix->data[seg] == '.'
                && prefix->data[seg + 1] == '.'))
        {
            return 0;
        }

        i++;
    }

    return 1;
}


ngx_flag_t
ngx_auth_httpsig_directory_allowed(const ngx_array_t *allow,
    const ngx_str_t *host, const ngx_str_t *path, ngx_flag_t well_known)
{
    ngx_str_t *entries;
    ngx_uint_t i;
    size_t j, host_len;
    u_char *e;

    if (allow == NULL || allow->nelts == 0 || host == NULL || path == NULL) {
        return 0;
    }

    for (j = 0; j < path->len; j++) {
        if (path->data[j] == '?') {
            return 0;
        }
    }

    entries = allow->elts;

    for (i = 0; i < allow->nelts; i++) {
        e = entries[i].data;

        for (host_len = 0; host_len < entries[i].len; host_len++) {
            if (e[host_len] == '/') {
                break;
            }
        }

        if (host_len != host->len || ngx_memcmp(e, host->data, host_len) != 0) {
            continue;
        }

        if (host_len == entries[i].len) {
            if (well_known) {
                return 1;
            }

            continue;
        }

        e += host_len;
        j = entries[i].len - host_len;

        if (path->len >= j
            && ngx_memcmp(path->data, e, j) == 0
            && (path->len == j || e[j - 1] == '/' || path->data[j] == '/'))
        {
            return 1;
        }
    }

    return 0;
}


/*
 * Applies one Cache-Control token's effect to the running ttl state.
 * Factored out of ngx_auth_httpsig_directory_ttl() so the
 * parse_directive() calls sit at one indent level instead of three,
 * which is what pushed uncrustify into wrapping "&smaxage_val" onto
 * its own line and made it misreadable as "&&".
 */
static void
ngx_auth_httpsig_directory_apply_directive(const ngx_str_t *token,
    ngx_flag_t *forbid, ngx_flag_t *have_maxage, time_t *maxage_val,
    ngx_flag_t *have_smaxage, time_t *smaxage_val)
{
    if (ngx_auth_httpsig_directory_token_is(token, "no-store")
        || ngx_auth_httpsig_directory_token_is(token, "no-cache")
        || ngx_auth_httpsig_directory_token_is(token, "private"))
    {
        *forbid = 1;

    } else if (ngx_auth_httpsig_directory_parse_directive(token, "s-maxage",
                                                          smaxage_val)
               == NGX_OK)
    {
        *have_smaxage = 1;

    } else if (ngx_auth_httpsig_directory_parse_directive(token, "max-age",
                                                          maxage_val)
               == NGX_OK)
    {
        *have_maxage = 1;
    }
}


time_t
ngx_auth_httpsig_directory_ttl(const ngx_str_t *cache_control, time_t age,
    time_t min_ttl, time_t max_ttl)
{
    u_char *p, *end, *tok_start;
    ngx_str_t token;
    ngx_flag_t forbid, have_maxage, have_smaxage;
    time_t maxage_val, smaxage_val, derived, value;

    forbid = 0;
    have_maxage = 0;
    have_smaxage = 0;
    maxage_val = 0;
    smaxage_val = 0;

    if (cache_control != NULL && cache_control->len > 0) {
        p = cache_control->data;
        end = p + cache_control->len;

        while (p < end) {
            tok_start = p;

            while (p < end && *p != ',') {
                p++;
            }

            token.data = tok_start;
            token.len = (size_t) (p - tok_start);
            ngx_auth_httpsig_directory_trim(&token);

            if (token.len > 0) {
                ngx_auth_httpsig_directory_apply_directive(&token, &forbid,
                                                           &have_maxage,
                                                           &maxage_val,
                                                           &have_smaxage,
                                                           &smaxage_val);
            }

            if (p < end) {
                p++;
            }
        }
    }

    /* no-store/no-cache/private and an absent/unparseable max-age all
     * derive the same pre-clamp value: min_ttl is a floor regardless
     * of what the origin claims, not a signal to skip caching,
     * so there is nothing to distinguish here. */
    derived = 0;

    if (have_maxage) {
        derived = maxage_val;
    }

    /* s-maxage wins over max-age regardless of the order the two
     * directives appear in the header. */
    if (have_smaxage) {
        derived = smaxage_val;
    }

    if (forbid) {
        derived = 0;
    }

    value = derived - age;

    if (value < 0) {
        value = 0;
    }

    if (value < min_ttl) {
        value = min_ttl;
    }

    if (value > max_ttl) {
        value = max_ttl;
    }

    return value;
}


static ngx_flag_t
ngx_auth_httpsig_directory_is_host_char(u_char c)
{
    return (c >= 'a' && c <= 'z')
           || (c >= 'A' && c <= 'Z')
           || (c >= '0' && c <= '9')
           || c == '.' || c == '-' || c == ':';
}


static ngx_flag_t
ngx_auth_httpsig_directory_is_ipv6_char(u_char c)
{
    return (c >= '0' && c <= '9')
           || (c >= 'a' && c <= 'f')
           || (c >= 'A' && c <= 'F')
           || c == ':';
}


static void
ngx_auth_httpsig_directory_trim(ngx_str_t *s)
{
    while (s->len > 0 && (*s->data == ' ' || *s->data == '\t')) {
        s->data++;
        s->len--;
    }

    while (s->len > 0
           && (s->data[s->len - 1] == ' ' || s->data[s->len - 1] == '\t'))
    {
        s->len--;
    }
}


static ngx_flag_t
ngx_auth_httpsig_directory_token_is(const ngx_str_t *token, const char *name)
{
    size_t name_len;

    name_len = ngx_strlen(name);

    return token->len == name_len
           && ngx_strncasecmp(token->data, (u_char *) name, name_len) == 0;
}


/* Accepts the configured `media_type` (case-insensitive exact match)
 * as well as bare "application/json", since a key directory is valid
 * JSON served under either content type. */
static ngx_flag_t
ngx_auth_httpsig_directory_media_type_matches(const ngx_str_t *type,
    const ngx_str_t *media_type)
{
    if (type->len == 0) {
        return 0;
    }

    if (media_type != NULL && media_type->len > 0
        && type->len == media_type->len
        && ngx_strncasecmp(type->data, media_type->data, type->len) == 0)
    {
        return 1;
    }

    return ngx_auth_httpsig_directory_token_is(type, "application/json");
}


/* Hand-rolled instead of ngx_atoi(): ngx_atoi() is unavailable in the
 * unit-test shim and, in production, returns NGX_ERROR on overflow,
 * which would send an enormous max-age down the "unparseable" path
 * instead of the "at least max_ttl" path. */
static time_t
ngx_auth_httpsig_directory_parse_uint(u_char *p, size_t len,
    size_t *consumed)
{
    time_t value;
    size_t i;

    value = 0;

    for (i = 0; i < len; i++) {
        if (p[i] < '0' || p[i] > '9') {
            break;
        }

        if (value < NGX_AUTH_HTTPSIG_TTL_PARSE_CAP) {
            value = value * 10 + (p[i] - '0');

        } else {
            value = NGX_AUTH_HTTPSIG_TTL_PARSE_CAP;
        }
    }

    *consumed = i;

    return value;
}


ngx_int_t
ngx_auth_httpsig_directory_check_response(const ngx_str_t *schema,
    ngx_uint_t status, const ngx_str_t *content_type,
    const ngx_str_t *media_type, size_t body_len, size_t max_size,
    ngx_auth_httpsig_fetch_reason_t *reason)
{
    ngx_str_t type;
    size_t i;

    if (schema == NULL || reason == NULL) {
        return NGX_ERROR;
    }

    *reason = NGX_AUTH_HTTPSIG_FETCH_OK;

    if (schema->len != 5 || ngx_strncasecmp(schema->data, (u_char *) "https", 5)
        != 0)
    {
        *reason = NGX_AUTH_HTTPSIG_FETCH_NOT_HTTPS;
        return NGX_DECLINED;
    }

    if (status >= 300 && status <= 399) {
        *reason = NGX_AUTH_HTTPSIG_FETCH_REDIRECT;
        return NGX_DECLINED;
    }

    if (status != 200) {
        *reason = NGX_AUTH_HTTPSIG_FETCH_STATUS;
        return NGX_DECLINED;
    }

    type.data = (content_type != NULL) ? content_type->data : NULL;
    type.len = (content_type != NULL) ? content_type->len : 0;

    for (i = 0; i < type.len; i++) {
        if (type.data[i] == ';') {
            type.len = i;
            break;
        }
    }

    ngx_auth_httpsig_directory_trim(&type);

    if (!ngx_auth_httpsig_directory_media_type_matches(&type, media_type)) {
        *reason = NGX_AUTH_HTTPSIG_FETCH_MEDIA_TYPE;
        return NGX_DECLINED;
    }

    if (body_len > max_size) {
        *reason = NGX_AUTH_HTTPSIG_FETCH_TOO_LARGE;
        return NGX_DECLINED;
    }

    if (body_len == 0) {
        *reason = NGX_AUTH_HTTPSIG_FETCH_EMPTY;
        return NGX_DECLINED;
    }

    return NGX_OK;
}


const char *
ngx_auth_httpsig_directory_reason_name(ngx_auth_httpsig_fetch_reason_t reason)
{
    switch (reason) {
    case NGX_AUTH_HTTPSIG_FETCH_OK:
        return "directory_ok";
    case NGX_AUTH_HTTPSIG_FETCH_NOT_HTTPS:
        return "directory_not_https";
    case NGX_AUTH_HTTPSIG_FETCH_REDIRECT:
        return "directory_redirect";
    case NGX_AUTH_HTTPSIG_FETCH_STATUS:
        return "directory_status";
    case NGX_AUTH_HTTPSIG_FETCH_MEDIA_TYPE:
        return "directory_media_type";
    case NGX_AUTH_HTTPSIG_FETCH_TOO_LARGE:
        return "directory_too_large";
    case NGX_AUTH_HTTPSIG_FETCH_EMPTY:
        return "directory_empty";
    case NGX_AUTH_HTTPSIG_FETCH_NOT_ALLOWED:
        return "agent_not_allowed";
    case NGX_AUTH_HTTPSIG_FETCH_BUSY:
        return "directory_busy";
    case NGX_AUTH_HTTPSIG_FETCH_UNAVAILABLE:
        return "directory_unavailable";
    case NGX_AUTH_HTTPSIG_FETCH_INVALID:
        return "directory_invalid";
    case NGX_AUTH_HTTPSIG_FETCH_FAILED:
        return "directory_failed";
    }

    return "unknown";
}


static ngx_int_t
ngx_auth_httpsig_directory_parse_directive(const ngx_str_t *token,
    const char *name, time_t *value)
{
    size_t name_len, pos, consumed;

    name_len = ngx_strlen(name);

    if (token->len < name_len
        || ngx_strncasecmp(token->data, (u_char *) name, name_len) != 0)
    {
        return NGX_DECLINED;
    }

    pos = name_len;

    while (pos < token->len
           && (token->data[pos] == ' ' || token->data[pos] == '\t'))
    {
        pos++;
    }

    if (pos >= token->len || token->data[pos] != '=') {
        return NGX_DECLINED;
    }

    pos++;

    while (pos < token->len
           && (token->data[pos] == ' ' || token->data[pos] == '\t'))
    {
        pos++;
    }

    *value = ngx_auth_httpsig_directory_parse_uint(token->data + pos,
                                                   token->len - pos,
                                                   &consumed);

    if (consumed == 0) {
        return NGX_DECLINED;
    }

    pos += consumed;

    while (pos < token->len
           && (token->data[pos] == ' ' || token->data[pos] == '\t'))
    {
        pos++;
    }

    if (pos != token->len) {
        return NGX_DECLINED;
    }

    return NGX_OK;
}
