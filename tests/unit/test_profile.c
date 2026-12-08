/*
 * Copyright (c) Tatsuya Kamijo
 * Copyright (c) Bengo4.com, Inc.
 *
 * test_profile.c - coverage for the web-bot-auth profile checks.
 */

#include <ngx_config.h>
#include <ngx_core.h>

#include "ngx_auth_httpsig_profile.h"
#include "test.h"
#include "test_crypto.h"

#include <nxe_jwx.h>

#include <stdarg.h>
#include <stdio.h>


/* A fixed clock so time-window checks are deterministic. */
#define TEST_NOW  1700000000


typedef struct {
    ngx_auth_httpsig_request_t *req;
    ngx_auth_httpsig_keys_t    *keys;
    ngx_str_t                   thumbprint;
    EVP_PKEY                   *pkey;
} profile_fixture_t;


static ngx_str_t
str(const char *s)
{
    ngx_str_t v;

    v.data = (u_char *) s;
    v.len = ngx_strlen(v.data);

    return v;
}


static ngx_str_t
fmt(ngx_pool_t *pool, const char *format, ...)
{
    va_list args;
    int n;
    ngx_str_t out;

    va_start(args, format);
    n = vsnprintf(NULL, 0, format, args);
    va_end(args);

    out.len = (size_t) n;
    out.data = ngx_pnalloc(pool, out.len + 1);

    va_start(args, format);
    vsnprintf((char *) out.data, out.len + 1, format, args);
    va_end(args);

    return out;
}


static void
push_header(ngx_pool_t *pool, ngx_array_t *headers, const ngx_str_t *name,
    const ngx_str_t *value)
{
    ngx_auth_httpsig_header_t *h;

    h = ngx_array_push(headers);
    h->name = *name;
    h->value = *value;
}


/*
 * Builds an ngx_array_t of ngx_str_t out of a NULL-terminated list of
 * C strings, one per Signature-Agent / Signature-Input header line --
 * the shape ngx_auth_httpsig_profile_agent_host(),
 * ngx_auth_httpsig_profile_agent_authority(), and
 * ngx_auth_httpsig_profile_select_label() take.
 */
static ngx_array_t *
lines(ngx_pool_t *pool, ...)
{
    va_list args;
    ngx_array_t *arr;
    const char *s;
    ngx_str_t *v;

    arr = ngx_array_create(pool, 1, sizeof(ngx_str_t));

    va_start(args, pool);

    for (;;) {
        s = va_arg(args, const char *);
        if (s == NULL) {
            break;
        }

        v = ngx_array_push(arr);
        *v = str(s);
    }

    va_end(args);

    return arr;
}


static ngx_int_t
build_fixture(ngx_pool_t *pool, profile_fixture_t *fx)
{
    ngx_str_t jwk, jwks_json;
    nxe_jwx_jwks_t *ref;

    fx->pkey = test_gen_ed25519();
    if (fx->pkey == NULL) {
        return NGX_ERROR;
    }

    jwk = test_jwk_okp(fx->pkey, "Ed25519", 32, NULL, NULL, pool);
    if (jwk.data == NULL) {
        return NGX_ERROR;
    }

    jwks_json = test_jwks_build(&jwk, 1, pool);
    if (jwks_json.data == NULL) {
        return NGX_ERROR;
    }

    if (ngx_auth_httpsig_keys_load_jwks(pool, &jwks_json, NGX_LOG_EMERG,
                                        &fx->keys)
        != NGX_OK)
    {
        return NGX_ERROR;
    }

    ref = nxe_jwx_jwks_parse(&jwks_json, pool);
    if (ref == NULL) {
        return NGX_ERROR;
    }

    if (nxe_jwx_jwks_thumbprint(ref, 0, &fx->thumbprint) != NGX_OK) {
        return NGX_ERROR;
    }

    fx->req = ngx_pcalloc(pool, sizeof(ngx_auth_httpsig_request_t));

    fx->req->method = str("GET");
    fx->req->scheme = str("https");
    fx->req->authority = str("example.com");
    fx->req->path = str("/foo");
    fx->req->has_query = 0;
    fx->req->request_target = str("/foo");
    fx->req->target_defined = 1;
    fx->req->headers = ngx_array_create(pool, 4,
                                        sizeof(ngx_auth_httpsig_header_t));

    return NGX_OK;
}


/*
 * Reconstructs the signature base string for `label` out of
 * `input_text` (a full Signature-Input dictionary value), signs it
 * with `fx->pkey`, and returns a Signature dictionary value carrying
 * just that one label - the only label ngx_auth_httpsig_profile_verify()
 * ever looks up.
 */
static ngx_str_t
sign_label(ngx_pool_t *pool, profile_fixture_t *fx, const ngx_str_t *input_text,
    const char *label)
{
    ngx_auth_httpsig_sfv_dictionary_t *dict;
    const ngx_auth_httpsig_sfv_value_t *value;
    ngx_auth_httpsig_sfv_error_t err;
    ngx_auth_httpsig_sfv_item_t sig_item;
    ngx_auth_httpsig_base_reason_t reason;
    ngx_str_t label_str, base, serialized;
    u_char *sig;
    size_t sig_len;

    label_str = str(label);

    if (ngx_auth_httpsig_sfv_parse_dictionary(pool, input_text, &dict, &err)
        != NGX_OK)
    {
        return str("");
    }

    value = ngx_auth_httpsig_sfv_dict_get(dict, &label_str);
    if (value == NULL
        || value->type != NGX_AUTH_HTTPSIG_SFV_MEMBER_INNER_LIST)
    {
        return str("");
    }

    if (ngx_auth_httpsig_base_build(pool, fx->req, &value->inner_list, &base,
                                    &reason)
        != NGX_OK)
    {
        return str("");
    }

    if (test_sign(fx->pkey, base.data, base.len, &sig, &sig_len, pool)
        != NGX_OK)
    {
        return str("");
    }

    sig_item.bare.type = NGX_AUTH_HTTPSIG_SFV_BYTE_SEQUENCE;
    sig_item.bare.value.data = sig;
    sig_item.bare.value.len = sig_len;
    sig_item.bare.integer = 0;
    sig_item.params = ngx_array_create(pool, 1,
                                       sizeof(ngx_auth_httpsig_sfv_param_t));

    if (ngx_auth_httpsig_sfv_serialize_item(pool, &sig_item, &serialized)
        != NGX_OK)
    {
        return str("");
    }

    return fmt(pool, "%s=%.*s", label, (int) serialized.len,
               (char *) serialized.data);
}


static void
attach_signature(ngx_pool_t *pool, profile_fixture_t *fx,
    const ngx_str_t *input_text, const char *signed_label)
{
    ngx_str_t sig_text;

    sig_text = sign_label(pool, fx, input_text, signed_label);

    push_header(pool, fx->req->headers,
                &(ngx_str_t) ngx_string("signature-input"),
                input_text);
    push_header(pool, fx->req->headers, &(ngx_str_t) ngx_string("signature"),
                &sig_text);
}


static ngx_auth_httpsig_profile_ctx_t
build_ctx(profile_fixture_t *fx)
{
    ngx_auth_httpsig_profile_ctx_t pctx;
    ngx_str_t name;

    name = str("web-bot-auth");

    pctx.profile = ngx_auth_httpsig_profile_get(&name);
    pctx.keys = fx->keys;
    pctx.kid_fallback_keys = NULL;
    pctx.expires_max = pctx.profile->expires_max;
    pctx.max_skew = pctx.profile->max_skew;
    pctx.now = TEST_NOW;
    pctx.agent_legacy_type = 0;

    return pctx;
}


TEST(profile_verify_success){
    profile_fixture_t fx;
    ngx_auth_httpsig_profile_ctx_t pctx;
    ngx_auth_httpsig_signature_t sig;
    ngx_auth_httpsig_result_t result;
    ngx_str_t input_text;

    ASSERT_EQ_INT(NGX_OK, build_fixture(pool, &fx));

    input_text = fmt(pool,
                     "sig1=(\"@target-uri\" \"@authority\");created=%d;expires=%d;"
                     "keyid=\"%.*s\";tag=\"web-bot-auth\"",
                     TEST_NOW - 5, TEST_NOW + 55,
                     (int) fx.thumbprint.len, (char *) fx.thumbprint.data);

    attach_signature(pool, &fx, &input_text, "sig1");

    pctx = build_ctx(&fx);

    ASSERT_EQ_INT(NGX_OK,
                  ngx_auth_httpsig_profile_verify(pool, &pctx, fx.req, &sig,
                                                  &result));
    ASSERT_EQ_INT(NGX_AUTH_HTTPSIG_RESULT_OK, result);
    ASSERT_EQ_INT(0,
                  sig.label.len != 4 || ngx_memcmp(sig.label.data, "sig1", 4));
    ASSERT_EQ_INT(0, sig.agent_host.len);

    ngx_auth_httpsig_keys_free(fx.keys);
    EVP_PKEY_free(fx.pkey);

    return 0;
}


TEST(profile_agent_host_extracts_valid_host){
    profile_fixture_t fx;
    ngx_auth_httpsig_profile_ctx_t pctx;
    ngx_auth_httpsig_signature_t sig;
    ngx_auth_httpsig_result_t result;
    ngx_str_t input_text, agent;

    ASSERT_EQ_INT(NGX_OK, build_fixture(pool, &fx));

    agent = str("\"https://Example.COM:443\"");
    push_header(pool, fx.req->headers,
                &(ngx_str_t) ngx_string("signature-agent"), &agent);

    input_text = fmt(pool,
                     "sig1=(\"@target-uri\" \"@authority\" \"signature-agent\");"
                     "created=%d;expires=%d;keyid=\"%.*s\";tag=\"web-bot-auth\"",
                     TEST_NOW - 5, TEST_NOW + 55,
                     (int) fx.thumbprint.len, (char *) fx.thumbprint.data);

    attach_signature(pool, &fx, &input_text, "sig1");

    pctx = build_ctx(&fx);

    ASSERT_EQ_INT(NGX_OK,
                  ngx_auth_httpsig_profile_verify(pool, &pctx, fx.req, &sig,
                                                  &result));
    ASSERT_EQ_INT(NGX_AUTH_HTTPSIG_RESULT_OK, result);
    ASSERT_STR_EQ(sig.agent_host, "example.com");
    ASSERT_STR_EQ(sig.agent_url,
                  "https://example.com/.well-known/http-message-signatures-directory");

    ngx_auth_httpsig_keys_free(fx.keys);
    EVP_PKEY_free(fx.pkey);

    return 0;
}


TEST(profile_agent_host_rejects_invalid_bytes){
    profile_fixture_t fx;
    ngx_auth_httpsig_profile_ctx_t pctx;
    ngx_auth_httpsig_signature_t sig;
    ngx_auth_httpsig_result_t result;
    ngx_str_t input_text, agent;

    ASSERT_EQ_INT(NGX_OK, build_fixture(pool, &fx));

    agent = str("\"https://a.test,evil\"");
    push_header(pool, fx.req->headers,
                &(ngx_str_t) ngx_string("signature-agent"), &agent);

    input_text = fmt(pool,
                     "sig1=(\"@target-uri\" \"@authority\" \"signature-agent\");"
                     "created=%d;expires=%d;keyid=\"%.*s\";tag=\"web-bot-auth\"",
                     TEST_NOW - 5, TEST_NOW + 55,
                     (int) fx.thumbprint.len, (char *) fx.thumbprint.data);

    attach_signature(pool, &fx, &input_text, "sig1");

    pctx = build_ctx(&fx);

    ASSERT_EQ_INT(NGX_OK,
                  ngx_auth_httpsig_profile_verify(pool, &pctx, fx.req, &sig,
                                                  &result));
    ASSERT_EQ_INT(NGX_AUTH_HTTPSIG_RESULT_OK, result);
    ASSERT_EQ_INT(0, sig.agent_host.len);

    ngx_auth_httpsig_keys_free(fx.keys);
    EVP_PKEY_free(fx.pkey);

    return 0;
}


TEST(profile_agent_host_rejects_oversized_raw_fallback){
    profile_fixture_t fx;
    ngx_auth_httpsig_profile_ctx_t pctx;
    ngx_auth_httpsig_signature_t sig;
    ngx_auth_httpsig_result_t result;
    ngx_str_t input_text, agent, filler;

    ASSERT_EQ_INT(NGX_OK, build_fixture(pool, &fx));

    /*
     * Oversized and unquoted, so it fails to parse as an sf-string and
     * falls back to the raw header bytes. That fallback must still be
     * bounded by NGX_AUTH_HTTPSIG_MAX_SFV_LENGTH rather than relying on
     * nginx's own header size limits.
     */
    filler.len = NGX_AUTH_HTTPSIG_MAX_SFV_LENGTH + 1;
    filler.data = ngx_pnalloc(pool, filler.len);
    ngx_memset(filler.data, 'a', filler.len);

    agent = fmt(pool, "https://%.*s.test/",
                (int) filler.len, (char *) filler.data);
    push_header(pool, fx.req->headers,
                &(ngx_str_t) ngx_string("signature-agent"), &agent);

    input_text = fmt(pool,
                     "sig1=(\"@target-uri\" \"@authority\" \"signature-agent\");"
                     "created=%d;expires=%d;keyid=\"%.*s\";tag=\"web-bot-auth\"",
                     TEST_NOW - 5, TEST_NOW + 55,
                     (int) fx.thumbprint.len, (char *) fx.thumbprint.data);

    attach_signature(pool, &fx, &input_text, "sig1");

    pctx = build_ctx(&fx);

    ASSERT_EQ_INT(NGX_OK,
                  ngx_auth_httpsig_profile_verify(pool, &pctx, fx.req, &sig,
                                                  &result));
    ASSERT_EQ_INT(NGX_AUTH_HTTPSIG_RESULT_OK, result);
    ASSERT_EQ_INT(0, sig.agent_host.len);

    ngx_auth_httpsig_keys_free(fx.keys);
    EVP_PKEY_free(fx.pkey);

    return 0;
}


TEST(profile_agent_host_extracts_bracketed_ipv6){
    profile_fixture_t fx;
    ngx_auth_httpsig_profile_ctx_t pctx;
    ngx_auth_httpsig_signature_t sig;
    ngx_auth_httpsig_result_t result;
    ngx_str_t input_text, agent;

    ASSERT_EQ_INT(NGX_OK, build_fixture(pool, &fx));

    agent = str("\"https://[2001:DB8::1]:443/.well-known/http-message-signatures-directory\"");
    push_header(pool, fx.req->headers,
                &(ngx_str_t) ngx_string("signature-agent"), &agent);

    input_text = fmt(pool,
                     "sig1=(\"@target-uri\" \"@authority\" \"signature-agent\");"
                     "created=%d;expires=%d;keyid=\"%.*s\";tag=\"web-bot-auth\"",
                     TEST_NOW - 5, TEST_NOW + 55,
                     (int) fx.thumbprint.len, (char *) fx.thumbprint.data);

    attach_signature(pool, &fx, &input_text, "sig1");

    pctx = build_ctx(&fx);

    ASSERT_EQ_INT(NGX_OK,
                  ngx_auth_httpsig_profile_verify(pool, &pctx, fx.req, &sig,
                                                  &result));
    ASSERT_EQ_INT(NGX_AUTH_HTTPSIG_RESULT_OK, result);
    ASSERT_STR_EQ(sig.agent_host, "[2001:db8::1]");

    ngx_auth_httpsig_keys_free(fx.keys);
    EVP_PKEY_free(fx.pkey);

    return 0;
}


TEST(profile_agent_host_rejects_invalid_bracketed_bytes){
    profile_fixture_t fx;
    ngx_auth_httpsig_profile_ctx_t pctx;
    ngx_auth_httpsig_signature_t sig;
    ngx_auth_httpsig_result_t result;
    ngx_str_t input_text, agent;

    ASSERT_EQ_INT(NGX_OK, build_fixture(pool, &fx));

    agent = str("\"https://[not,ipv6]/\"");
    push_header(pool, fx.req->headers,
                &(ngx_str_t) ngx_string("signature-agent"), &agent);

    input_text = fmt(pool,
                     "sig1=(\"@target-uri\" \"@authority\" \"signature-agent\");"
                     "created=%d;expires=%d;keyid=\"%.*s\";tag=\"web-bot-auth\"",
                     TEST_NOW - 5, TEST_NOW + 55,
                     (int) fx.thumbprint.len, (char *) fx.thumbprint.data);

    attach_signature(pool, &fx, &input_text, "sig1");

    pctx = build_ctx(&fx);

    ASSERT_EQ_INT(NGX_OK,
                  ngx_auth_httpsig_profile_verify(pool, &pctx, fx.req, &sig,
                                                  &result));
    ASSERT_EQ_INT(NGX_AUTH_HTTPSIG_RESULT_OK, result);
    ASSERT_EQ_INT(0, sig.agent_host.len);

    ngx_auth_httpsig_keys_free(fx.keys);
    EVP_PKEY_free(fx.pkey);

    return 0;
}


TEST(profile_agent_authority_keeps_port){
    ngx_array_t *raws;
    ngx_str_t authority;

    raws = lines(pool, "\"https://Example.COM:443/agents/1\"", NULL);

    ngx_auth_httpsig_profile_agent_authority(pool, raws, NULL, 0, &authority);

    ASSERT_STR_EQ(authority, "example.com:443");

    return 0;
}


TEST(profile_agent_authority_omits_absent_port){
    ngx_array_t *raws;
    ngx_str_t authority;

    raws = lines(pool, "\"https://Example.COM/agents/1\"", NULL);

    ngx_auth_httpsig_profile_agent_authority(pool, raws, NULL, 0, &authority);

    ASSERT_STR_EQ(authority, "example.com");

    return 0;
}


TEST(profile_agent_authority_keeps_bracketed_ipv6_port){
    ngx_array_t *raws;
    ngx_str_t authority;

    raws = lines(pool, "\"https://[2001:DB8::1]:8443/agents/1\"", NULL);

    ngx_auth_httpsig_profile_agent_authority(pool, raws, NULL, 0, &authority);

    ASSERT_STR_EQ(authority, "[2001:db8::1]:8443");

    return 0;
}


TEST(profile_agent_authority_rejects_non_https){
    ngx_array_t *raws;
    ngx_str_t authority;

    raws = lines(pool, "\"http://example.com\"", NULL);

    ngx_auth_httpsig_profile_agent_authority(pool, raws, NULL, 0, &authority);

    ASSERT_EQ_INT(0, authority.len);

    return 0;
}


TEST(profile_agent_host_dictionary_single_entry){
    ngx_array_t *raws;
    ngx_str_t host;

    raws = lines(pool, "g=\"https://agent.bot.goog\"", NULL);

    ngx_auth_httpsig_profile_agent_host(pool, raws, NULL, 0, &host);

    ASSERT_STR_EQ(host, "agent.bot.goog");

    return 0;
}


TEST(profile_agent_host_dictionary_label_priority){
    ngx_array_t *raws;
    ngx_str_t host, label;

    raws = lines(pool, "a=\"https://a.example\", g=\"https://g.example\"",
                 NULL);
    label = str("g");

    ngx_auth_httpsig_profile_agent_host(pool, raws, &label, 0, &host);

    ASSERT_STR_EQ(host, "g.example");

    return 0;
}


TEST(profile_agent_host_dictionary_no_label_falls_back_to_first){
    ngx_array_t *raws;
    ngx_str_t host;

    raws = lines(pool, "a=\"https://a.example\", g=\"https://g.example\"",
                 NULL);

    ngx_auth_httpsig_profile_agent_host(pool, raws, NULL, 0, &host);

    ASSERT_STR_EQ(host, "a.example");

    return 0;
}


TEST(profile_agent_host_dictionary_type_directory_ignored_by_default){
    ngx_array_t *raws;
    ngx_str_t host;

    raws = lines(pool,
                 "g=\"https://g.example\";type=directory, "
                 "h=\"https://h.example\"",
                 NULL);

    ngx_auth_httpsig_profile_agent_host(pool, raws, NULL, 0, &host);

    ASSERT_STR_EQ(host, "h.example");

    return 0;
}


TEST(profile_agent_host_dictionary_type_directory_matches_legacy){
    ngx_array_t *raws;
    ngx_str_t host;

    raws = lines(pool, "g=\"https://g.example\";type=directory", NULL);

    ngx_auth_httpsig_profile_agent_host(pool, raws, NULL, 1, &host);

    ASSERT_STR_EQ(host, "g.example");

    return 0;
}


TEST(profile_agent_host_dictionary_unrelated_param_ignored_even_legacy){
    ngx_array_t *raws;
    ngx_str_t host;

    raws = lines(pool, "g=\"https://g.example\";foo=1", NULL);

    ngx_auth_httpsig_profile_agent_host(pool, raws, NULL, 1, &host);

    ASSERT_EQ_INT(0, host.len);

    raws = lines(pool, "g=\"https://g.example\";type=directory;foo=1", NULL);

    ngx_auth_httpsig_profile_agent_host(pool, raws, NULL, 1, &host);

    ASSERT_EQ_INT(0, host.len);

    return 0;
}


TEST(profile_agent_host_dictionary_jwks_uri_ignored_even_legacy){
    ngx_array_t *raws;
    ngx_str_t host;

    raws = lines(pool, "g=\"https://g.example\";type=jwks_uri", NULL);

    ngx_auth_httpsig_profile_agent_host(pool, raws, NULL, 1, &host);

    ASSERT_EQ_INT(0, host.len);

    return 0;
}


TEST(profile_agent_host_dictionary_type_jwks_uri_is_skipped){
    ngx_array_t *raws;
    ngx_str_t host;

    raws = lines(pool,
                 "g=\"https://g.example\";type=jwks_uri, "
                 "h=\"https://h.example\"",
                 NULL);

    ngx_auth_httpsig_profile_agent_host(pool, raws, NULL, 0, &host);

    ASSERT_STR_EQ(host, "h.example");

    return 0;
}


TEST(profile_agent_host_dictionary_only_unsupported_type_is_empty){
    ngx_array_t *raws;
    ngx_str_t host;

    raws = lines(pool, "g=\"https://g.example\";type=jwks_uri", NULL);

    ngx_auth_httpsig_profile_agent_host(pool, raws, NULL, 0, &host);

    ASSERT_EQ_INT(0, host.len);

    return 0;
}


TEST(profile_agent_host_dictionary_label_match_wrong_type_has_no_fallback){
    ngx_array_t *raws;
    ngx_str_t host, label;

    raws = lines(pool,
                 "g=\"https://g.example\";type=jwks_uri, "
                 "h=\"https://h.example\"",
                 NULL);
    label = str("g");

    ngx_auth_httpsig_profile_agent_host(pool, raws, &label, 0, &host);

    ASSERT_EQ_INT(0, host.len);

    return 0;
}


TEST(profile_agent_host_dictionary_type_not_token_is_ignored){
    ngx_array_t *raws;
    ngx_str_t host;

    raws = lines(pool, "g=\"https://g.example\";type=\"directory\"", NULL);

    ngx_auth_httpsig_profile_agent_host(pool, raws, NULL, 1, &host);

    ASSERT_EQ_INT(0, host.len);

    return 0;
}


TEST(profile_agent_host_dictionary_duplicate_label_last_line_wins){
    ngx_array_t *raws;
    ngx_str_t host, label;

    /*
     * The signature base joins the lines into one Dictionary where a
     * repeated key keeps the last value, so the resolver must pick the
     * same member or a prepended line could swap the agent URL.
     */
    raws = lines(pool, "g=\"https://one.example\"", "g=\"https://two.example\"",
                 NULL);
    label = str("g");

    ngx_auth_httpsig_profile_agent_host(pool, raws, &label, 0, &host);

    ASSERT_STR_EQ(host, "two.example");

    return 0;
}


TEST(profile_agent_host_dictionary_duplicate_label_last_unusable_declines){
    ngx_array_t *raws;
    ngx_str_t host, label;

    raws = lines(pool, "g=\"https://one.example\"",
                 "g=\"https://two.example\";x=1", NULL);
    label = str("g");

    ngx_auth_httpsig_profile_agent_host(pool, raws, &label, 0, &host);

    ASSERT_EQ_INT(0, host.len);

    return 0;
}


TEST(profile_agent_host_dictionary_inner_list_member_is_skipped){
    ngx_array_t *raws;
    ngx_str_t host;

    raws = lines(pool, "g=(\"x\" \"y\"), h=\"https://h.example\"", NULL);

    ngx_auth_httpsig_profile_agent_host(pool, raws, NULL, 0, &host);

    ASSERT_STR_EQ(host, "h.example");

    return 0;
}


TEST(agent_url_normalize_lowercases_scheme_and_host){
    ngx_str_t in, got;

    in = str("HTTPS://Bot.Example.COM/Path");

    ASSERT_EQ_INT(NGX_OK, ngx_auth_httpsig_agent_url_normalize(pool, &in, &got));
    ASSERT_STR_EQ(got, "https://bot.example.com/Path");

    return 0;
}


TEST(agent_url_normalize_empty_path_becomes_slash){
    ngx_str_t in, got;

    in = str("https://bot.example.com");

    ASSERT_EQ_INT(NGX_OK, ngx_auth_httpsig_agent_url_normalize(pool, &in, &got));
    ASSERT_STR_EQ(got, "https://bot.example.com/");

    return 0;
}


TEST(agent_url_normalize_drops_default_port){
    ngx_str_t in, got;

    in = str("https://bot.example.com:443/jwks");

    ASSERT_EQ_INT(NGX_OK, ngx_auth_httpsig_agent_url_normalize(pool, &in, &got));
    ASSERT_STR_EQ(got, "https://bot.example.com/jwks");

    return 0;
}


TEST(agent_url_normalize_keeps_non_default_port){
    ngx_str_t in, got;

    in = str("https://bot.example.com:8443/jwks");

    ASSERT_EQ_INT(NGX_OK, ngx_auth_httpsig_agent_url_normalize(pool, &in, &got));
    ASSERT_STR_EQ(got, "https://bot.example.com:8443/jwks");

    return 0;
}


TEST(agent_url_normalize_strips_port_leading_zeros){
    ngx_str_t in, got;

    in = str("https://bot.example.com:08443/");

    ASSERT_EQ_INT(NGX_OK, ngx_auth_httpsig_agent_url_normalize(pool, &in, &got));
    ASSERT_STR_EQ(got, "https://bot.example.com:8443/");

    return 0;
}


TEST(agent_url_normalize_drops_userinfo){
    ngx_str_t in, got;

    in = str("https://u:p@bot.example.com/k");

    ASSERT_EQ_INT(NGX_OK, ngx_auth_httpsig_agent_url_normalize(pool, &in, &got));
    ASSERT_STR_EQ(got, "https://bot.example.com/k");

    return 0;
}


TEST(agent_url_normalize_drops_query_and_fragment){
    ngx_str_t in, got;

    in = str("https://bot.example.com/k?a=1#f");

    ASSERT_EQ_INT(NGX_OK, ngx_auth_httpsig_agent_url_normalize(pool, &in, &got));
    ASSERT_STR_EQ(got, "https://bot.example.com/k");

    return 0;
}


TEST(agent_url_normalize_query_without_path){
    ngx_str_t in, got;

    in = str("https://bot.example.com?a=1");

    ASSERT_EQ_INT(NGX_OK, ngx_auth_httpsig_agent_url_normalize(pool, &in, &got));
    ASSERT_STR_EQ(got, "https://bot.example.com/");

    return 0;
}


TEST(agent_url_normalize_decodes_unreserved_escapes){
    ngx_str_t in, got;

    in = str("https://bot.example.com/%7Ea%2Db");

    ASSERT_EQ_INT(NGX_OK, ngx_auth_httpsig_agent_url_normalize(pool, &in, &got));
    ASSERT_STR_EQ(got, "https://bot.example.com/~a-b");

    return 0;
}


TEST(agent_url_normalize_uppercases_escape_hex){
    ngx_str_t in, got;

    in = str("https://bot.example.com/a%2fb%3a");

    ASSERT_EQ_INT(NGX_OK, ngx_auth_httpsig_agent_url_normalize(pool, &in, &got));
    ASSERT_STR_EQ(got, "https://bot.example.com/a%2Fb%3A");

    return 0;
}


TEST(agent_url_normalize_removes_dot_segments){
    ngx_str_t in, got;

    in = str("https://bot.example.com/a/./b/../c");

    ASSERT_EQ_INT(NGX_OK, ngx_auth_httpsig_agent_url_normalize(pool, &in, &got));
    ASSERT_STR_EQ(got, "https://bot.example.com/a/c");

    return 0;
}


TEST(agent_url_normalize_removes_encoded_dot_segments){
    ngx_str_t in, got;

    in = str("https://bot.example.com/a/%2e%2E/c");

    ASSERT_EQ_INT(NGX_OK, ngx_auth_httpsig_agent_url_normalize(pool, &in, &got));
    ASSERT_STR_EQ(got, "https://bot.example.com/c");

    return 0;
}


TEST(agent_url_normalize_trailing_dot_segment_keeps_slash){
    ngx_str_t in, got;

    in = str("https://bot.example.com/a/b/..");

    ASSERT_EQ_INT(NGX_OK, ngx_auth_httpsig_agent_url_normalize(pool, &in, &got));
    ASSERT_STR_EQ(got, "https://bot.example.com/a/");

    return 0;
}


TEST(agent_url_normalize_dotdot_above_root_clamps){
    ngx_str_t in, got;

    in = str("https://bot.example.com/../../a");

    ASSERT_EQ_INT(NGX_OK, ngx_auth_httpsig_agent_url_normalize(pool, &in, &got));
    ASSERT_STR_EQ(got, "https://bot.example.com/a");

    return 0;
}


TEST(agent_url_normalize_keeps_empty_segments){
    ngx_str_t in, got;

    in = str("https://bot.example.com/a//b");

    ASSERT_EQ_INT(NGX_OK, ngx_auth_httpsig_agent_url_normalize(pool, &in, &got));
    ASSERT_STR_EQ(got, "https://bot.example.com/a//b");

    return 0;
}


TEST(agent_url_normalize_keeps_bracketed_ipv6){
    ngx_str_t in, got;

    in = str("https://[2001:DB8::1]:443/k");

    ASSERT_EQ_INT(NGX_OK, ngx_auth_httpsig_agent_url_normalize(pool, &in, &got));
    ASSERT_STR_EQ(got, "https://[2001:db8::1]/k");

    return 0;
}


TEST(agent_url_normalize_rejects_http){
    ngx_str_t in, got;

    in = str("http://bot.example.com/");

    ASSERT_EQ_INT(NGX_DECLINED,
                  ngx_auth_httpsig_agent_url_normalize(pool, &in, &got));

    return 0;
}


TEST(agent_url_normalize_rejects_bad_escape){
    ngx_str_t in, got;

    in = str("https://bot.example.com/a%zz");

    ASSERT_EQ_INT(NGX_DECLINED,
                  ngx_auth_httpsig_agent_url_normalize(pool, &in, &got));

    return 0;
}


TEST(agent_url_normalize_rejects_truncated_escape){
    ngx_str_t in, got;

    in = str("https://bot.example.com/a%2");

    ASSERT_EQ_INT(NGX_DECLINED,
                  ngx_auth_httpsig_agent_url_normalize(pool, &in, &got));

    return 0;
}


TEST(agent_url_normalize_rejects_oversized_port){
    ngx_str_t in, got;

    in = str("https://bot.example.com:65536/");

    ASSERT_EQ_INT(NGX_DECLINED,
                  ngx_auth_httpsig_agent_url_normalize(pool, &in, &got));

    return 0;
}


TEST(agent_url_normalize_rejects_zero_port){
    ngx_str_t in, got;

    in = str("https://bot.example.com:0/");

    ASSERT_EQ_INT(NGX_DECLINED,
                  ngx_auth_httpsig_agent_url_normalize(pool, &in, &got));

    return 0;
}


TEST(agent_url_normalize_rejects_empty_host){
    ngx_str_t in, got;

    in = str("https:///a");

    ASSERT_EQ_INT(NGX_DECLINED,
                  ngx_auth_httpsig_agent_url_normalize(pool, &in, &got));

    return 0;
}


TEST(agent_url_normalize_equivalent_forms_match){
    ngx_str_t a, b, na, nb;

    a = str("HTTPS://Bot.Example.com:443/a/./b%7e");
    b = str("https://bot.example.com/a/b~?x=1");

    ASSERT_EQ_INT(NGX_OK, ngx_auth_httpsig_agent_url_normalize(pool, &a, &na));
    ASSERT_EQ_INT(NGX_OK, ngx_auth_httpsig_agent_url_normalize(pool, &b, &nb));
    ASSERT_EQ_INT(na.len, nb.len);
    ASSERT_EQ_INT(0, ngx_memcmp(na.data, nb.data, na.len));

    return 0;
}


TEST(profile_agent_identity_uses_selected_entry){
    ngx_array_t *raws;
    ngx_str_t id, label;

    raws = lines(pool,
                 "a=\"https://a.example/x\", b=\"https://B.example:443/y\"",
                 NULL);
    label = str("b");

    ngx_auth_httpsig_profile_agent_identity(pool, raws, &label, 0, &id);

    ASSERT_STR_EQ(id, "https://b.example/y");

    return 0;
}


TEST(profile_agent_identity_empty_when_no_usable_entry){
    ngx_array_t *raws;
    ngx_str_t id;

    raws = lines(pool, "a=\"https://a.example/x\";type=jwks_uri", NULL);

    ngx_auth_httpsig_profile_agent_identity(pool, raws, NULL, 0, &id);

    ASSERT_EQ_INT(0, id.len);

    return 0;
}


#define WK_PATH "/.well-known/http-message-signatures-directory"

static ngx_int_t
target_of(ngx_pool_t *pool, const char *value,
    ngx_auth_httpsig_agent_target_t *t)
{
    static const ngx_str_t wk = ngx_string(WK_PATH);
    ngx_array_t *raws;

    raws = lines(pool, value, NULL);

    return ngx_auth_httpsig_profile_agent_target(pool, raws, NULL, 0, &wk, t);
}

TEST(profile_agent_target_origin_only_completes_well_known){
    ngx_auth_httpsig_agent_target_t t;

    ASSERT_EQ_INT(NGX_OK, target_of(pool, "\"https://Bot.Example.com\"", &t));
    ASSERT_STR_EQ(t.authority, "bot.example.com");
    ASSERT_STR_EQ(t.path, WK_PATH);
    ASSERT_STR_EQ(t.url, "https://bot.example.com" WK_PATH);
    ASSERT_EQ_INT(1, t.well_known);

    return 0;
}

TEST(profile_agent_target_root_with_query_is_rejected){
    ngx_auth_httpsig_agent_target_t t;

    ASSERT_EQ_INT(NGX_DECLINED,
                  target_of(pool, "\"https://bot.example.com/?a=1\"", &t));
    ASSERT_EQ_INT(NGX_DECLINED,
                  target_of(pool, "\"https://bot.example.com?a=1\"", &t));

    return 0;
}

TEST(profile_agent_target_explicit_well_known_is_well_known){
    ngx_auth_httpsig_agent_target_t t;

    ASSERT_EQ_INT(NGX_OK,
                  target_of(pool, "\"https://bot.example.com:443" WK_PATH "\"", &t));
    ASSERT_STR_EQ(t.url, "https://bot.example.com" WK_PATH);
    ASSERT_EQ_INT(1, t.well_known);

    return 0;
}

TEST(profile_agent_target_custom_path_fetched_as_sent){
    ngx_auth_httpsig_agent_target_t t;

    ASSERT_EQ_INT(NGX_OK,
                  target_of(pool, "\"https://bot.example.com/keys/a.json?v=2\"", &t));
    ASSERT_STR_EQ(t.authority, "bot.example.com");
    ASSERT_STR_EQ(t.path, "/keys/a.json?v=2");
    ASSERT_STR_EQ(t.url, "https://bot.example.com/keys/a.json");
    ASSERT_EQ_INT(0, t.well_known);

    return 0;
}

TEST(profile_agent_target_fragment_not_fetched){
    ngx_auth_httpsig_agent_target_t t;

    ASSERT_EQ_INT(NGX_OK,
                  target_of(pool, "\"https://bot.example.com/keys#frag\"", &t));
    ASSERT_STR_EQ(t.path, "/keys");

    return 0;
}

TEST(profile_agent_target_rejects_unusable_paths){
    ngx_auth_httpsig_agent_target_t t;
    static const char *bad[] = {
        "\"https://b.example/a/../b\"",
        "\"https://b.example/a/./b\"",
        "\"https://b.example/a/..\"",
        "\"https://b.example/a%2eb\"",
        "\"https://b.example/a%2Fb\"",
        "\"https://b.example/a%5cb\"",
        "\"https://b.example/a%5Cb\"",
        "\"https://b.example/a%25b\"",
        "\"https://b.example/a;b\"",
        "\"https://b.example/a b\"",
        "\"https://b.example/a%zz\"",
        "\"http://b.example/a\"",
        NULL
    };
    size_t i;

    for (i = 0; bad[i] != NULL; i++) {
        if (target_of(pool, bad[i], &t) != NGX_DECLINED) {
            fprintf(stderr, "  accepted: %s\n", bad[i]);
            return 1;
        }
    }

    return 0;
}

TEST(profile_agent_target_rejects_overlong){
    ngx_auth_httpsig_agent_target_t t;
    char buf[NGX_AUTH_HTTPSIG_AGENT_PATH_MAX + 64];
    size_t n;

    n = (size_t) snprintf(buf, sizeof(buf), "\"https://b.example/");
    memset(buf + n, 'a', NGX_AUTH_HTTPSIG_AGENT_PATH_MAX);
    n += NGX_AUTH_HTTPSIG_AGENT_PATH_MAX;
    buf[n++] = '"';
    buf[n] = '\0';

    ASSERT_EQ_INT(NGX_DECLINED, target_of(pool, buf, &t));

    return 0;
}

TEST(profile_verify_sets_url_but_not_host_for_custom_path){
    profile_fixture_t fx;
    ngx_auth_httpsig_profile_ctx_t pctx;
    ngx_auth_httpsig_signature_t sig;
    ngx_auth_httpsig_result_t result;
    ngx_str_t input_text, agent;

    ASSERT_EQ_INT(NGX_OK, build_fixture(pool, &fx));

    agent = str("\"https://example.com/agents/1\"");
    push_header(pool, fx.req->headers,
                &(ngx_str_t) ngx_string("signature-agent"), &agent);

    input_text = fmt(pool,
                     "sig1=(\"@target-uri\" \"@authority\" \"signature-agent\");"
                     "created=%d;expires=%d;keyid=\"%.*s\";tag=\"web-bot-auth\"",
                     TEST_NOW - 5, TEST_NOW + 55,
                     (int) fx.thumbprint.len, (char *) fx.thumbprint.data);

    attach_signature(pool, &fx, &input_text, "sig1");

    pctx = build_ctx(&fx);

    ASSERT_EQ_INT(NGX_OK,
                  ngx_auth_httpsig_profile_verify(pool, &pctx, fx.req, &sig,
                                                  &result));
    ASSERT_EQ_INT(NGX_AUTH_HTTPSIG_RESULT_OK, result);
    ASSERT_EQ_INT(0, sig.agent_host.len);
    ASSERT_STR_EQ(sig.agent_url, "https://example.com/agents/1");

    ngx_auth_httpsig_keys_free(fx.keys);
    EVP_PKEY_free(fx.pkey);

    return 0;
}

TEST(profile_select_label_picks_first_tagged_entry){
    ngx_auth_httpsig_profile_t profile;
    ngx_array_t *raws;
    ngx_str_t label;

    ngx_memzero(&profile, sizeof(profile));
    profile.tag = str("web-bot-auth");

    raws = lines(pool,
                 "sig0=(\"@method\");tag=\"other-tag\", "
                 "sig1=(\"@target-uri\");tag=\"web-bot-auth\", "
                 "sig2=(\"@target-uri\");tag=\"web-bot-auth\"",
                 NULL);

    ASSERT_EQ_INT(NGX_OK,
                  ngx_auth_httpsig_profile_select_label(pool, &profile, raws,
                                                        &label, NULL));
    ASSERT_STR_EQ(label, "sig1");

    return 0;
}


TEST(profile_select_label_agent_key_must_match_label){
    const ngx_auth_httpsig_profile_t *profile;
    ngx_array_t *raws;
    ngx_str_t label, name;

    name = str("web-bot-auth");
    profile = ngx_auth_httpsig_profile_get(&name);

    raws = lines(pool,
                 "sig1=(\"@authority\" \"signature-agent\";key=\"sig1\");"
                 "created=1;expires=2;keyid=\"k\";tag=\"web-bot-auth\"",
                 NULL);

    ASSERT_EQ_INT(NGX_OK,
                  ngx_auth_httpsig_profile_select_label(pool, profile, raws,
                                                        &label, NULL));

    raws = lines(pool,
                 "sig1=(\"@authority\" \"signature-agent\";key=\"other\");"
                 "created=1;expires=2;keyid=\"k\";tag=\"web-bot-auth\"",
                 NULL);

    ASSERT_EQ_INT(NGX_DECLINED,
                  ngx_auth_httpsig_profile_select_label(pool, profile, raws,
                                                        &label, NULL));

    return 0;
}


TEST(profile_select_label_outputs_selected_entrys_keyid){
    ngx_auth_httpsig_profile_t profile;
    ngx_array_t *raws;
    ngx_str_t label, keyid;

    ngx_memzero(&profile, sizeof(profile));
    profile.tag = str("web-bot-auth");

    raws = lines(pool,
                 "sig0=(\"@target-uri\");keyid=\"abc123\";"
                 "tag=\"web-bot-auth\"",
                 NULL);

    ASSERT_EQ_INT(NGX_OK,
                  ngx_auth_httpsig_profile_select_label(pool, &profile, raws,
                                                        &label, &keyid));
    ASSERT_STR_EQ(label, "sig0");
    ASSERT_STR_EQ(keyid, "abc123");

    return 0;
}


TEST(profile_select_label_declines_on_tag_mismatch){
    ngx_auth_httpsig_profile_t profile;
    ngx_array_t *raws;
    ngx_str_t label;

    ngx_memzero(&profile, sizeof(profile));
    profile.tag = str("web-bot-auth");

    raws = lines(pool, "sig0=(\"@method\");tag=\"other-tag\"", NULL);

    ASSERT_EQ_INT(NGX_DECLINED,
                  ngx_auth_httpsig_profile_select_label(pool, &profile, raws,
                                                        &label, NULL));
    ASSERT_EQ_INT(0, label.len);

    return 0;
}


TEST(profile_select_label_declines_on_malformed_input){
    ngx_auth_httpsig_profile_t profile;
    ngx_array_t *raws;
    ngx_str_t label;

    ngx_memzero(&profile, sizeof(profile));
    profile.tag = str("web-bot-auth");

    raws = lines(pool, "sig1=(unterminated", NULL);

    ASSERT_EQ_INT(NGX_DECLINED,
                  ngx_auth_httpsig_profile_select_label(pool, &profile, raws,
                                                        &label, NULL));

    return 0;
}


TEST(profile_select_label_declines_on_duplicate_label){
    ngx_auth_httpsig_profile_t profile;
    ngx_array_t *raws;
    ngx_str_t label;

    ngx_memzero(&profile, sizeof(profile));
    profile.tag = str("web-bot-auth");

    raws = lines(pool,
                 "sig1=(\"@method\");tag=\"web-bot-auth\", "
                 "sig1=(\"@target-uri\");tag=\"web-bot-auth\"",
                 NULL);

    ASSERT_EQ_INT(NGX_DECLINED,
                  ngx_auth_httpsig_profile_select_label(pool, &profile, raws,
                                                        &label, NULL));

    return 0;
}


TEST(profile_select_label_declines_on_non_inner_list_entry){
    ngx_auth_httpsig_profile_t profile;
    ngx_array_t *raws;
    ngx_str_t label;

    ngx_memzero(&profile, sizeof(profile));
    profile.tag = str("web-bot-auth");

    raws = lines(pool, "sig1=\"x\";tag=\"web-bot-auth\"", NULL);

    ASSERT_EQ_INT(NGX_DECLINED,
                  ngx_auth_httpsig_profile_select_label(pool, &profile, raws,
                                                        &label, NULL));
    ASSERT_EQ_INT(0, label.len);

    return 0;
}


TEST(profile_select_label_declines_on_profile_mismatch){
    ngx_auth_httpsig_profile_t profile;
    ngx_array_t *raws;
    ngx_str_t label;

    ngx_memzero(&profile, sizeof(profile));
    profile.tag = str("web-bot-auth");
    profile.required_params = NGX_AUTH_HTTPSIG_PARAM_KEYID;
    profile.all_of_components = NGX_AUTH_HTTPSIG_COMP_TARGET_URI;

    raws = lines(pool, "sig1=();tag=\"web-bot-auth\"", NULL);

    ASSERT_EQ_INT(NGX_DECLINED,
                  ngx_auth_httpsig_profile_select_label(pool, &profile, raws,
                                                        &label, NULL));
    ASSERT_EQ_INT(0, label.len);

    return 0;
}


TEST(profile_select_label_declines_when_agent_not_covered){
    ngx_auth_httpsig_profile_t profile;
    ngx_array_t *raws;
    ngx_str_t label;

    /* directory_handler() only calls select_label() once Signature-Agent
     * is known to be present, so a tagged entry that doesn't cover it
     * would fail profile_verify()'s step 10 regardless; select_label()
     * must decline up front rather than trigger a wasted fetch. */
    ngx_memzero(&profile, sizeof(profile));
    profile.tag = str("web-bot-auth");
    profile.require_agent_covered = 1;

    raws = lines(pool, "sig1=(\"@target-uri\");tag=\"web-bot-auth\"", NULL);

    ASSERT_EQ_INT(NGX_DECLINED,
                  ngx_auth_httpsig_profile_select_label(pool, &profile, raws,
                                                        &label, NULL));
    ASSERT_EQ_INT(0, label.len);

    return 0;
}


TEST(profile_select_label_accepts_when_agent_covered){
    ngx_auth_httpsig_profile_t profile;
    ngx_array_t *raws;
    ngx_str_t label;

    ngx_memzero(&profile, sizeof(profile));
    profile.tag = str("web-bot-auth");
    profile.require_agent_covered = 1;

    raws = lines(pool,
                 "sig1=(\"@target-uri\" \"signature-agent\");"
                 "tag=\"web-bot-auth\"",
                 NULL);

    ASSERT_EQ_INT(NGX_OK,
                  ngx_auth_httpsig_profile_select_label(pool, &profile, raws,
                                                        &label, NULL));
    ASSERT_STR_EQ(label, "sig1");

    return 0;
}


TEST(profile_tag_mismatch_is_not_signed){
    profile_fixture_t fx;
    ngx_auth_httpsig_profile_ctx_t pctx;
    ngx_auth_httpsig_signature_t sig;
    ngx_auth_httpsig_result_t result;
    ngx_str_t input_text;

    ASSERT_EQ_INT(NGX_OK, build_fixture(pool, &fx));

    input_text = fmt(pool,
                     "sig1=(\"@target-uri\" \"@authority\");created=%d;expires=%d;"
                     "keyid=\"%.*s\";tag=\"other-tag\"",
                     TEST_NOW - 5, TEST_NOW + 55,
                     (int) fx.thumbprint.len, (char *) fx.thumbprint.data);

    attach_signature(pool, &fx, &input_text, "sig1");

    pctx = build_ctx(&fx);

    ASSERT_EQ_INT(NGX_DECLINED,
                  ngx_auth_httpsig_profile_verify(pool, &pctx, fx.req, &sig,
                                                  &result));
    ASSERT_EQ_INT(NGX_AUTH_HTTPSIG_RESULT_NOT_SIGNED, result);

    ngx_auth_httpsig_keys_free(fx.keys);
    EVP_PKEY_free(fx.pkey);

    return 0;
}


TEST(profile_missing_required_param_is_mismatch){
    profile_fixture_t fx;
    ngx_auth_httpsig_profile_ctx_t pctx;
    ngx_auth_httpsig_signature_t sig;
    ngx_auth_httpsig_result_t result;
    ngx_str_t input_text;

    ASSERT_EQ_INT(NGX_OK, build_fixture(pool, &fx));

    /* Missing "expires". */
    input_text = fmt(pool,
                     "sig1=(\"@target-uri\" \"@authority\");created=%d;"
                     "keyid=\"%.*s\";tag=\"web-bot-auth\"",
                     TEST_NOW - 5,
                     (int) fx.thumbprint.len, (char *) fx.thumbprint.data);

    attach_signature(pool, &fx, &input_text, "sig1");

    pctx = build_ctx(&fx);

    ASSERT_EQ_INT(NGX_DECLINED,
                  ngx_auth_httpsig_profile_verify(pool, &pctx, fx.req, &sig,
                                                  &result));
    ASSERT_EQ_INT(NGX_AUTH_HTTPSIG_RESULT_PROFILE_MISMATCH, result);

    ngx_auth_httpsig_keys_free(fx.keys);
    EVP_PKEY_free(fx.pkey);

    return 0;
}


TEST(profile_missing_authority_and_target_uri_is_mismatch){
    profile_fixture_t fx;
    ngx_auth_httpsig_profile_ctx_t pctx;
    ngx_auth_httpsig_signature_t sig;
    ngx_auth_httpsig_result_t result;
    ngx_str_t input_text;

    ASSERT_EQ_INT(NGX_OK, build_fixture(pool, &fx));

    input_text = fmt(pool,
                     "sig1=(\"@method\");created=%d;expires=%d;"
                     "keyid=\"%.*s\";tag=\"web-bot-auth\"",
                     TEST_NOW - 5, TEST_NOW + 55,
                     (int) fx.thumbprint.len, (char *) fx.thumbprint.data);

    attach_signature(pool, &fx, &input_text, "sig1");

    pctx = build_ctx(&fx);

    ASSERT_EQ_INT(NGX_DECLINED,
                  ngx_auth_httpsig_profile_verify(pool, &pctx, fx.req, &sig,
                                                  &result));
    ASSERT_EQ_INT(NGX_AUTH_HTTPSIG_RESULT_PROFILE_MISMATCH, result);

    ngx_auth_httpsig_keys_free(fx.keys);
    EVP_PKEY_free(fx.pkey);

    return 0;
}


TEST(profile_alg_mismatch_is_mismatch){
    profile_fixture_t fx;
    ngx_auth_httpsig_profile_ctx_t pctx;
    ngx_auth_httpsig_signature_t sig;
    ngx_auth_httpsig_result_t result;
    ngx_str_t input_text;

    ASSERT_EQ_INT(NGX_OK, build_fixture(pool, &fx));

    input_text = fmt(pool,
                     "sig1=(\"@target-uri\" \"@authority\");created=%d;expires=%d;"
                     "keyid=\"%.*s\";alg=\"hmac-sha256\";tag=\"web-bot-auth\"",
                     TEST_NOW - 5, TEST_NOW + 55,
                     (int) fx.thumbprint.len, (char *) fx.thumbprint.data);

    attach_signature(pool, &fx, &input_text, "sig1");

    pctx = build_ctx(&fx);

    ASSERT_EQ_INT(NGX_DECLINED,
                  ngx_auth_httpsig_profile_verify(pool, &pctx, fx.req, &sig,
                                                  &result));
    ASSERT_EQ_INT(NGX_AUTH_HTTPSIG_RESULT_PROFILE_MISMATCH, result);

    ngx_auth_httpsig_keys_free(fx.keys);
    EVP_PKEY_free(fx.pkey);

    return 0;
}


TEST(profile_created_skew_boundary_passes){
    profile_fixture_t fx;
    ngx_auth_httpsig_profile_ctx_t pctx;
    ngx_auth_httpsig_signature_t sig;
    ngx_auth_httpsig_result_t result;
    ngx_str_t input_text;

    ASSERT_EQ_INT(NGX_OK, build_fixture(pool, &fx));

    /* created == now + max_skew exactly: must still pass. */
    input_text = fmt(pool,
                     "sig1=(\"@target-uri\" \"@authority\");created=%d;expires=%d;"
                     "keyid=\"%.*s\";tag=\"web-bot-auth\"",
                     TEST_NOW + 60, TEST_NOW + 70,
                     (int) fx.thumbprint.len, (char *) fx.thumbprint.data);

    attach_signature(pool, &fx, &input_text, "sig1");

    pctx = build_ctx(&fx);

    ASSERT_EQ_INT(NGX_OK,
                  ngx_auth_httpsig_profile_verify(pool, &pctx, fx.req, &sig,
                                                  &result));
    ASSERT_EQ_INT(NGX_AUTH_HTTPSIG_RESULT_OK, result);

    ngx_auth_httpsig_keys_free(fx.keys);
    EVP_PKEY_free(fx.pkey);

    return 0;
}


TEST(profile_created_skew_boundary_fails_beyond){
    profile_fixture_t fx;
    ngx_auth_httpsig_profile_ctx_t pctx;
    ngx_auth_httpsig_signature_t sig;
    ngx_auth_httpsig_result_t result;
    ngx_str_t input_text;

    ASSERT_EQ_INT(NGX_OK, build_fixture(pool, &fx));

    /* created == now + max_skew + 1: one second beyond must fail. */
    input_text = fmt(pool,
                     "sig1=(\"@target-uri\" \"@authority\");created=%d;expires=%d;"
                     "keyid=\"%.*s\";tag=\"web-bot-auth\"",
                     TEST_NOW + 61, TEST_NOW + 71,
                     (int) fx.thumbprint.len, (char *) fx.thumbprint.data);

    attach_signature(pool, &fx, &input_text, "sig1");

    pctx = build_ctx(&fx);

    ASSERT_EQ_INT(NGX_DECLINED,
                  ngx_auth_httpsig_profile_verify(pool, &pctx, fx.req, &sig,
                                                  &result));
    ASSERT_EQ_INT(NGX_AUTH_HTTPSIG_RESULT_EXPIRED, result);

    ngx_auth_httpsig_keys_free(fx.keys);
    EVP_PKEY_free(fx.pkey);

    return 0;
}


TEST(profile_expires_past_beyond_skew_is_expired){
    profile_fixture_t fx;
    ngx_auth_httpsig_profile_ctx_t pctx;
    ngx_auth_httpsig_signature_t sig;
    ngx_auth_httpsig_result_t result;
    ngx_str_t input_text;

    ASSERT_EQ_INT(NGX_OK, build_fixture(pool, &fx));

    /* expires == now - max_skew - 1: one second beyond must fail. */
    input_text = fmt(pool,
                     "sig1=(\"@target-uri\" \"@authority\");created=%d;expires=%d;"
                     "keyid=\"%.*s\";tag=\"web-bot-auth\"",
                     TEST_NOW - 100, TEST_NOW - 61,
                     (int) fx.thumbprint.len, (char *) fx.thumbprint.data);

    attach_signature(pool, &fx, &input_text, "sig1");

    pctx = build_ctx(&fx);

    ASSERT_EQ_INT(NGX_DECLINED,
                  ngx_auth_httpsig_profile_verify(pool, &pctx, fx.req, &sig,
                                                  &result));
    ASSERT_EQ_INT(NGX_AUTH_HTTPSIG_RESULT_EXPIRED, result);

    ngx_auth_httpsig_keys_free(fx.keys);
    EVP_PKEY_free(fx.pkey);

    return 0;
}


TEST(profile_expires_created_window_too_wide_is_expired){
    profile_fixture_t fx;
    ngx_auth_httpsig_profile_ctx_t pctx;
    ngx_auth_httpsig_signature_t sig;
    ngx_auth_httpsig_result_t result;
    ngx_str_t input_text;

    ASSERT_EQ_INT(NGX_OK, build_fixture(pool, &fx));

    /* expires - created (86500) exceeds expires_max (86400). */
    input_text = fmt(pool,
                     "sig1=(\"@target-uri\" \"@authority\");created=%d;expires=%d;"
                     "keyid=\"%.*s\";tag=\"web-bot-auth\"",
                     TEST_NOW - 10, TEST_NOW - 10 + 86500,
                     (int) fx.thumbprint.len, (char *) fx.thumbprint.data);

    attach_signature(pool, &fx, &input_text, "sig1");

    pctx = build_ctx(&fx);

    ASSERT_EQ_INT(NGX_DECLINED,
                  ngx_auth_httpsig_profile_verify(pool, &pctx, fx.req, &sig,
                                                  &result));
    ASSERT_EQ_INT(NGX_AUTH_HTTPSIG_RESULT_EXPIRED, result);

    ngx_auth_httpsig_keys_free(fx.keys);
    EVP_PKEY_free(fx.pkey);

    return 0;
}


TEST(profile_expires_before_created_is_expired){
    profile_fixture_t fx;
    ngx_auth_httpsig_profile_ctx_t pctx;
    ngx_auth_httpsig_signature_t sig;
    ngx_auth_httpsig_result_t result;
    ngx_str_t input_text;

    ASSERT_EQ_INT(NGX_OK, build_fixture(pool, &fx));

    /*
     * expires (TEST_NOW - 30) is before created (TEST_NOW): a negative
     * lifetime that the expires-created difference check alone would
     * miss, since the negative difference never exceeds expires_max.
     * Both created and expires stay within max_skew of "now" so the
     * skew checks alone would pass this.
     */
    input_text = fmt(pool,
                     "sig1=(\"@target-uri\" \"@authority\");created=%d;expires=%d;"
                     "keyid=\"%.*s\";tag=\"web-bot-auth\"",
                     TEST_NOW, TEST_NOW - 30,
                     (int) fx.thumbprint.len, (char *) fx.thumbprint.data);

    attach_signature(pool, &fx, &input_text, "sig1");

    pctx = build_ctx(&fx);

    ASSERT_EQ_INT(NGX_DECLINED,
                  ngx_auth_httpsig_profile_verify(pool, &pctx, fx.req, &sig,
                                                  &result));
    ASSERT_EQ_INT(NGX_AUTH_HTTPSIG_RESULT_EXPIRED, result);

    ngx_auth_httpsig_keys_free(fx.keys);
    EVP_PKEY_free(fx.pkey);

    return 0;
}


TEST(profile_first_matching_tag_label_wins){
    profile_fixture_t fx;
    ngx_auth_httpsig_profile_ctx_t pctx;
    ngx_auth_httpsig_signature_t sig;
    ngx_auth_httpsig_result_t result;
    ngx_str_t input_text;

    ASSERT_EQ_INT(NGX_OK, build_fixture(pool, &fx));

    /*
     * sig0 does not match the tag. sig1 matches and is well-formed
     * (the entry that gets signed and must be selected). sig2 also
     * matches the tag but is missing "expires" - it must never be
     * consulted.
     */
    input_text = fmt(pool,
                     "sig0=(\"@method\");created=%d;expires=%d;keyid=\"%.*s\";"
                     "tag=\"other-tag\", "
                     "sig1=(\"@target-uri\" \"@authority\");created=%d;expires=%d;"
                     "keyid=\"%.*s\";tag=\"web-bot-auth\", "
                     "sig2=(\"@target-uri\" \"@authority\");created=%d;"
                     "keyid=\"%.*s\";tag=\"web-bot-auth\"",
                     TEST_NOW - 5, TEST_NOW + 55,
                     (int) fx.thumbprint.len, (char *) fx.thumbprint.data,
                     TEST_NOW - 5, TEST_NOW + 55,
                     (int) fx.thumbprint.len, (char *) fx.thumbprint.data,
                     TEST_NOW - 5,
                     (int) fx.thumbprint.len, (char *) fx.thumbprint.data);

    attach_signature(pool, &fx, &input_text, "sig1");

    pctx = build_ctx(&fx);

    ASSERT_EQ_INT(NGX_OK,
                  ngx_auth_httpsig_profile_verify(pool, &pctx, fx.req, &sig,
                                                  &result));
    ASSERT_EQ_INT(NGX_AUTH_HTTPSIG_RESULT_OK, result);
    ASSERT_EQ_INT(0,
                  sig.label.len != 4 || ngx_memcmp(sig.label.data, "sig1", 4));

    ngx_auth_httpsig_keys_free(fx.keys);
    EVP_PKEY_free(fx.pkey);

    return 0;
}


TEST_SUITE(profile){
    RUN(profile_verify_success);
    RUN(profile_agent_host_extracts_valid_host);
    RUN(profile_agent_host_rejects_invalid_bytes);
    RUN(profile_agent_host_rejects_oversized_raw_fallback);
    RUN(profile_agent_host_extracts_bracketed_ipv6);
    RUN(profile_agent_host_rejects_invalid_bracketed_bytes);
    RUN(profile_agent_authority_keeps_port);
    RUN(profile_agent_authority_omits_absent_port);
    RUN(profile_agent_authority_keeps_bracketed_ipv6_port);
    RUN(profile_agent_authority_rejects_non_https);
    RUN(profile_agent_host_dictionary_single_entry);
    RUN(profile_agent_host_dictionary_label_priority);
    RUN(profile_agent_host_dictionary_no_label_falls_back_to_first);
    RUN(profile_agent_host_dictionary_type_directory_ignored_by_default);
    RUN(profile_agent_host_dictionary_type_directory_matches_legacy);
    RUN(profile_agent_host_dictionary_unrelated_param_ignored_even_legacy);
    RUN(profile_agent_host_dictionary_jwks_uri_ignored_even_legacy);
    RUN(profile_agent_host_dictionary_type_jwks_uri_is_skipped);
    RUN(profile_agent_host_dictionary_only_unsupported_type_is_empty);
    RUN(profile_agent_host_dictionary_label_match_wrong_type_has_no_fallback);
    RUN(profile_agent_host_dictionary_type_not_token_is_ignored);
    RUN(profile_agent_host_dictionary_duplicate_label_last_line_wins);
    RUN(profile_agent_host_dictionary_duplicate_label_last_unusable_declines);
    RUN(profile_agent_host_dictionary_inner_list_member_is_skipped);
    RUN(agent_url_normalize_lowercases_scheme_and_host);
    RUN(agent_url_normalize_empty_path_becomes_slash);
    RUN(agent_url_normalize_drops_default_port);
    RUN(agent_url_normalize_keeps_non_default_port);
    RUN(agent_url_normalize_strips_port_leading_zeros);
    RUN(agent_url_normalize_drops_userinfo);
    RUN(agent_url_normalize_drops_query_and_fragment);
    RUN(agent_url_normalize_query_without_path);
    RUN(agent_url_normalize_decodes_unreserved_escapes);
    RUN(agent_url_normalize_uppercases_escape_hex);
    RUN(agent_url_normalize_removes_dot_segments);
    RUN(agent_url_normalize_removes_encoded_dot_segments);
    RUN(agent_url_normalize_trailing_dot_segment_keeps_slash);
    RUN(agent_url_normalize_dotdot_above_root_clamps);
    RUN(agent_url_normalize_keeps_empty_segments);
    RUN(agent_url_normalize_keeps_bracketed_ipv6);
    RUN(agent_url_normalize_rejects_http);
    RUN(agent_url_normalize_rejects_bad_escape);
    RUN(agent_url_normalize_rejects_truncated_escape);
    RUN(agent_url_normalize_rejects_oversized_port);
    RUN(agent_url_normalize_rejects_zero_port);
    RUN(agent_url_normalize_rejects_empty_host);
    RUN(agent_url_normalize_equivalent_forms_match);
    RUN(profile_agent_identity_uses_selected_entry);
    RUN(profile_agent_identity_empty_when_no_usable_entry);
    RUN(profile_agent_target_origin_only_completes_well_known);
    RUN(profile_agent_target_root_with_query_is_rejected);
    RUN(profile_agent_target_explicit_well_known_is_well_known);
    RUN(profile_agent_target_custom_path_fetched_as_sent);
    RUN(profile_agent_target_fragment_not_fetched);
    RUN(profile_agent_target_rejects_unusable_paths);
    RUN(profile_agent_target_rejects_overlong);
    RUN(profile_verify_sets_url_but_not_host_for_custom_path);
    RUN(profile_select_label_picks_first_tagged_entry);
    RUN(profile_select_label_agent_key_must_match_label);
    RUN(profile_select_label_outputs_selected_entrys_keyid);
    RUN(profile_select_label_declines_on_tag_mismatch);
    RUN(profile_select_label_declines_on_malformed_input);
    RUN(profile_select_label_declines_on_duplicate_label);
    RUN(profile_select_label_declines_on_non_inner_list_entry);
    RUN(profile_select_label_declines_on_profile_mismatch);
    RUN(profile_select_label_declines_when_agent_not_covered);
    RUN(profile_select_label_accepts_when_agent_covered);
    RUN(profile_tag_mismatch_is_not_signed);
    RUN(profile_missing_required_param_is_mismatch);
    RUN(profile_missing_authority_and_target_uri_is_mismatch);
    RUN(profile_alg_mismatch_is_mismatch);
    RUN(profile_created_skew_boundary_passes);
    RUN(profile_created_skew_boundary_fails_beyond);
    RUN(profile_expires_past_beyond_skew_is_expired);
    RUN(profile_expires_created_window_too_wide_is_expired);
    RUN(profile_expires_before_created_is_expired);
    RUN(profile_first_matching_tag_label_wins);
}
