/*
 * Copyright (c) Tatsuya Kamijo
 * Copyright (c) Bengo4.com, Inc.
 *
 * ngx_auth_httpsig_profile.c - implements the profile table and the
 * step-by-step judgment that matches a request against it (tag
 * selection, required parameters/components, time window, signature
 * verification).
 */

#include <ngx_config.h>
#include <ngx_core.h>

#include "ngx_auth_httpsig_profile.h"
#include "ngx_auth_httpsig_str.h"


#define NGX_AUTH_HTTPSIG_NELTS(a)  (sizeof(a) / sizeof((a)[0]))


static const ngx_auth_httpsig_profile_t ngx_auth_httpsig_profiles[] = {

    {
        ngx_string("web-bot-auth"),
        ngx_string("web-bot-auth"),
        NGX_AUTH_HTTPSIG_PARAM_CREATED | NGX_AUTH_HTTPSIG_PARAM_EXPIRES
        | NGX_AUTH_HTTPSIG_PARAM_KEYID | NGX_AUTH_HTTPSIG_PARAM_TAG,
        NGX_AUTH_HTTPSIG_COMP_TARGET_URI | NGX_AUTH_HTTPSIG_COMP_AUTHORITY,
        0,
        1,
        86400,
        60,
        ngx_string("ed25519"),
        ngx_string("/.well-known/http-message-signatures-directory"),
        ngx_string("application/http-message-signatures-directory+json")
    }

};


/* Maps a covered-component identifier to the bit it sets in
 * ngx_auth_httpsig_signature_t.covered. Components with no bit (an
 * arbitrary HTTP field) simply never match this table. */
typedef struct {
    ngx_str_t   name;
    ngx_uint_t  bit;
} ngx_auth_httpsig_profile_component_t;

static const ngx_auth_httpsig_profile_component_t
    ngx_auth_httpsig_profile_components[] = {

    { ngx_string("@method"),          NGX_AUTH_HTTPSIG_COMP_METHOD },
    { ngx_string("@target-uri"),      NGX_AUTH_HTTPSIG_COMP_TARGET_URI },
    { ngx_string("@authority"),       NGX_AUTH_HTTPSIG_COMP_AUTHORITY },
    { ngx_string("@scheme"),          NGX_AUTH_HTTPSIG_COMP_SCHEME },
    { ngx_string("@request-target"),  NGX_AUTH_HTTPSIG_COMP_REQUEST_TARGET },
    { ngx_string("@path"),            NGX_AUTH_HTTPSIG_COMP_PATH },
    { ngx_string("@query"),           NGX_AUTH_HTTPSIG_COMP_QUERY },
    { ngx_string("signature-agent"),  NGX_AUTH_HTTPSIG_COMP_SIGNATURE_AGENT }

};


static ngx_auth_httpsig_sfv_dict_entry_t *
ngx_auth_httpsig_profile_select_entry(
    const ngx_auth_httpsig_sfv_dictionary_t *dict, const ngx_str_t *tag);
static ngx_int_t ngx_auth_httpsig_profile_extract_params(
    const ngx_array_t *params, ngx_auth_httpsig_signature_t *sig);
static ngx_uint_t ngx_auth_httpsig_profile_covered_components(
    const ngx_array_t *items, const ngx_str_t *label);
static ngx_int_t ngx_auth_httpsig_profile_collect(ngx_pool_t *pool,
    const ngx_auth_httpsig_request_t *req, const ngx_str_t *name,
    ngx_array_t **out);
static ngx_int_t ngx_auth_httpsig_profile_join_lines(ngx_pool_t *pool,
    const ngx_array_t *raws, ngx_str_t *out);
static ngx_flag_t ngx_auth_httpsig_profile_agent_params_ok(
    const ngx_array_t *params, ngx_flag_t legacy_type);
static void ngx_auth_httpsig_profile_agent_entry(
    const ngx_auth_httpsig_sfv_dictionary_t *dict, const ngx_str_t *label,
    ngx_flag_t legacy_type, const ngx_str_t **match,
    const ngx_str_t **fallback, ngx_flag_t *ignored);
static ngx_int_t ngx_auth_httpsig_profile_agent_url(ngx_pool_t *pool,
    const ngx_array_t *raws, const ngx_str_t *label, ngx_flag_t legacy_type,
    ngx_str_t *url);
static ngx_int_t ngx_auth_httpsig_profile_agent_bounds(const ngx_str_t *url,
    u_char **host_start, u_char **host_end, u_char **authority_end);
static void ngx_auth_httpsig_profile_agent_copy(ngx_pool_t *pool,
    u_char *start, u_char *end, ngx_str_t *out);


const ngx_auth_httpsig_profile_t *
ngx_auth_httpsig_profile_get(const ngx_str_t *name)
{
    ngx_uint_t i;

    if (name == NULL) {
        return NULL;
    }

    for (i = 0; i < NGX_AUTH_HTTPSIG_NELTS(ngx_auth_httpsig_profiles); i++) {
        if (ngx_auth_httpsig_str_eq(&ngx_auth_httpsig_profiles[i].name, name)) {
            return &ngx_auth_httpsig_profiles[i];
        }
    }

    return NULL;
}


ngx_int_t
ngx_auth_httpsig_profile_match(const ngx_auth_httpsig_profile_t *profile,
    const ngx_auth_httpsig_signature_t *sig,
    ngx_auth_httpsig_result_t *result)
{
    if (profile == NULL || sig == NULL || result == NULL) {
        return NGX_ERROR;
    }

    if ((sig->present & profile->required_params) != profile->required_params) {
        *result = NGX_AUTH_HTTPSIG_RESULT_PROFILE_MISMATCH;
        return NGX_DECLINED;
    }

    if ((sig->present & NGX_AUTH_HTTPSIG_PARAM_ALG) && profile->alg.len > 0
        && (sig->alg.len != profile->alg.len
            || ngx_strncasecmp(sig->alg.data, profile->alg.data,
                               profile->alg.len)
            != 0))
    {
        *result = NGX_AUTH_HTTPSIG_RESULT_PROFILE_MISMATCH;
        return NGX_DECLINED;
    }

    if (profile->any_of_components != 0
        && (sig->covered & profile->any_of_components) == 0)
    {
        *result = NGX_AUTH_HTTPSIG_RESULT_PROFILE_MISMATCH;
        return NGX_DECLINED;
    }

    if ((sig->covered & profile->all_of_components)
        != profile->all_of_components)
    {
        *result = NGX_AUTH_HTTPSIG_RESULT_PROFILE_MISMATCH;
        return NGX_DECLINED;
    }

    *result = NGX_AUTH_HTTPSIG_RESULT_OK;
    return NGX_OK;
}


ngx_int_t
ngx_auth_httpsig_profile_verify(ngx_pool_t *pool,
    const ngx_auth_httpsig_profile_ctx_t *pctx,
    const ngx_auth_httpsig_request_t *req,
    ngx_auth_httpsig_signature_t *sig, ngx_auth_httpsig_result_t *result)
{
    static const ngx_str_t signature_input_name
        = ngx_string("signature-input");
    static const ngx_str_t signature_name = ngx_string("signature");
    static const ngx_str_t signature_agent_name
        = ngx_string("signature-agent");

    const ngx_auth_httpsig_profile_t *profile;
    ngx_auth_httpsig_sfv_dictionary_t *input_dict, *sig_dict;
    ngx_auth_httpsig_sfv_dict_entry_t *entry;
    const ngx_auth_httpsig_sfv_value_t *sig_value;
    ngx_auth_httpsig_base_reason_t base_reason;
    ngx_str_t input_raw, sig_raw, base;
    ngx_auth_httpsig_agent_target_t target;
    ngx_array_t *agent_raws;
    ngx_int_t rc;
    ngx_flag_t agent_present;
    time_t now;

    if (pool == NULL || pctx == NULL || pctx->profile == NULL || req == NULL
        || sig == NULL || result == NULL)
    {
        return NGX_ERROR;
    }

    profile = pctx->profile;
    ngx_memzero(sig, sizeof(ngx_auth_httpsig_signature_t));

    /* Step 1: signature-input field present. */
    rc = ngx_auth_httpsig_base_field_value(pool, req, &signature_input_name,
                                           &input_raw);
    if (rc == NGX_DECLINED) {
        *result = NGX_AUTH_HTTPSIG_RESULT_NOT_SIGNED;
        return NGX_DECLINED;
    }
    if (rc != NGX_OK) {
        return NGX_ERROR;
    }

    /* Step 2: signature field present. */
    rc = ngx_auth_httpsig_base_field_value(pool, req, &signature_name,
                                           &sig_raw);
    if (rc == NGX_DECLINED) {
        *result = NGX_AUTH_HTTPSIG_RESULT_PARSE_ERROR;
        return NGX_DECLINED;
    }
    if (rc != NGX_OK) {
        return NGX_ERROR;
    }

    /* Step 3: both parse as Dictionaries. */
    rc = ngx_auth_httpsig_sfv_parse_dictionary(pool, &input_raw, &input_dict,
                                               NULL);
    if (rc == NGX_DECLINED) {
        *result = NGX_AUTH_HTTPSIG_RESULT_PARSE_ERROR;
        return NGX_DECLINED;
    }
    if (rc != NGX_OK) {
        return NGX_ERROR;
    }

    rc = ngx_auth_httpsig_sfv_parse_dictionary(pool, &sig_raw, &sig_dict,
                                               NULL);
    if (rc == NGX_DECLINED) {
        *result = NGX_AUTH_HTTPSIG_RESULT_PARSE_ERROR;
        return NGX_DECLINED;
    }
    if (rc != NGX_OK) {
        return NGX_ERROR;
    }

    /* Step 4: no duplicate labels in either dictionary. */
    if (input_dict->duplicate_keys || sig_dict->duplicate_keys) {
        *result = NGX_AUTH_HTTPSIG_RESULT_PARSE_ERROR;
        return NGX_DECLINED;
    }

    /* Step 5: first Signature-Input label tagged for this profile. */
    entry = ngx_auth_httpsig_profile_select_entry(input_dict, &profile->tag);
    if (entry == NULL) {
        *result = NGX_AUTH_HTTPSIG_RESULT_NOT_SIGNED;
        return NGX_DECLINED;
    }

    /* Step 6: the selected value is an Inner List. */
    if (entry->value.type != NGX_AUTH_HTTPSIG_SFV_MEMBER_INNER_LIST) {
        *result = NGX_AUTH_HTTPSIG_RESULT_PARSE_ERROR;
        return NGX_DECLINED;
    }

    sig->label = entry->key;
    sig->components = &entry->value.inner_list;

    if (ngx_auth_httpsig_profile_extract_params(entry->value.inner_list.params,
                                                sig)
        != NGX_OK)
    {
        *result = NGX_AUTH_HTTPSIG_RESULT_PARSE_ERROR;
        return NGX_DECLINED;
    }

    sig->covered = ngx_auth_httpsig_profile_covered_components(
        entry->value.inner_list.items, &entry->key);

    /* Steps 7-9: required params, alg, and covered components. */
    if (ngx_auth_httpsig_profile_match(profile, sig, result) != NGX_OK) {
        return NGX_DECLINED;
    }

    /* Step 10: if the request carries Signature-Agent, it must be
     * covered, when the profile requires it. Collected as separate
     * lines, not joined, so the later host extraction can apply
     * the per-line resolution. */
    if (ngx_auth_httpsig_profile_collect(pool, req, &signature_agent_name,
                                         &agent_raws)
        != NGX_OK)
    {
        return NGX_ERROR;
    }

    agent_present = (agent_raws->nelts > 0);

    if (profile->require_agent_covered && agent_present
        && !(sig->covered & NGX_AUTH_HTTPSIG_COMP_SIGNATURE_AGENT))
    {
        *result = NGX_AUTH_HTTPSIG_RESULT_PROFILE_MISMATCH;
        return NGX_DECLINED;
    }

    /* Step 11: time window. */
    now = (pctx->now != 0) ? pctx->now : ngx_time();

    if ((sig->present & NGX_AUTH_HTTPSIG_PARAM_CREATED)
        && sig->created > (int64_t) now + (int64_t) pctx->max_skew)
    {
        *result = NGX_AUTH_HTTPSIG_RESULT_EXPIRED;
        return NGX_DECLINED;
    }

    if (sig->present & NGX_AUTH_HTTPSIG_PARAM_EXPIRES) {
        if (sig->expires < (int64_t) now - (int64_t) pctx->max_skew) {
            *result = NGX_AUTH_HTTPSIG_RESULT_EXPIRED;
            return NGX_DECLINED;
        }

        /*
         * A negative lifetime (expires before created) is rejected
         * alongside an overlong one: expires_max bounds how long a
         * signature may remain valid, and a signature that is already
         * expired at creation is never valid, so both are the same
         * "lifetime is out of bounds" failure.
         */
        if ((sig->present & NGX_AUTH_HTTPSIG_PARAM_CREATED)
            && (sig->expires < sig->created
                || sig->expires - sig->created
                > (int64_t) pctx->expires_max))
        {
            *result = NGX_AUTH_HTTPSIG_RESULT_EXPIRED;
            return NGX_DECLINED;
        }
    }

    /* Step 12: the matching Signature label is a Byte Sequence. */
    sig_value = ngx_auth_httpsig_sfv_dict_get(sig_dict, &sig->label);
    if (sig_value == NULL
        || sig_value->type != NGX_AUTH_HTTPSIG_SFV_MEMBER_ITEM
        || sig_value->item.bare.type != NGX_AUTH_HTTPSIG_SFV_BYTE_SEQUENCE)
    {
        *result = NGX_AUTH_HTTPSIG_RESULT_PARSE_ERROR;
        return NGX_DECLINED;
    }

    sig->signature = sig_value->item.bare.value;

    /* Step 13: reconstruct the signature base string. */
    rc = ngx_auth_httpsig_base_build(pool, req, sig->components, &base,
                                     &base_reason);
    if (rc == NGX_DECLINED) {
        *result = NGX_AUTH_HTTPSIG_RESULT_PARSE_ERROR;
        return NGX_DECLINED;
    }
    if (rc != NGX_OK) {
        return NGX_ERROR;
    }

    /* Step 14: verify. */
    rc = ngx_auth_httpsig_verify_ed25519(pool, pctx->keys, &sig->keyid, &base,
                                         &sig->signature,
                                         pctx->kid_fallback_keys, result);
    if (rc != NGX_OK) {
        return rc;
    }

    /* Step 15: only on success, derive the Signature-Agent identity. */
    if (agent_present
        && ngx_auth_httpsig_profile_agent_target(pool, agent_raws,
                                                 &sig->label,
                                                 pctx->agent_legacy_type,
                                                 &profile->directory_path,
                                                 &target)
        == NGX_OK)
    {
        sig->agent_url = target.url;

        if (target.well_known) {
            ngx_auth_httpsig_profile_agent_host(pool, agent_raws,
                                                &sig->label,
                                                pctx->agent_legacy_type,
                                                &sig->agent_host);
        }
    }

    return NGX_OK;
}


/*
 * Returns the first Signature-Input entry whose "tag" parameter equals
 * `tag`, or NULL if none match. The first matching label wins; later
 * ones with the same tag are ignored.
 */
static ngx_auth_httpsig_sfv_dict_entry_t *
ngx_auth_httpsig_profile_select_entry(
    const ngx_auth_httpsig_sfv_dictionary_t *dict, const ngx_str_t *tag)
{
    ngx_auth_httpsig_sfv_dict_entry_t *entry;
    const ngx_array_t *params;
    const ngx_auth_httpsig_sfv_bare_t *found;
    ngx_uint_t i;

    entry = dict->entries->elts;

    for (i = 0; i < dict->entries->nelts; i++) {
        params = (entry[i].value.type == NGX_AUTH_HTTPSIG_SFV_MEMBER_INNER_LIST)
                     ? entry[i].value.inner_list.params
                     : entry[i].value.item.params;

        found = ngx_auth_httpsig_sfv_param_get(params, "tag");

        if (found != NULL && found->type == NGX_AUTH_HTTPSIG_SFV_STRING
            && ngx_auth_httpsig_str_eq(&found->value, tag))
        {
            return &entry[i];
        }
    }

    return NULL;
}


/* Concatenates `raws` (in order) with ", " between lines, the standard
 * combination for repeated HTTP field lines (RFC 9651 §3.1). Used only
 * for Signature-Input: unlike Signature-Agent, its labels are unique
 * keys, so joining before parsing is safe and matches how
 * ngx_auth_httpsig_base_field_value() folds the same field for
 * ngx_auth_httpsig_profile_verify() itself. */
static ngx_int_t
ngx_auth_httpsig_profile_join_lines(ngx_pool_t *pool,
    const ngx_array_t *raws, ngx_str_t *out)
{
    ngx_str_t *line;
    ngx_uint_t i;
    size_t len;
    u_char *data, *p;

    line = raws->elts;
    len = 0;

    for (i = 0; i < raws->nelts; i++) {
        if (i > 0) {
            len += 2;   /* ", " */
        }

        len += line[i].len;
    }

    data = ngx_pnalloc(pool, len);
    if (data == NULL) {
        return NGX_ERROR;
    }

    p = data;

    for (i = 0; i < raws->nelts; i++) {
        if (i > 0) {
            *p++ = ',';
            *p++ = ' ';
        }

        p = ngx_cpymem(p, line[i].data, line[i].len);
    }

    out->len = len;
    out->data = data;

    return NGX_OK;
}


ngx_int_t
ngx_auth_httpsig_profile_select_label(ngx_pool_t *pool,
    const ngx_auth_httpsig_profile_t *profile,
    const ngx_array_t *signature_input, ngx_str_t *label,
    ngx_str_t *keyid)
{
    ngx_auth_httpsig_sfv_dictionary_t *dict;
    ngx_auth_httpsig_sfv_dict_entry_t *entry;
    ngx_auth_httpsig_signature_t sig;
    ngx_auth_httpsig_result_t result;
    ngx_str_t joined;
    ngx_int_t rc;

    if (pool == NULL || profile == NULL || signature_input == NULL
        || label == NULL)
    {
        return NGX_ERROR;
    }

    label->len = 0;
    label->data = NULL;

    if (signature_input->nelts == 0) {
        return NGX_DECLINED;
    }

    if (ngx_auth_httpsig_profile_join_lines(pool, signature_input, &joined)
        != NGX_OK)
    {
        return NGX_ERROR;
    }

    rc = ngx_auth_httpsig_sfv_parse_dictionary(pool, &joined, &dict, NULL);
    if (rc == NGX_DECLINED) {
        return NGX_DECLINED;
    }
    if (rc != NGX_OK) {
        return NGX_ERROR;
    }

    if (dict->duplicate_keys) {
        return NGX_DECLINED;
    }

    entry = ngx_auth_httpsig_profile_select_entry(dict, &profile->tag);
    if (entry == NULL) {
        return NGX_DECLINED;
    }

    if (entry->value.type != NGX_AUTH_HTTPSIG_SFV_MEMBER_INNER_LIST) {
        return NGX_DECLINED;
    }

    /* A tag match alone isn't enough: an Inner List missing required
     * parameters or covered components would fail
     * ngx_auth_httpsig_profile_verify() anyway, so triggering a fetch
     * for it would only ever waste a subrequest. */
    ngx_memzero(&sig, sizeof(ngx_auth_httpsig_signature_t));

    if (ngx_auth_httpsig_profile_extract_params(entry->value.inner_list.params,
                                                &sig)
        != NGX_OK)
    {
        return NGX_DECLINED;
    }

    sig.covered = ngx_auth_httpsig_profile_covered_components(
        entry->value.inner_list.items, &entry->key);

    if (ngx_auth_httpsig_profile_match(profile, &sig, &result) != NGX_OK) {
        return NGX_DECLINED;
    }

    /* The caller only reaches select_label() once Signature-Agent is
     * known to be present (directory_handler()'s precondition), so
     * agent_present is always true here and step 10's check reduces to
     * this: a signature that doesn't cover Signature-Agent will fail
     * ngx_auth_httpsig_profile_verify() regardless of the fetch, so
     * don't waste a subrequest on it. */
    if (profile->require_agent_covered
        && !(sig.covered & NGX_AUTH_HTTPSIG_COMP_SIGNATURE_AGENT))
    {
        return NGX_DECLINED;
    }

    *label = entry->key;

    if (keyid != NULL) {
        *keyid = sig.keyid;
    }

    return NGX_OK;
}


/* Collects every occurrence of `name` (in receipt order) out of
 * `req->headers`, unjoined -- unlike
 * ngx_auth_httpsig_base_field_value(), which combines them with ", ".
 * Signature-Agent must be walked line by line, so its
 * caller needs the individual values, not a folded string. */
static ngx_int_t
ngx_auth_httpsig_profile_collect(ngx_pool_t *pool,
    const ngx_auth_httpsig_request_t *req, const ngx_str_t *name,
    ngx_array_t **out)
{
    ngx_auth_httpsig_header_t *headers;
    ngx_array_t *arr;
    ngx_str_t *v;
    ngx_uint_t i, n;

    arr = ngx_array_create(pool, 1, sizeof(ngx_str_t));
    if (arr == NULL) {
        return NGX_ERROR;
    }

    headers = req->headers->elts;
    n = req->headers->nelts;

    for (i = 0; i < n; i++) {
        if (!ngx_auth_httpsig_str_eq(&headers[i].name, name)) {
            continue;
        }

        v = ngx_array_push(arr);
        if (v == NULL) {
            return NGX_ERROR;
        }

        *v = headers[i].value;
    }

    *out = arr;

    return NGX_OK;
}


typedef enum {
    NGX_AUTH_HTTPSIG_PROFILE_PARAM_INTEGER,
    NGX_AUTH_HTTPSIG_PROFILE_PARAM_STRING
} ngx_auth_httpsig_profile_param_kind_t;

typedef struct {
    const char                            *name;
    ngx_auth_httpsig_profile_param_kind_t  kind;
    size_t                                 offset;
    ngx_uint_t                             bit;
} ngx_auth_httpsig_profile_param_t;

static const ngx_auth_httpsig_profile_param_t
    ngx_auth_httpsig_profile_params[] =
{
    { "created", NGX_AUTH_HTTPSIG_PROFILE_PARAM_INTEGER,
      offsetof(ngx_auth_httpsig_signature_t, created),
      NGX_AUTH_HTTPSIG_PARAM_CREATED },

    { "expires", NGX_AUTH_HTTPSIG_PROFILE_PARAM_INTEGER,
      offsetof(ngx_auth_httpsig_signature_t, expires),
      NGX_AUTH_HTTPSIG_PARAM_EXPIRES },

    { "keyid", NGX_AUTH_HTTPSIG_PROFILE_PARAM_STRING,
      offsetof(ngx_auth_httpsig_signature_t, keyid),
      NGX_AUTH_HTTPSIG_PARAM_KEYID },

    { "alg", NGX_AUTH_HTTPSIG_PROFILE_PARAM_STRING,
      offsetof(ngx_auth_httpsig_signature_t, alg),
      NGX_AUTH_HTTPSIG_PARAM_ALG },

    { "nonce", NGX_AUTH_HTTPSIG_PROFILE_PARAM_STRING,
      offsetof(ngx_auth_httpsig_signature_t, nonce),
      NGX_AUTH_HTTPSIG_PARAM_NONCE },

    { "tag", NGX_AUTH_HTTPSIG_PROFILE_PARAM_STRING,
      offsetof(ngx_auth_httpsig_signature_t, tag),
      NGX_AUTH_HTTPSIG_PARAM_TAG }
};


/* Reads the parameters a profile might require out of a selected
 * Signature-Input Inner List's Parameters, setting the matching
 * `present` bit for each one found. NGX_DECLINED if a parameter is
 * present with the wrong bare type. */
static ngx_int_t
ngx_auth_httpsig_profile_extract_params(const ngx_array_t *params,
    ngx_auth_httpsig_signature_t *sig)
{
    u_char *field;
    ngx_uint_t i;
    const ngx_auth_httpsig_sfv_bare_t *v;
    const ngx_auth_httpsig_profile_param_t *p;

    for (i = 0; i < NGX_AUTH_HTTPSIG_NELTS(ngx_auth_httpsig_profile_params);
         i++)
    {
        p = &ngx_auth_httpsig_profile_params[i];

        v = ngx_auth_httpsig_sfv_param_get(params, p->name);
        if (v == NULL) {
            continue;
        }

        field = (u_char *) sig + p->offset;

        if (p->kind == NGX_AUTH_HTTPSIG_PROFILE_PARAM_INTEGER) {
            if (v->type != NGX_AUTH_HTTPSIG_SFV_INTEGER) {
                return NGX_DECLINED;
            }
            *(int64_t *) field = v->integer;

        } else {
            if (v->type != NGX_AUTH_HTTPSIG_SFV_STRING) {
                return NGX_DECLINED;
            }
            *(ngx_str_t *) field = v->value;
        }

        sig->present |= p->bit;
    }

    return NGX_OK;
}


/* Maps the covered-components Inner List's items to the
 * NGX_AUTH_HTTPSIG_COMP_* bits they set; a component not in the table
 * (an arbitrary HTTP field) contributes no bit.
 *
 * "signature-agent";key="X" covers only member X, and the directory is
 * resolved from the member named like the signature's `label`, so it
 * counts as covering Signature-Agent only when X is that label. */
static ngx_uint_t
ngx_auth_httpsig_profile_covered_components(const ngx_array_t *items,
    const ngx_str_t *label)
{
    const ngx_auth_httpsig_sfv_bare_t *key;
    ngx_auth_httpsig_sfv_item_t *item;
    const ngx_auth_httpsig_profile_component_t *comp;
    ngx_uint_t i, j, covered;

    covered = 0;
    item = items->elts;

    for (i = 0; i < items->nelts; i++) {
        if (item[i].bare.type != NGX_AUTH_HTTPSIG_SFV_STRING) {
            continue;
        }

        for (j = 0;
             j < NGX_AUTH_HTTPSIG_NELTS(ngx_auth_httpsig_profile_components);
             j++)
        {
            comp = &ngx_auth_httpsig_profile_components[j];

            if (ngx_auth_httpsig_str_eq(&item[i].bare.value, &comp->name)) {
                if (comp->bit == NGX_AUTH_HTTPSIG_COMP_SIGNATURE_AGENT) {
                    key = ngx_auth_httpsig_sfv_param_get(item[i].params,
                                                         "key");

                    if (key != NULL
                        && (key->type != NGX_AUTH_HTTPSIG_SFV_STRING
                            || !ngx_auth_httpsig_str_eq(&key->value, label)))
                    {
                        break;
                    }
                }

                covered |= comp->bit;
                break;
            }
        }
    }

    return covered;
}


/*
 * A dictionary member is a usable Signature-Agent entry only when it
 * carries no parameters: the draft forbids parameters on members and
 * requires verifiers to ignore a member that has any, rather than
 * rejecting the whole field. With `legacy_type` set, a member whose only
 * parameter is the Token `type=directory` is accepted too, for senders
 * still following the earlier revision where it was the default.
 */
static ngx_flag_t
ngx_auth_httpsig_profile_agent_params_ok(const ngx_array_t *params,
    ngx_flag_t legacy_type)
{
    static const ngx_str_t directory = ngx_string("directory");
    const ngx_auth_httpsig_sfv_bare_t *type;

    if (params == NULL || params->nelts == 0) {
        return 1;
    }

    if (!legacy_type || params->nelts != 1) {
        return 0;
    }

    type = ngx_auth_httpsig_sfv_param_get(params, "type");

    return type != NULL
           && type->type == NGX_AUTH_HTTPSIG_SFV_TOKEN
           && ngx_auth_httpsig_str_eq(&type->value, &directory);
}


/*
 * Scans one parsed Signature-Agent dictionary for usable entries
 * (String item, type-filtered) and records at most one match per
 * output: `*match` for the entry keyed like `label`, `*fallback` for
 * the first usable entry regardless of key. Both are set only if
 * still NULL on entry, so a caller folding several header lines keeps
 * whichever line's entry it saw first -- the label match takes
 * priority over the fallback across the whole set of lines.
 * `*ignored` is set when an entry keyed like `label` exists but is
 * unusable, so the caller can refuse the fallback.
 */
static void
ngx_auth_httpsig_profile_agent_entry(
    const ngx_auth_httpsig_sfv_dictionary_t *dict, const ngx_str_t *label,
    ngx_flag_t legacy_type, const ngx_str_t **match,
    const ngx_str_t **fallback, ngx_flag_t *ignored)
{
    ngx_auth_httpsig_sfv_dict_entry_t *entry;
    ngx_uint_t i;

    entry = dict->entries->elts;

    for (i = 0; i < dict->entries->nelts; i++) {
        if (entry[i].value.type != NGX_AUTH_HTTPSIG_SFV_MEMBER_ITEM
            || entry[i].value.item.bare.type != NGX_AUTH_HTTPSIG_SFV_STRING
            || !ngx_auth_httpsig_profile_agent_params_ok(
                entry[i].value.item.params, legacy_type))
        {
            if (label != NULL && label->len > 0
                && ngx_auth_httpsig_str_eq(&entry[i].key, label))
            {
                *ignored = 1;
            }

            continue;
        }

        if (*fallback == NULL) {
            *fallback = &entry[i].value.item.bare.value;
        }

        if (*match == NULL && label != NULL && label->len > 0
            && ngx_auth_httpsig_str_eq(&entry[i].key, label))
        {
            *match = &entry[i].value.item.bare.value;
        }
    }
}


/*
 * Signature-Agent is carried as a Dictionary per the current
 * web-bot-auth draft, and as a bare sf-string Item in earlier
 * revisions still seen in real crawler traffic. Resolves `raws` (its
 * header lines, in receipt order, unjoined) to the
 * https URL it carries, trying each line as: a Dictionary (label
 * match preferred, else first param-ok entry, across all lines), then
 * an sf-string Item, then the raw field bytes unchanged. A line that
 * parses as a well-formed Dictionary is never re-interpreted as a
 * lower form, even if it has no usable entry.
 *
 * Either way, the reconstructed signature base string uses the raw
 * field value unchanged, so this ambiguity never affects verification
 * -- only $httpsig_agent / key-directory host extraction.
 *
 * The raw-value fallback bypasses SFV parsing, so it would otherwise
 * skip the length limit that ngx_auth_httpsig_sfv_parse_item()
 * enforces internally; apply the same limit here up front so all
 * paths are bounded identically.
 */
static ngx_int_t
ngx_auth_httpsig_profile_agent_url(ngx_pool_t *pool,
    const ngx_array_t *raws, const ngx_str_t *label, ngx_flag_t legacy_type,
    ngx_str_t *url)
{
    ngx_str_t *line;
    ngx_auth_httpsig_sfv_dictionary_t *dict;
    ngx_auth_httpsig_sfv_item_t *item;
    const ngx_str_t *match, *fallback;
    ngx_flag_t ignored;
    ngx_uint_t i;

    match = NULL;
    fallback = NULL;
    ignored = 0;

    line = raws->elts;

    for (i = 0; i < raws->nelts; i++) {
        if (line[i].len == 0 || line[i].len > NGX_AUTH_HTTPSIG_MAX_SFV_LENGTH) {
            continue;
        }

        if (ngx_auth_httpsig_sfv_parse_dictionary(pool, &line[i], &dict, NULL)
            == NGX_OK)
        {
            ngx_auth_httpsig_profile_agent_entry(dict, label, legacy_type,
                                                 &match, &fallback, &ignored);

            if (match != NULL) {
                break;
            }

            continue;
        }

        if (ngx_auth_httpsig_sfv_parse_item(pool, &line[i], &item, NULL)
            == NGX_OK && item->bare.type == NGX_AUTH_HTTPSIG_SFV_STRING)
        {
            if (fallback == NULL) {
                fallback = &item->bare.value;
            }

            continue;
        }

        if (fallback == NULL) {
            fallback = &line[i];
        }
    }

    if (match != NULL) {
        *url = *match;
        return NGX_OK;
    }

    /* the signer's own member is unusable (e.g. it carries a parameter):
     * another member's directory must not stand in for it */
    if (ignored) {
        return NGX_DECLINED;
    }

    if (fallback != NULL) {
        *url = *fallback;
        return NGX_OK;
    }

    return NGX_DECLINED;
}


/*
 * Locates the host and authority (host, plus ":<port>" if present)
 * spans within `url`'s underlying https URL. The output pointers are
 * only set when this returns NGX_OK.  Shared by
 * ngx_auth_httpsig_profile_agent_host() (host only, for
 * $httpsig_agent) and ngx_auth_httpsig_profile_agent_authority() (full
 * authority, for key-directory allow-list matching and dialing).
 */
static ngx_int_t
ngx_auth_httpsig_profile_agent_bounds(const ngx_str_t *url,
    u_char **host_start, u_char **host_end, u_char **authority_end)
{
    u_char *start, *end_of_authority, *end, *p, *host_begin, *host_stop;

    if (url->len < 8
        || ngx_strncasecmp(url->data, (u_char *) "https://", 8) != 0)
    {
        return NGX_DECLINED;
    }

    end = url->data + url->len;
    start = url->data + 8;
    end_of_authority = start;

    while (end_of_authority < end && *end_of_authority != '/'
           && *end_of_authority != '?' && *end_of_authority != '#')
    {
        end_of_authority++;
    }

    /* strip userinfo: host starts after the last '@' in the authority */
    for (p = end_of_authority; p > start; p--) {
        if (*(p - 1) == '@') {
            start = p;
            break;
        }
    }

    if (start >= end_of_authority) {
        return NGX_DECLINED;
    }

    host_begin = start;

    if (*start == '[') {
        /* bracketed IPv6 literal: host runs up to the matching ']' */
        p = start + 1;

        while (p < end_of_authority && *p != ']') {
            if (!((*p >= '0' && *p <= '9')
                  || (*p >= 'a' && *p <= 'f')
                  || (*p >= 'A' && *p <= 'F')
                  || *p == ':'))
            {
                return NGX_DECLINED;
            }

            p++;
        }

        if (p >= end_of_authority || p == start + 1) {
            return NGX_DECLINED;
        }

        p++;

    } else {
        p = start;

        while (p < end_of_authority && *p != ':') {
            if (!((*p >= 'a' && *p <= 'z')
                  || (*p >= 'A' && *p <= 'Z')
                  || (*p >= '0' && *p <= '9')
                  || *p == '-' || *p == '.'))
            {
                return NGX_DECLINED;
            }

            p++;
        }
    }

    host_stop = p;

    if (host_stop < end_of_authority) {
        if (*host_stop != ':' || host_stop + 1 == end_of_authority) {
            return NGX_DECLINED;
        }

        for (p = host_stop + 1; p < end_of_authority; p++) {
            if (*p < '0' || *p > '9') {
                return NGX_DECLINED;
            }
        }
    }

    if (host_stop == host_begin) {
        return NGX_DECLINED;
    }

    *host_start = host_begin;
    *host_end = host_stop;
    *authority_end = end_of_authority;

    return NGX_OK;
}


/* Lowercases [start, end) into a freshly allocated `out`. */
static void
ngx_auth_httpsig_profile_agent_copy(ngx_pool_t *pool, u_char *start,
    u_char *end, ngx_str_t *out)
{
    ngx_str_t value;

    value.len = (size_t) (end - start);

    value.data = ngx_pnalloc(pool, value.len);
    if (value.data == NULL) {
        return;
    }

    ngx_strlow(value.data, start, value.len);

    *out = value;
}


void
ngx_auth_httpsig_profile_agent_host(ngx_pool_t *pool,
    const ngx_array_t *raws, const ngx_str_t *label, ngx_flag_t legacy_type,
    ngx_str_t *out)
{
    ngx_str_t url;
    u_char *host_start, *host_end, *authority_end;

    out->len = 0;
    out->data = NULL;

    if (raws == NULL
        || ngx_auth_httpsig_profile_agent_url(pool, raws, label, legacy_type,
                                              &url)
        != NGX_OK
        || ngx_auth_httpsig_profile_agent_bounds(&url, &host_start,
                                                 &host_end, &authority_end)
        != NGX_OK)
    {
        return;
    }

    ngx_auth_httpsig_profile_agent_copy(pool, host_start, host_end, out);
}


void
ngx_auth_httpsig_profile_agent_authority(ngx_pool_t *pool,
    const ngx_array_t *raws, const ngx_str_t *label, ngx_flag_t legacy_type,
    ngx_str_t *out)
{
    ngx_str_t url;
    u_char *host_start, *host_end, *authority_end;

    out->len = 0;
    out->data = NULL;

    if (raws == NULL
        || ngx_auth_httpsig_profile_agent_url(pool, raws, label, legacy_type,
                                              &url)
        != NGX_OK
        || ngx_auth_httpsig_profile_agent_bounds(&url, &host_start,
                                                 &host_end, &authority_end)
        != NGX_OK)
    {
        return;
    }

    ngx_auth_httpsig_profile_agent_copy(pool, host_start, authority_end,
                                        out);
}



static ngx_int_t
ngx_auth_httpsig_agent_hex_value(u_char c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }

    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }

    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }

    return -1;
}


static ngx_flag_t
ngx_auth_httpsig_agent_unreserved(u_char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
           || (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_'
           || c == '~';
}


/*
 * Normalizes `path` per RFC 3986 6.2.2: percent-encoded unreserved
 * characters are decoded, other escapes get uppercase hex, and
 * dot-segments are removed (5.2.4). Decoding runs first so "%2e%2e" is
 * seen as "..". `out` must hold at least `len` + 1 bytes; the result
 * never outgrows the input. Returns NGX_OK with the result length in
 * `*out_len`, NGX_DECLINED on a malformed escape, NGX_ERROR on
 * allocation failure.
 */
static ngx_int_t
ngx_auth_httpsig_agent_normalize_path(ngx_pool_t *pool, const u_char *path,
    size_t len, u_char *out, size_t *out_len)
{
    static const u_char hex[] = "0123456789ABCDEF";
    u_char *dec, *d, *w, *seg;
    const u_char *end;
    size_t i, seg_len;
    ngx_int_t hi, lo;
    u_char c;

    dec = ngx_pnalloc(pool, len + 1);
    if (dec == NULL) {
        return NGX_ERROR;
    }

    d = dec;

    for (i = 0; i < len; i++) {
        c = path[i];

        if (c != '%') {
            *d++ = c;
            continue;
        }

        if (len - i < 3) {
            return NGX_DECLINED;
        }

        hi = ngx_auth_httpsig_agent_hex_value(path[i + 1]);
        lo = ngx_auth_httpsig_agent_hex_value(path[i + 2]);

        if (hi < 0 || lo < 0) {
            return NGX_DECLINED;
        }

        c = (u_char) ((hi << 4) | lo);

        if (ngx_auth_httpsig_agent_unreserved(c)) {
            *d++ = c;

        } else {
            *d++ = '%';
            *d++ = hex[c >> 4];
            *d++ = hex[c & 0x0f];
        }

        i += 2;
    }

    end = d;
    d = dec;
    w = out;

    while (d < end) {
        /* d is at the '/' that opens the next segment */
        seg = d + 1;
        d = seg;

        while (d < end && *d != '/') {
            d++;
        }

        seg_len = (size_t) (d - seg);

        if (seg_len == 1 && seg[0] == '.') {
            if (d == end) {
                *w++ = '/';
            }

            continue;
        }

        if (seg_len == 2 && seg[0] == '.' && seg[1] == '.') {
            if (w > out) {
                do {
                    w--;
                } while (w > out && *w != '/');
            }

            if (d == end) {
                *w++ = '/';
            }

            continue;
        }

        *w++ = '/';
        w = ngx_cpymem(w, seg, seg_len);
    }

    if (w == out) {
        *w++ = '/';
    }

    *out_len = (size_t) (w - out);

    return NGX_OK;
}


/*
 * Normalizes an https URL to the form used as an agent identity: scheme
 * and host lowercased, userinfo and default port (443) removed, empty
 * path made "/", path normalized (RFC 3986 6.2.2 / 6.2.3), query and
 * fragment dropped from the identifier.
 *
 * Returns NGX_OK with `out` set, NGX_DECLINED for a value that is not a
 * usable https URL (including a malformed percent escape or a port
 * above 65535), NGX_ERROR on allocation failure.
 */
ngx_int_t
ngx_auth_httpsig_agent_url_normalize(ngx_pool_t *pool, const ngx_str_t *url,
    ngx_str_t *out)
{
    u_char *host_start, *host_end, *authority_end, *path_start, *path_end;
    u_char *end, *p, *buf;
    size_t path_len, norm_len;
    ngx_uint_t port;
    ngx_int_t rc;

    if (pool == NULL || url == NULL || out == NULL) {
        return NGX_ERROR;
    }

    if (ngx_auth_httpsig_profile_agent_bounds(url, &host_start, &host_end,
                                              &authority_end)
        != NGX_OK)
    {
        return NGX_DECLINED;
    }

    port = 443;

    if (host_end < authority_end) {
        port = 0;

        for (p = host_end + 1; p < authority_end; p++) {
            port = port * 10 + (ngx_uint_t) (*p - '0');

            if (port > 65535) {
                return NGX_DECLINED;
            }
        }

        if (port == 0) {
            return NGX_DECLINED;
        }
    }

    end = url->data + url->len;
    path_start = authority_end;
    path_end = path_start;

    while (path_end < end && *path_end != '?' && *path_end != '#') {
        path_end++;
    }

    path_len = (size_t) (path_end - path_start);

    /* "https://" + host + ":65535" + path (never longer than its input) */
    buf = ngx_pnalloc(pool, 8 + (size_t) (host_end - host_start) + 6
                            + path_len + 1);
    if (buf == NULL) {
        return NGX_ERROR;
    }

    p = ngx_cpymem(buf, "https://", 8);
    ngx_strlow(p, host_start, (size_t) (host_end - host_start));
    p += host_end - host_start;

    if (port != 443) {
        /* rendered by hand: the unit-test nginx shim has no "%ui" */
        u_char digits[5];
        size_t n;

        for (n = 0; port > 0; port /= 10) {
            digits[n++] = (u_char) ('0' + port % 10);
        }

        *p++ = ':';

        while (n > 0) {
            *p++ = digits[--n];
        }
    }

    rc = ngx_auth_httpsig_agent_normalize_path(pool, path_start, path_len, p,
                                               &norm_len);
    if (rc != NGX_OK) {
        return rc;
    }

    p += norm_len;

    out->data = buf;
    out->len = (size_t) (p - buf);

    return NGX_OK;
}


void
ngx_auth_httpsig_profile_agent_identity(ngx_pool_t *pool,
    const ngx_array_t *raws, const ngx_str_t *label, ngx_flag_t legacy_type,
    ngx_str_t *out)
{
    ngx_str_t url;

    out->len = 0;
    out->data = NULL;

    if (raws == NULL
        || ngx_auth_httpsig_profile_agent_url(pool, raws, label, legacy_type,
                                              &url)
        != NGX_OK)
    {
        return;
    }

    if (ngx_auth_httpsig_agent_url_normalize(pool, &url, out) != NGX_OK) {
        out->len = 0;
        out->data = NULL;
    }
}


/*
 * Rejects a request target that must not be forwarded to the directory
 * host. The path is checked as sent: "%2e" / "%2f" are refused outright
 * rather than decoded, so a dot-segment or an extra separator cannot be
 * smuggled past the literal checks.
 */
static ngx_flag_t
ngx_auth_httpsig_agent_path_ok(const u_char *path, size_t path_len,
    const u_char *query, size_t query_len)
{
    const u_char *p, *end, *seg;
    size_t seg_len, i;

    if (path_len + query_len > NGX_AUTH_HTTPSIG_AGENT_PATH_MAX) {
        return 0;
    }

    end = path + path_len;

    for (p = path; p < end; p++) {
        if (*p <= ' ' || *p >= 0x7f || *p == '\\' || *p == ';') {
            return 0;
        }

        /* an escaped control character (%00-%1f, %7f) */
        if (*p == '%' && end - p >= 3
            && ((p[1] == '0') || (p[1] == '1')
                || (p[1] == '7' && (p[2] == 'f' || p[2] == 'F'))))
        {
            return 0;
        }

        /* an escaped dot, slash or percent (%2e, %2f, %25), or an
         * escaped backslash (%5c) */
        if (*p == '%' && end - p >= 3
            && ((p[1] == '2' && (p[2] == 'e' || p[2] == 'E' || p[2] == 'f'
                                 || p[2] == 'F' || p[2] == '5'))
                || (p[1] == '5' && (p[2] == 'c' || p[2] == 'C'))))
        {
            return 0;
        }
    }

    for (i = 0; i < query_len; i++) {
        if (query[i] <= ' ' || query[i] >= 0x7f) {
            return 0;
        }
    }

    for (seg = path; seg < end; ) {
        seg++;
        p = seg;

        while (p < end && *p != '/') {
            p++;
        }

        seg_len = (size_t) (p - seg);

        if ((seg_len == 1 && seg[0] == '.')
            || (seg_len == 2 && seg[0] == '.' && seg[1] == '.'))
        {
            return 0;
        }

        seg = p;
    }

    return 1;
}


ngx_int_t
ngx_auth_httpsig_profile_agent_target(ngx_pool_t *pool,
    const ngx_array_t *raws, const ngx_str_t *label, ngx_flag_t legacy_type,
    const ngx_str_t *well_known_path, ngx_auth_httpsig_agent_target_t *target)
{
    ngx_str_t url, synth;
    u_char *host_start, *host_end, *authority_end, *end, *path_end, *p;
    u_char *query;
    size_t path_len, query_len;
    ngx_int_t rc;

    if (pool == NULL || raws == NULL || well_known_path == NULL
        || target == NULL)
    {
        return NGX_ERROR;
    }

    ngx_memzero(target, sizeof(ngx_auth_httpsig_agent_target_t));

    if (ngx_auth_httpsig_profile_agent_url(pool, raws, label, legacy_type,
                                           &url)
        != NGX_OK
        || ngx_auth_httpsig_profile_agent_bounds(&url, &host_start,
                                                 &host_end, &authority_end)
        != NGX_OK)
    {
        return NGX_DECLINED;
    }

    ngx_auth_httpsig_profile_agent_copy(pool, host_start, authority_end,
                                        &target->authority);
    if (target->authority.data == NULL) {
        return NGX_ERROR;
    }

    end = url.data + url.len;
    path_end = authority_end;

    while (path_end < end && *path_end != '?' && *path_end != '#') {
        path_end++;
    }

    path_len = (size_t) (path_end - authority_end);
    query = NULL;
    query_len = 0;

    if (path_end < end && *path_end == '?') {
        query = path_end;
        p = path_end;

        while (p < end && *p != '#') {
            p++;
        }

        query_len = (size_t) (p - query);
    }

    /* the well-known URL in identity form, to tell completion and an
     * explicit well-known value from any other directory */
    synth.len = 8 + target->authority.len + well_known_path->len;
    synth.data = ngx_pnalloc(pool, synth.len);
    if (synth.data == NULL) {
        return NGX_ERROR;
    }

    p = ngx_cpymem(synth.data, "https://", 8);
    p = ngx_cpymem(p, target->authority.data, target->authority.len);
    ngx_memcpy(p, well_known_path->data, well_known_path->len);

    if (path_len == 0 || (path_len == 1 && authority_end[0] == '/')) {
        if (query_len > 0) {
            return NGX_DECLINED;
        }

        target->path = *well_known_path;

        rc = ngx_auth_httpsig_agent_url_normalize(pool, &synth, &target->url);
        if (rc != NGX_OK) {
            return rc;
        }

        target->cache_key = target->url;
        target->well_known = 1;
        return NGX_OK;
    }

    if (!ngx_auth_httpsig_agent_path_ok(authority_end, path_len, query,
                                        query_len))
    {
        return NGX_DECLINED;
    }

    target->path.len = path_len + query_len;
    target->path.data = ngx_pnalloc(pool, target->path.len);
    if (target->path.data == NULL) {
        return NGX_ERROR;
    }

    p = ngx_cpymem(target->path.data, authority_end, path_len);
    if (query_len > 0) {
        ngx_memcpy(p, query, query_len);
    }

    rc = ngx_auth_httpsig_agent_url_normalize(pool, &url, &target->url);
    if (rc != NGX_OK) {
        return rc;
    }

    if (query_len > 0) {
        target->cache_key.len = target->url.len + query_len;
        target->cache_key.data = ngx_pnalloc(pool, target->cache_key.len);
        if (target->cache_key.data == NULL) {
            return NGX_ERROR;
        }

        p = ngx_cpymem(target->cache_key.data, target->url.data,
                       target->url.len);
        ngx_memcpy(p, query, query_len);

    } else {
        target->cache_key = target->url;
    }

    {
        ngx_str_t wk;

        rc = ngx_auth_httpsig_agent_url_normalize(pool, &synth, &wk);
        if (rc != NGX_OK) {
            return rc;
        }

        target->well_known = query_len == 0 && wk.len == target->url.len
                             && ngx_memcmp(wk.data, target->url.data,
                                           wk.len) == 0;
    }

    return NGX_OK;
}
