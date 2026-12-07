/*
 * Copyright (c) Tatsuya Kamijo
 * Copyright (c) Bengo4.com, Inc.
 *
 * ngx_auth_httpsig_profile.h - matches a request's Signature-Input /
 * Signature fields against a named profile (e.g. web-bot-auth): which
 * parameters and covered components are required, and the time window
 * a signature must fall within. Profile definitions live in a single
 * table (ngx_auth_httpsig_profile_get()) so that churn in an
 * Internet-Draft profile is absorbed by editing table data, not the
 * verification code that walks it.
 */

#ifndef NGX_AUTH_HTTPSIG_PROFILE_H
#define NGX_AUTH_HTTPSIG_PROFILE_H


#include <ngx_config.h>
#include <ngx_core.h>

#include "ngx_auth_httpsig_base.h"
#include "ngx_auth_httpsig_keys.h"
#include "ngx_auth_httpsig_sfv.h"
#include "ngx_auth_httpsig_verify.h"


/* Bits of ngx_auth_httpsig_profile_t.required_params: which
 * Signature-Input parameters a profile mandates. */
#define NGX_AUTH_HTTPSIG_PARAM_CREATED   0x0001
#define NGX_AUTH_HTTPSIG_PARAM_EXPIRES   0x0002
#define NGX_AUTH_HTTPSIG_PARAM_KEYID     0x0004
#define NGX_AUTH_HTTPSIG_PARAM_ALG       0x0008
#define NGX_AUTH_HTTPSIG_PARAM_NONCE     0x0010
#define NGX_AUTH_HTTPSIG_PARAM_TAG       0x0020

/* Bits of ngx_auth_httpsig_profile_t.any_of_components /
 * all_of_components: covered components a profile cares about. Any
 * component not listed here (e.g. an arbitrary HTTP field) still
 * contributes to the signature base string but never sets a bit. */
#define NGX_AUTH_HTTPSIG_COMP_METHOD           0x0001
#define NGX_AUTH_HTTPSIG_COMP_TARGET_URI       0x0002
#define NGX_AUTH_HTTPSIG_COMP_AUTHORITY        0x0004
#define NGX_AUTH_HTTPSIG_COMP_SCHEME           0x0008
#define NGX_AUTH_HTTPSIG_COMP_REQUEST_TARGET   0x0010
#define NGX_AUTH_HTTPSIG_COMP_PATH             0x0020
#define NGX_AUTH_HTTPSIG_COMP_QUERY            0x0040
#define NGX_AUTH_HTTPSIG_COMP_SIGNATURE_AGENT  0x0080


typedef struct {
    ngx_str_t   name;                  /* auth_httpsig_profile value */
    ngx_str_t   tag;
    ngx_uint_t  required_params;       /* all of these must be present */
    ngx_uint_t  any_of_components;     /* at least one must be covered */
    ngx_uint_t  all_of_components;     /* all of these must be covered */
    ngx_flag_t  require_agent_covered; /* see step 10 in the .c file */
    time_t      expires_max;
    time_t      max_skew;
    ngx_str_t   alg;                   /* accepted "alg" parameter value */
    ngx_str_t   directory_path;        /* key-directory well-known path,
                                        * for a dynamic fetch */
    ngx_str_t   directory_media_type;  /* accepted key-directory response
                                        * media type, besides
                                        * application/json */
} ngx_auth_httpsig_profile_t;

/*
 * A signature label selected out of Signature-Input, plus everything
 * derived from it while checking it against a profile. Only the
 * fields a profile's required_params bit demands are meaningful; the
 * rest are zeroed.
 */
typedef struct {
    ngx_str_t                                label;
    ngx_str_t                                keyid;
    ngx_str_t                                alg;
    ngx_str_t                                nonce;
    ngx_str_t                                tag;
    int64_t                                  created;
    int64_t                                  expires;
    ngx_uint_t                               present; /* NGX_AUTH_HTTPSIG_PARAM_* bits actually seen */
    ngx_uint_t                               covered; /* NGX_AUTH_HTTPSIG_COMP_* bits actually seen */
    const ngx_auth_httpsig_sfv_inner_list_t *components;
    ngx_str_t                                signature; /* raw bytes, decoded from the Signature field */
    ngx_str_t                                agent_host; /* set only once verification succeeds,
                                                          * and only when the directory is the
                                                          * profile's well-known one */
    ngx_str_t                                agent_url;  /* normalized directory URL; set only
                                                          * once verification succeeds */
} ngx_auth_httpsig_signature_t;

/*
 * now == 0 means "use ngx_time()"; tests inject a fixed value instead
 * so that time-window checks are deterministic.
 *
 * kid_fallback_keys is NULL unless the caller opted into
 * "auth_httpsig_keyid_fallback_allow on", in which case it is the
 * keyset (scoped by the caller, never the static JWKS)
 * that a keyid matching a raw JWK `kid` -- but no thumbprint -- is
 * additionally allowed to verify against. See
 * ngx_auth_httpsig_verify_ed25519() for the full contract.
 */
typedef struct {
    const ngx_auth_httpsig_profile_t *profile;
    const ngx_auth_httpsig_keys_t    *keys;
    const ngx_auth_httpsig_keys_t    *kid_fallback_keys;
    time_t                            expires_max;
    time_t                            max_skew;
    time_t                            now;
    ngx_flag_t                        agent_legacy_type; /* accept
                                                          * "type=directory"
                                                          * members */
} ngx_auth_httpsig_profile_ctx_t;


/* Looks up a profile by its configured name (e.g. "web-bot-auth").
 * Returns NULL if no such profile is defined. */
const ngx_auth_httpsig_profile_t *ngx_auth_httpsig_profile_get(
    const ngx_str_t *name);

/*
 * Verifies `req` against `pctx->profile`, end to end: selects the
 * Signature-Input label tagged for this profile, checks its
 * parameters and covered components, checks its time window,
 * reconstructs the signature base string, and verifies the signature.
 *
 * Steps up to and including selecting the tagged label are fail-open:
 * "no such label" means the request simply carries no signature this
 * profile cares about (NGX_AUTH_HTTPSIG_RESULT_NOT_SIGNED), the same
 * as an unsigned request. Every step after that is fail-closed: any
 * failure is an ordinary, client-visible "not verified" outcome, never
 * silently treated as "not signed".
 *
 * Return value:
 *   NGX_OK        `*result` is NGX_AUTH_HTTPSIG_RESULT_OK; `sig` holds
 *                 the verified signature's fields, including
 *                 `agent_host`.
 *   NGX_DECLINED  `*result` explains why verification did not
 *                 succeed (including NOT_SIGNED). An ordinary
 *                 outcome, not an internal error.
 *   NGX_ERROR     a required argument is NULL, or pool allocation
 *                 failed; `*result` is left unset.
 */
ngx_int_t ngx_auth_httpsig_profile_verify(ngx_pool_t *pool,
    const ngx_auth_httpsig_profile_ctx_t *pctx,
    const ngx_auth_httpsig_request_t *req,
    ngx_auth_httpsig_signature_t *sig,
    ngx_auth_httpsig_result_t *result);

/*
 * Checks `sig` (already selected and parsed) against `profile`'s
 * parameter, component, and Signature-Agent requirements only: no SFV
 * parsing, time window, or cryptographic verification. Exposed so
 * unit tests can cover profile matching without building a full
 * request and keyset.
 *
 * Return value: NGX_OK (`*result` is NGX_AUTH_HTTPSIG_RESULT_OK) or
 * NGX_DECLINED (`*result` is NGX_AUTH_HTTPSIG_RESULT_PROFILE_MISMATCH).
 */
ngx_int_t ngx_auth_httpsig_profile_match(
    const ngx_auth_httpsig_profile_t *profile,
    const ngx_auth_httpsig_signature_t *sig,
    ngx_auth_httpsig_result_t *result);

/*
 * Selects the Signature-Input label tagged for `profile`, checking it
 * against the profile's required parameters and covered components
 * (via ngx_auth_httpsig_profile_match()) but not time window or
 * signature: an Inner List that would fail
 * ngx_auth_httpsig_profile_verify() on those grounds is rejected here
 * too, so it never triggers a directory fetch. `signature_input` is
 * the field's header lines, in receipt order,
 * unjoined (as ngx_auth_httpsig_profile_agent_host() /
 * ngx_auth_httpsig_profile_agent_authority() take theirs) -- this
 * function joins them itself with ", " since, unlike Signature-Agent,
 * Signature-Input labels are unique dictionary keys and folding is
 * safe and required to see entries split across lines.
 *
 * Exposed so the key-directory fetch path (PREACCESS) can resolve
 * which Signature-Agent entry to trust using the same tag-matched
 * label that verification will later select, rather than guessing
 * independently.
 *
 * `keyid` is an optional (nullable) out argument: on NGX_OK it is set
 * to the selected entry's `keyid` parameter, so the same fetch path
 * can check whether the cached key directory already covers it
 * without re-parsing Signature-Input. On NGX_DECLINED or NGX_ERROR
 * it is left untouched.
 *
 * Return value:
 *   NGX_OK        `*label` (and `*keyid`, if non-NULL) holds the
 *                 selected entry's data.
 *   NGX_DECLINED  no line, no entry tagged for `profile`, the field
 *                 does not parse as a well-formed dictionary, or the
 *                 entry fails ngx_auth_httpsig_profile_match().
 *   NGX_ERROR     a required argument is NULL, or pool allocation
 *                 failed.
 */
ngx_int_t ngx_auth_httpsig_profile_select_label(ngx_pool_t *pool,
    const ngx_auth_httpsig_profile_t *profile,
    const ngx_array_t *signature_input, ngx_str_t *label,
    ngx_str_t *keyid);

/*
 * Extracts the lowercased host (no port) of a Signature-Agent field,
 * leaving `out` empty unless a usable https URL is found. `raws` are
 * the field's header lines, in receipt order, unjoined:
 * each line is tried as a Dictionary, then a bare sf-string Item,
 * then raw bytes. `label` (may be NULL / empty) is the Signature-Input
 * label the caller is about to verify against; a Dictionary entry
 * keyed the same is preferred over the first usable entry, across all
 * lines. A member carrying parameters is ignored; `legacy_type` also
 * accepts a member whose only parameter is `type=directory`.
 * Exposed so $httpsig_agent can be derived from an
 * as-yet-unverified Signature-Agent value, before signature
 * verification has run.
 */
void ngx_auth_httpsig_profile_agent_host(ngx_pool_t *pool,
    const ngx_array_t *raws, const ngx_str_t *label, ngx_flag_t legacy_type,
    ngx_str_t *out);

/*
 * Extracts the lowercased authority (host, plus ":<port>" if present)
 * of a Signature-Agent field, leaving `out` empty unless a usable
 * https URL is found. See ngx_auth_httpsig_profile_agent_host() for
 * `raws` / `label`. Exposed so the key-directory fetch path can match
 * it against "auth_httpsig_agent_allow" entries and dial it
 * directly, both of which need the exact authority, not just the
 * hostname.
 */
void ngx_auth_httpsig_profile_agent_authority(ngx_pool_t *pool,
    const ngx_array_t *raws, const ngx_str_t *label, ngx_flag_t legacy_type,
    ngx_str_t *out);

/*
 * Normalizes an https URL into the identifier form used for a
 * Signature-Agent identity: lowercase scheme and host, no userinfo, no
 * default port, empty path as "/", RFC 3986 6.2.2 path normalization
 * (case of escapes, decoded unreserved characters, dot-segments), and
 * no query or fragment. Two values naming the same URL normalize to the
 * same octets.
 *
 * Return value:
 *   NGX_OK        `*out` holds the normalized URL.
 *   NGX_DECLINED  not a usable https URL (or a malformed escape / port).
 *   NGX_ERROR     a required argument is NULL, or allocation failed.
 */
ngx_int_t ngx_auth_httpsig_agent_url_normalize(ngx_pool_t *pool,
    const ngx_str_t *url, ngx_str_t *out);

/*
 * Resolves a Signature-Agent field (see
 * ngx_auth_httpsig_profile_agent_host() for `raws` / `label` /
 * `legacy_type`) to its normalized URL, leaving `out` empty when none
 * is usable.
 */
void ngx_auth_httpsig_profile_agent_identity(ngx_pool_t *pool,
    const ngx_array_t *raws, const ngx_str_t *label, ngx_flag_t legacy_type,
    ngx_str_t *out);

/* Longest "path[?query]" accepted as a key-directory fetch target. */
#define NGX_AUTH_HTTPSIG_AGENT_PATH_MAX  1024

/*
 * Where a Signature-Agent member points: the fetch target and the
 * identity derived from it.
 */
typedef struct {
    ngx_str_t   authority;   /* lowercased host[:port] */
    ngx_str_t   path;        /* request target to fetch: path[?query] */
    ngx_str_t   url;         /* normalized URL of the directory fetched
                              * (no query); the identity */
    ngx_str_t   cache_key;   /* url plus the query, so a directory
                              * fetched with a query never shares an
                              * entry with the plain URL */
    ngx_flag_t  well_known;  /* the directory is at the well-known path,
                              * so it names the domain */
} ngx_auth_httpsig_agent_target_t;

/*
 * Resolves a Signature-Agent field (see
 * ngx_auth_httpsig_profile_agent_host() for `raws` / `label` /
 * `legacy_type`) to a fetch target. An empty path or "/" is completed
 * to `well_known_path` (without the query); any other path and query are
 * fetched as sent. A path that carries a control character or space, an
 * escaped "/" or ".", a dot-segment or a malformed escape, or a target
 * longer than NGX_AUTH_HTTPSIG_AGENT_PATH_MAX is not usable.
 *
 * Return value:
 *   NGX_OK        `*target` is filled.
 *   NGX_DECLINED  no usable https member, or an unusable path.
 *   NGX_ERROR     a required argument is NULL, or allocation failed.
 */
ngx_int_t ngx_auth_httpsig_profile_agent_target(ngx_pool_t *pool,
    const ngx_array_t *raws, const ngx_str_t *label, ngx_flag_t legacy_type,
    const ngx_str_t *well_known_path, ngx_auth_httpsig_agent_target_t *target);


#endif /* NGX_AUTH_HTTPSIG_PROFILE_H */
