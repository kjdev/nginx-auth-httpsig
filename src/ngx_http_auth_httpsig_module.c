/*
 * Copyright (c) Tatsuya Kamijo
 * Copyright (c) Bengo4.com, Inc.
 */

#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>

#include <nxe_phase.h>

#include "ngx_auth_httpsig_base.h"
#include "ngx_auth_httpsig_cache.h"
#include "ngx_auth_httpsig_directory.h"
#include "ngx_auth_httpsig_keys.h"
#include "ngx_auth_httpsig_keys_cache.h"
#include "ngx_auth_httpsig_nonce_store.h"
#include "ngx_auth_httpsig_profile.h"
#include "ngx_auth_httpsig_verify.h"


#define NGX_HTTP_AUTH_HTTPSIG_MODE_OFF       0
#define NGX_HTTP_AUTH_HTTPSIG_MODE_OBSERVE   1
#define NGX_HTTP_AUTH_HTTPSIG_MODE_ENFORCE   2

#define NGX_HTTP_AUTH_HTTPSIG_NONCE_STORE_OFF     0
#define NGX_HTTP_AUTH_HTTPSIG_NONCE_STORE_SHM     1
#define NGX_HTTP_AUTH_HTTPSIG_NONCE_STORE_REDIS   2

#define NGX_HTTP_AUTH_HTTPSIG_NONCE_FAILURE_OPEN    0
#define NGX_HTTP_AUTH_HTTPSIG_NONCE_FAILURE_CLOSED  1


typedef struct {
    ngx_auth_httpsig_keys_t *keys;
} ngx_http_auth_httpsig_jwks_conf_t;

typedef struct {
    const ngx_auth_httpsig_profile_t *def;
    time_t                            expires_max;
    time_t                            max_skew;
} ngx_http_auth_httpsig_profile_conf_t;

typedef struct {
    ngx_array_t *allow;          /* ngx_str_t normalized.
                                  * NULL = undeclared, nelts == 0 = explicit
                                  * "off". */
    ngx_str_t    request_uri;
    size_t       max_size;
    time_t       cache_min_ttl;
    time_t       cache_max_ttl;
    time_t       key_rotation_retry_ttl;
    ngx_int_t    path_max_entries;
    ngx_flag_t   enabled;        /* derived at merge */
} ngx_http_auth_httpsig_directory_conf_t;

typedef struct {
    ngx_uint_t  status_parse_error;
    ngx_uint_t  status_missing;
    ngx_uint_t  status_replay;
    ngx_uint_t  status_invalid;
} ngx_http_auth_httpsig_status_conf_t;

typedef struct {
    ngx_uint_t  mode;
    ngx_int_t   scheme_index;                             /* nginx variable
                                                           * index consulted
                                                           * for @scheme;
                                                           * defaults to
                                                           * "scheme" */
    ngx_flag_t  keyid_fallback_allow;
    ngx_flag_t  agent_legacy_type;
    ngx_flag_t  accept_signature;                        /* send Accept-Signature
                                                          * with a 403 */
    ngx_flag_t  require;
    ngx_flag_t  nonce_required;                          /* reject a verified
                                                          * signature that has
                                                          * no "nonce" */
    ngx_uint_t  nonce_store_failure;                     /* open/closed:
                                                          * outcome when the
                                                          * nonce store is
                                                          * unavailable */
    ngx_uint_t  nonce_store;                             /* off/shm/redis
                                                          * selector; each
                                                          * location
                                                          * inherits the
                                                          * parent's
                                                          * choice like
                                                          * "mode" */
    ngx_http_auth_httpsig_jwks_conf_t       jwks;
    ngx_http_auth_httpsig_profile_conf_t    profile;
    ngx_http_auth_httpsig_directory_conf_t  directory;
    ngx_http_auth_httpsig_status_conf_t     status;
} ngx_http_auth_httpsig_loc_conf_t;

typedef struct {
    ngx_shm_zone_t *shm_zone;
    ngx_flag_t      dynamic;                 /* true if the dynamic key
                                              * directory is enabled
                                              * anywhere in the whole
                                              * config */
    ngx_flag_t      access_used;                 /* true if
                                                  * "auth_httpsig_mode
                                                  * enforce" or
                                                  * "auth_httpsig_require"
                                                  * is set anywhere in the
                                                  * whole config */
    ngx_auth_httpsig_keys_cache_t *local_keys;  /* NULL unless dynamic */

    ngx_uint_t                     nonce_store_backend; /* the single backend selected by
                                                         * "auth_httpsig_nonce_store" across
                                                         * the whole config; OFF (0, the
                                                         * pcalloc default) means "none
                                                         * selected yet", checked/set while
                                                         * merging each location */
    ngx_auth_httpsig_nonce_redis_conf_t  nonce_redis;
    ngx_shm_zone_t                      *nonce_shm_zone;
} ngx_http_auth_httpsig_main_conf_t;

/* done == 1 means "already evaluated this request" (memoizes evaluation
 * across the get_handler calls of the $httpsig_* variables); keyid/agent
 * are only ever set from the RESULT_OK branch of
 * ngx_http_auth_httpsig_evaluate(), so a failed verification always
 * leaves them empty. directory_host/directory_done/claimed/
 * keys_unavailable/directory_reason/jwks/directory_generation are set by
 * the dynamic key-directory phase handler, not by evaluate():
 * directory_done marks that the fetch dance (hit / declined /
 * claimed-and-fetched) has run to completion for this request, claimed
 * marks that this worker currently holds the SHM fetch right for
 * directory_host and must release it, keys_unavailable records that a
 * fetch was attempted but did not yield usable keys (allow-list miss,
 * cache miss while another worker fetches, or a rejected/unparsable
 * response), which evaluate() maps to
 * NGX_AUTH_HTTPSIG_RESULT_KEY_UNAVAILABLE instead of
 * NGX_AUTH_HTTPSIG_RESULT_UNKNOWN_KEYID or
 * NGX_AUTH_HTTPSIG_RESULT_KEYID_NOT_THUMBPRINT, and directory_reason
 * records why
 * (only meaningful alongside keys_unavailable). jwks/directory_generation
 * identify the fetched document (bytes and SHM generation, respectively)
 * without parsing it; evaluate() resolves them into a keyset through the
 * worker-local parse cache, so no parsed-keys pointer is carried in this
 * struct across the PREACCESS/content boundary (see
 * ngx_http_auth_httpsig_resolve_keys()). internal_error is set by
 * evaluate() itself, for the NGX_ERROR cases that leave ctx->result at
 * NOT_SIGNED (fail-open) but still deserve a distinct $httpsig_error
 * token from "not signed". nonce_store_unavailable is likewise set by
 * evaluate() (via ngx_http_auth_httpsig_check_nonce()) whenever the
 * configured nonce store could not be consulted; the request still
 * fails open (ctx->result stays OK), but $httpsig_error surfaces
 * "nonce_store_unavailable" so this is distinguishable from an actual
 * replay. */
typedef struct {
    unsigned                         done:1;
    unsigned                         directory_done:1;
    unsigned                         claimed:1;
    unsigned                         keys_unavailable:1;
    unsigned                         internal_error:1;
    unsigned                         nonce_store_unavailable:1;
    ngx_auth_httpsig_result_t        result;
    ngx_auth_httpsig_fetch_reason_t  directory_reason;
    ngx_str_t                        keyid;
    ngx_str_t                        agent;
    ngx_str_t                        agent_url;
    ngx_str_t                        directory_host;
    ngx_str_t                        directory_path;
    ngx_str_t                        directory_key;  /* normalized URL:
                                                      * cache key */
    ngx_str_t                        jwks;           /* fetched body,
                                                      * r->pool */
    ngx_uint_t                       directory_generation;
} ngx_http_auth_httpsig_ctx_t;

/* Backstop for ngx_http_auth_httpsig_directory_handler(): if the request
 * ends (client abort, internal error) while ctx->claimed is still set --
 * meaning the ordinary release path in
 * ngx_http_auth_httpsig_directory_done() never ran -- this releases the
 * SHM fetch right so the host does not stay stuck BUSY forever. */
typedef struct {
    ngx_http_auth_httpsig_ctx_t  *ctx;
    ngx_auth_httpsig_cache_ctx_t *cache;
    ngx_str_t                     host;     /* the cache key */
    time_t                        retry_ttl;
} ngx_http_auth_httpsig_directory_cleanup_t;


static ngx_int_t ngx_http_auth_httpsig_add_variables(ngx_conf_t *cf);
static ngx_http_output_header_filter_pt ngx_http_auth_httpsig_next_header_filter;

static ngx_int_t ngx_http_auth_httpsig_init(ngx_conf_t *cf);
static ngx_int_t ngx_http_auth_httpsig_header_filter(ngx_http_request_t *r);
static ngx_int_t ngx_http_auth_httpsig_init_process(ngx_cycle_t *cycle);
#if (NGX_HAVE_AUTH_HTTPSIG_NONCE_REDIS)
static void ngx_http_auth_httpsig_exit_process(ngx_cycle_t *cycle);
#endif
static void *ngx_http_auth_httpsig_create_main_conf(ngx_conf_t *cf);
static void *ngx_http_auth_httpsig_create_loc_conf(ngx_conf_t *cf);
static char *ngx_http_auth_httpsig_merge_loc_conf(ngx_conf_t *cf,
    void *parent, void *child);

static char *ngx_http_auth_httpsig_set_jwks_file(ngx_conf_t *cf,
    ngx_command_t *cmd, void *conf);
static char *ngx_http_auth_httpsig_set_scheme_var(ngx_conf_t *cf,
    ngx_command_t *cmd, void *conf);
static char *ngx_http_auth_httpsig_set_profile(ngx_conf_t *cf,
    ngx_command_t *cmd, void *conf);
static char *ngx_http_auth_httpsig_set_agent_allow(ngx_conf_t *cf,
    ngx_command_t *cmd, void *conf);
static char *ngx_http_auth_httpsig_set_key_directory_request(ngx_conf_t *cf,
    ngx_command_t *cmd, void *conf);
static char *ngx_http_auth_httpsig_set_key_cache_zone(ngx_conf_t *cf,
    ngx_command_t *cmd, void *conf);
static ngx_int_t ngx_http_auth_httpsig_resolve_redis_host(ngx_conf_t *cf,
    ngx_auth_httpsig_nonce_redis_conf_t *conf);
static char *ngx_http_auth_httpsig_set_nonce_store_redis(ngx_conf_t *cf,
    ngx_command_t *cmd, void *conf);
static char *ngx_http_auth_httpsig_set_nonce_store_zone(ngx_conf_t *cf,
    ngx_command_t *cmd, void *conf);
static void ngx_http_auth_httpsig_cleanup_keys(void *data);

static ngx_int_t ngx_http_auth_httpsig_variable_unset(
    ngx_http_variable_value_t *v);
static ngx_int_t ngx_http_auth_httpsig_variable_set(
    ngx_http_variable_value_t *v, u_char *data, size_t len);
static ngx_int_t ngx_http_auth_httpsig_variable_verified(
    ngx_http_request_t *r, ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_auth_httpsig_variable_keyid(
    ngx_http_request_t *r, ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_auth_httpsig_variable_agent(
    ngx_http_request_t *r, ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_auth_httpsig_variable_directory_host(
    ngx_http_request_t *r, ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_auth_httpsig_variable_directory_path(
    ngx_http_request_t *r, ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_auth_httpsig_variable_agent_url(
    ngx_http_request_t *r, ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_auth_httpsig_variable_directory_hostname(
    ngx_http_request_t *r, ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_auth_httpsig_variable_error(
    ngx_http_request_t *r, ngx_http_variable_value_t *v, uintptr_t data);

static ngx_int_t ngx_http_auth_httpsig_access_handler(
    ngx_http_request_t *r);
static void ngx_http_auth_httpsig_add_accept_signature(ngx_http_request_t *r);
static void ngx_http_auth_httpsig_accept_signature_marker(void *data);
static ngx_flag_t ngx_http_auth_httpsig_accept_signature_pending(
    ngx_http_request_t *r);
static void ngx_http_auth_httpsig_accept_signature_mark(ngx_http_request_t *r);
static ngx_uint_t ngx_http_auth_httpsig_deny_code(ngx_http_request_t *r,
    ngx_uint_t code);
static ngx_int_t ngx_http_auth_httpsig_directory_handler(
    ngx_http_request_t *r);
static ngx_int_t ngx_http_auth_httpsig_directory_fail_open(
    ngx_http_auth_httpsig_ctx_t *ctx, ngx_auth_httpsig_fetch_reason_t reason);
static ngx_int_t ngx_http_auth_httpsig_directory_fail_open_release(
    ngx_http_auth_httpsig_ctx_t *ctx, ngx_auth_httpsig_cache_ctx_t *cache,
    time_t retry_ttl, ngx_auth_httpsig_fetch_reason_t reason);
static ngx_int_t ngx_http_auth_httpsig_directory_done(ngx_http_request_t *sr,
    void *data, ngx_int_t rc);
static void ngx_http_auth_httpsig_directory_cleanup(void *data);
static ngx_int_t ngx_http_auth_httpsig_evaluate(ngx_http_request_t *r,
    ngx_http_auth_httpsig_ctx_t **out);
static ngx_auth_httpsig_keys_t *ngx_http_auth_httpsig_resolve_keys(
    ngx_http_request_t *r, ngx_http_auth_httpsig_ctx_t *ctx);
static ngx_table_elt_t *ngx_http_auth_httpsig_find_header(
    ngx_list_t *list, const char *name, size_t len);
static ngx_int_t ngx_http_auth_httpsig_build_request(ngx_http_request_t *r,
    ngx_auth_httpsig_request_t *req);


static ngx_conf_enum_t ngx_http_auth_httpsig_mode[] = {
    { ngx_string("off"),     NGX_HTTP_AUTH_HTTPSIG_MODE_OFF },
    { ngx_string("observe"), NGX_HTTP_AUTH_HTTPSIG_MODE_OBSERVE },
    { ngx_string("enforce"), NGX_HTTP_AUTH_HTTPSIG_MODE_ENFORCE },
    { ngx_null_string, 0 }
};

static ngx_conf_enum_t ngx_http_auth_httpsig_nonce_store[] = {
    { ngx_string("off"),   NGX_HTTP_AUTH_HTTPSIG_NONCE_STORE_OFF },
    { ngx_string("shm"),   NGX_HTTP_AUTH_HTTPSIG_NONCE_STORE_SHM },
    { ngx_string("redis"), NGX_HTTP_AUTH_HTTPSIG_NONCE_STORE_REDIS },
    { ngx_null_string, 0 }
};

static ngx_conf_enum_t ngx_http_auth_httpsig_nonce_store_failure[] = {
    { ngx_string("open"),   NGX_HTTP_AUTH_HTTPSIG_NONCE_FAILURE_OPEN },
    { ngx_string("closed"), NGX_HTTP_AUTH_HTTPSIG_NONCE_FAILURE_CLOSED },
    { ngx_null_string, 0 }
};

static ngx_conf_num_bounds_t ngx_http_auth_httpsig_status_bounds = {
    ngx_conf_check_num_bounds, 400, 599
};

static ngx_command_t ngx_http_auth_httpsig_commands[] = {

    { ngx_string("auth_httpsig_mode"),
      NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_HTTP_LOC_CONF |
      NGX_CONF_TAKE1,
      ngx_conf_set_enum_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_auth_httpsig_loc_conf_t, mode),
      &ngx_http_auth_httpsig_mode },

    { ngx_string("auth_httpsig_require"),
      NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_HTTP_LOC_CONF |
      NGX_CONF_FLAG,
      ngx_conf_set_flag_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_auth_httpsig_loc_conf_t, require),
      NULL },

    { ngx_string("auth_httpsig_status_parse_error"),
      NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_HTTP_LOC_CONF |
      NGX_CONF_TAKE1,
      ngx_conf_set_num_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_auth_httpsig_loc_conf_t, status.status_parse_error),
      &ngx_http_auth_httpsig_status_bounds },

    { ngx_string("auth_httpsig_status_missing"),
      NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_HTTP_LOC_CONF |
      NGX_CONF_TAKE1,
      ngx_conf_set_num_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_auth_httpsig_loc_conf_t, status.status_missing),
      &ngx_http_auth_httpsig_status_bounds },

    { ngx_string("auth_httpsig_status_replay"),
      NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_HTTP_LOC_CONF |
      NGX_CONF_TAKE1,
      ngx_conf_set_num_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_auth_httpsig_loc_conf_t, status.status_replay),
      &ngx_http_auth_httpsig_status_bounds },

    { ngx_string("auth_httpsig_status_invalid"),
      NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_HTTP_LOC_CONF |
      NGX_CONF_TAKE1,
      ngx_conf_set_num_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_auth_httpsig_loc_conf_t, status.status_invalid),
      &ngx_http_auth_httpsig_status_bounds },

    { ngx_string("auth_httpsig_scheme_var"),
      NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_HTTP_LOC_CONF |
      NGX_CONF_TAKE1,
      ngx_http_auth_httpsig_set_scheme_var,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("auth_httpsig_jwks_file"),
      NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_HTTP_LOC_CONF |
      NGX_CONF_TAKE1,
      ngx_http_auth_httpsig_set_jwks_file,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("auth_httpsig_profile"),
      NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_HTTP_LOC_CONF |
      NGX_CONF_TAKE1,
      ngx_http_auth_httpsig_set_profile,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("auth_httpsig_expires_max"),
      NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_HTTP_LOC_CONF |
      NGX_CONF_TAKE1,
      ngx_conf_set_sec_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_auth_httpsig_loc_conf_t, profile.expires_max),
      NULL },

    { ngx_string("auth_httpsig_max_skew"),
      NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_HTTP_LOC_CONF |
      NGX_CONF_TAKE1,
      ngx_conf_set_sec_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_auth_httpsig_loc_conf_t, profile.max_skew),
      NULL },

    { ngx_string("auth_httpsig_agent_allow"),
      NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_HTTP_LOC_CONF |
      NGX_CONF_1MORE,
      ngx_http_auth_httpsig_set_agent_allow,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("auth_httpsig_keyid_fallback_allow"),
      NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_HTTP_LOC_CONF |
      NGX_CONF_FLAG,
      ngx_conf_set_flag_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_auth_httpsig_loc_conf_t, keyid_fallback_allow),
      NULL },

    { ngx_string("auth_httpsig_agent_legacy_type"),
      NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_HTTP_LOC_CONF |
      NGX_CONF_FLAG,
      ngx_conf_set_flag_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_auth_httpsig_loc_conf_t, agent_legacy_type),
      NULL },

    { ngx_string("auth_httpsig_accept_signature"),
      NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_HTTP_LOC_CONF |
      NGX_CONF_FLAG,
      ngx_conf_set_flag_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_auth_httpsig_loc_conf_t, accept_signature),
      NULL },

    { ngx_string("auth_httpsig_key_directory_request"),
      NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_HTTP_LOC_CONF |
      NGX_CONF_TAKE1,
      ngx_http_auth_httpsig_set_key_directory_request,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("auth_httpsig_key_directory_max_size"),
      NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_HTTP_LOC_CONF |
      NGX_CONF_TAKE1,
      ngx_conf_set_size_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_auth_httpsig_loc_conf_t, directory.max_size),
      NULL },

    { ngx_string("auth_httpsig_key_cache_min_ttl"),
      NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_HTTP_LOC_CONF |
      NGX_CONF_TAKE1,
      ngx_conf_set_sec_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_auth_httpsig_loc_conf_t, directory.cache_min_ttl),
      NULL },

    { ngx_string("auth_httpsig_key_cache_max_ttl"),
      NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_HTTP_LOC_CONF |
      NGX_CONF_TAKE1,
      ngx_conf_set_sec_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_auth_httpsig_loc_conf_t, directory.cache_max_ttl),
      NULL },

    { ngx_string("auth_httpsig_key_rotation_retry_ttl"),
      NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_HTTP_LOC_CONF |
      NGX_CONF_TAKE1,
      ngx_conf_set_sec_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_auth_httpsig_loc_conf_t,
               directory.key_rotation_retry_ttl),
      NULL },

    { ngx_string("auth_httpsig_agent_path_max_entries"),
      NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_HTTP_LOC_CONF |
      NGX_CONF_TAKE1,
      ngx_conf_set_num_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_auth_httpsig_loc_conf_t, directory.path_max_entries),
      NULL },

    { ngx_string("auth_httpsig_key_cache_zone"),
      NGX_HTTP_MAIN_CONF | NGX_CONF_TAKE1,
      ngx_http_auth_httpsig_set_key_cache_zone,
      NGX_HTTP_MAIN_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("auth_httpsig_nonce_store"),
      NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_HTTP_LOC_CONF |
      NGX_CONF_TAKE1,
      ngx_conf_set_enum_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_auth_httpsig_loc_conf_t, nonce_store),
      &ngx_http_auth_httpsig_nonce_store },

    { ngx_string("auth_httpsig_nonce_store_failure"),
      NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_HTTP_LOC_CONF |
      NGX_CONF_TAKE1,
      ngx_conf_set_enum_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_auth_httpsig_loc_conf_t, nonce_store_failure),
      &ngx_http_auth_httpsig_nonce_store_failure },

    { ngx_string("auth_httpsig_nonce_required"),
      NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_HTTP_LOC_CONF |
      NGX_CONF_FLAG,
      ngx_conf_set_flag_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_auth_httpsig_loc_conf_t, nonce_required),
      NULL },

    { ngx_string("auth_httpsig_nonce_store_redis"),
      NGX_HTTP_MAIN_CONF | NGX_CONF_1MORE,
      ngx_http_auth_httpsig_set_nonce_store_redis,
      NGX_HTTP_MAIN_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("auth_httpsig_nonce_store_zone"),
      NGX_HTTP_MAIN_CONF | NGX_CONF_TAKE1,
      ngx_http_auth_httpsig_set_nonce_store_zone,
      NGX_HTTP_MAIN_CONF_OFFSET,
      0,
      NULL },

    ngx_null_command
};


static ngx_http_module_t ngx_http_auth_httpsig_module_ctx = {
    ngx_http_auth_httpsig_add_variables,    /* preconfiguration */
    ngx_http_auth_httpsig_init,             /* postconfiguration */

    ngx_http_auth_httpsig_create_main_conf, /* create main configuration */
    NULL,                                   /* init main configuration */

    NULL,                                  /* create server configuration */
    NULL,                                  /* merge server configuration */

    ngx_http_auth_httpsig_create_loc_conf, /* create location configuration */
    ngx_http_auth_httpsig_merge_loc_conf   /* merge location configuration */
};


ngx_module_t ngx_http_auth_httpsig_module = {
    NGX_MODULE_V1,
    &ngx_http_auth_httpsig_module_ctx,     /* module context */
    ngx_http_auth_httpsig_commands,        /* module directives */
    NGX_HTTP_MODULE,                       /* module type */
    NULL,                                  /* init master */
    NULL,                                  /* init module */
    ngx_http_auth_httpsig_init_process,    /* init process */
    NULL,                                  /* init thread */
    NULL,                                  /* exit thread */
#if (NGX_HAVE_AUTH_HTTPSIG_NONCE_REDIS)
    ngx_http_auth_httpsig_exit_process,    /* exit process */
#else
    NULL,                                  /* exit process */
#endif
    NULL,                                  /* exit master */
    NGX_MODULE_V1_PADDING
};


static ngx_http_variable_t ngx_http_auth_httpsig_variables[] = {

    { ngx_string("httpsig_verified"), NULL,
      ngx_http_auth_httpsig_variable_verified,
      0, NGX_HTTP_VAR_NOCACHEABLE, 0 },

    { ngx_string("httpsig_keyid"), NULL,
      ngx_http_auth_httpsig_variable_keyid,
      0, NGX_HTTP_VAR_NOCACHEABLE, 0 },

    { ngx_string("httpsig_agent"), NULL,
      ngx_http_auth_httpsig_variable_agent,
      0, NGX_HTTP_VAR_NOCACHEABLE, 0 },

    { ngx_string("httpsig_directory_host"), NULL,
      ngx_http_auth_httpsig_variable_directory_host,
      0, NGX_HTTP_VAR_NOCACHEABLE, 0 },

    { ngx_string("httpsig_directory_path"), NULL,
      ngx_http_auth_httpsig_variable_directory_path,
      0, NGX_HTTP_VAR_NOCACHEABLE, 0 },

    { ngx_string("httpsig_agent_url"), NULL,
      ngx_http_auth_httpsig_variable_agent_url,
      0, NGX_HTTP_VAR_NOCACHEABLE, 0 },

    { ngx_string("httpsig_directory_hostname"), NULL,
      ngx_http_auth_httpsig_variable_directory_hostname,
      0, NGX_HTTP_VAR_NOCACHEABLE, 0 },

    { ngx_string("httpsig_error"), NULL,
      ngx_http_auth_httpsig_variable_error,
      0, NGX_HTTP_VAR_NOCACHEABLE, 0 },

    ngx_http_null_variable
};


static ngx_int_t
ngx_http_auth_httpsig_add_variables(ngx_conf_t *cf)
{
    ngx_http_variable_t *v, *var;

    for (v = ngx_http_auth_httpsig_variables; v->name.len; v++) {
        var = ngx_http_add_variable(cf, &v->name, v->flags);
        if (var == NULL) {
            return NGX_ERROR;
        }

        var->get_handler = v->get_handler;
        var->data = v->data;
    }

    return NGX_OK;
}


/*
 * nginx's phase handlers are a per-cycle array shared across every
 * location, so this cannot be scoped to only the locations that declare
 * "auth_httpsig_agent_allow". Instead, the whole config is checked
 * once here: if no location anywhere enabled dynamic key fetching, the
 * handler is never registered and static-JWKS-only configs pay nothing.
 * Once registered, every request pays one indirect call plus
 * the r != r->main / directory.enabled checks inside the handler.
 */
static ngx_int_t
ngx_http_auth_httpsig_init(ngx_conf_t *cf)
{
    ngx_http_auth_httpsig_main_conf_t *mcf;

    ngx_http_auth_httpsig_next_header_filter = ngx_http_top_header_filter;
    ngx_http_top_header_filter = ngx_http_auth_httpsig_header_filter;

    mcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_auth_httpsig_module);

    if (mcf->dynamic
        && nxe_phase_add_handler(cf, NGX_HTTP_PREACCESS_PHASE,
                                 NXE_PHASE_PRIO_HTTPSIG,
                                 ngx_http_auth_httpsig_directory_handler,
                                 "auth_httpsig") != NGX_OK)
    {
        return NGX_ERROR;
    }

    if (mcf->access_used
        && nxe_phase_add_handler(cf, NGX_HTTP_ACCESS_PHASE,
                                 NXE_PHASE_PRIO_HTTPSIG,
                                 ngx_http_auth_httpsig_access_handler,
                                 "auth_httpsig") != NGX_OK)
    {
        return NGX_ERROR;
    }

    return NGX_OK;
}


/*
 * Mirrors the ngx_http_auth_httpsig_init() gate: a worker-local parse
 * cache is only useful where the dynamic key directory is enabled, so
 * static-JWKS-only configs allocate nothing here either.
 */
static ngx_int_t
ngx_http_auth_httpsig_init_process(ngx_cycle_t *cycle)
{
    ngx_http_auth_httpsig_main_conf_t *mcf;

    mcf = ngx_http_cycle_get_module_main_conf(cycle,
                                              ngx_http_auth_httpsig_module);
    if (mcf == NULL || !mcf->dynamic) {
        return NGX_OK;
    }

    mcf->local_keys = ngx_auth_httpsig_keys_cache_create(cycle->pool);
    if (mcf->local_keys == NULL) {
        return NGX_ERROR;
    }

    return NGX_OK;
}


#if (NGX_HAVE_AUTH_HTTPSIG_NONCE_REDIS)

/*
 * The Redis connection opened lazily by
 * ngx_auth_httpsig_nonce_store_redis_check() lives in a file-scope
 * static in ngx_auth_httpsig_nonce_store.c, not in any config or pool
 * this module frees automatically, so it needs an explicit close here
 * on worker shutdown.
 */
static void
ngx_http_auth_httpsig_exit_process(ngx_cycle_t *cycle)
{
    ngx_auth_httpsig_nonce_store_redis_close();
}

#endif /* NGX_HAVE_AUTH_HTTPSIG_NONCE_REDIS */


static void *
ngx_http_auth_httpsig_create_main_conf(ngx_conf_t *cf)
{
    ngx_http_auth_httpsig_main_conf_t *conf;

    conf = ngx_pcalloc(cf->pool, sizeof(ngx_http_auth_httpsig_main_conf_t));
    if (conf == NULL) {
        return NULL;
    }

    return conf;
}


static void *
ngx_http_auth_httpsig_create_loc_conf(ngx_conf_t *cf)
{
    ngx_http_auth_httpsig_loc_conf_t *conf;

    conf = ngx_pcalloc(cf->pool, sizeof(ngx_http_auth_httpsig_loc_conf_t));
    if (conf == NULL) {
        return NULL;
    }

    conf->mode = NGX_CONF_UNSET_UINT;
    conf->scheme_index = NGX_CONF_UNSET;
    conf->keyid_fallback_allow = NGX_CONF_UNSET;
    conf->agent_legacy_type = NGX_CONF_UNSET;
    conf->accept_signature = NGX_CONF_UNSET;
    conf->require = NGX_CONF_UNSET;
    conf->nonce_store = NGX_CONF_UNSET_UINT;
    conf->nonce_required = NGX_CONF_UNSET;
    conf->nonce_store_failure = NGX_CONF_UNSET_UINT;
    conf->profile.expires_max = NGX_CONF_UNSET;
    conf->profile.max_skew = NGX_CONF_UNSET;

    conf->status.status_parse_error = NGX_CONF_UNSET_UINT;
    conf->status.status_missing = NGX_CONF_UNSET_UINT;
    conf->status.status_replay = NGX_CONF_UNSET_UINT;
    conf->status.status_invalid = NGX_CONF_UNSET_UINT;

    /* directory.allow is deliberately left NULL (not NGX_CONF_UNSET_PTR):
     * NULL/empty/non-empty are three distinct states
     * (undeclared/explicit "off"/real list), not one. */
    conf->directory.max_size = NGX_CONF_UNSET_SIZE;
    conf->directory.cache_min_ttl = NGX_CONF_UNSET;
    conf->directory.cache_max_ttl = NGX_CONF_UNSET;
    conf->directory.key_rotation_retry_ttl = NGX_CONF_UNSET;
    conf->directory.path_max_entries = NGX_CONF_UNSET;

    return conf;
}


static char *
ngx_http_auth_httpsig_merge_loc_conf(ngx_conf_t *cf, void *parent, void *child)
{
    ngx_http_auth_httpsig_loc_conf_t *prev = parent;
    ngx_http_auth_httpsig_loc_conf_t *conf = child;
    ngx_http_auth_httpsig_main_conf_t *mcf;
    ngx_str_t default_name = ngx_string("web-bot-auth");
    ngx_flag_t declared, nonce_store_declared, nonce_required_declared;

    ngx_conf_merge_uint_value(conf->mode, prev->mode,
                              NGX_HTTP_AUTH_HTTPSIG_MODE_OFF);

    ngx_conf_merge_value(conf->keyid_fallback_allow,
                         prev->keyid_fallback_allow, 0);

    ngx_conf_merge_value(conf->agent_legacy_type,
                         prev->agent_legacy_type, 0);

    ngx_conf_merge_value(conf->accept_signature,
                         prev->accept_signature, 1);

    ngx_conf_merge_value(conf->require, prev->require, 0);

    ngx_conf_merge_uint_value(conf->status.status_parse_error,
                              prev->status.status_parse_error,
                              NGX_HTTP_BAD_REQUEST);
    ngx_conf_merge_uint_value(conf->status.status_missing,
                              prev->status.status_missing,
                              NGX_HTTP_FORBIDDEN);
    ngx_conf_merge_uint_value(conf->status.status_replay,
                              prev->status.status_replay,
                              NGX_HTTP_TOO_MANY_REQUESTS);
    ngx_conf_merge_uint_value(conf->status.status_invalid,
                              prev->status.status_invalid,
                              NGX_HTTP_FORBIDDEN);

    if (conf->scheme_index == NGX_CONF_UNSET) {
        conf->scheme_index = prev->scheme_index;
    }

    if (conf->scheme_index == NGX_CONF_UNSET) {
        ngx_str_t default_scheme = ngx_string("scheme");

        conf->scheme_index = ngx_http_get_variable_index(cf, &default_scheme);
        if (conf->scheme_index == NGX_ERROR) {
            return NGX_CONF_ERROR;
        }
    }

    if (conf->jwks.keys == NULL) {
        conf->jwks.keys = prev->jwks.keys;
    }

    if (conf->profile.def == NULL) {
        conf->profile.def = prev->profile.def;
    }

    if (conf->profile.def == NULL) {
        conf->profile.def = ngx_auth_httpsig_profile_get(&default_name);

        if (conf->profile.def == NULL) {
            ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                               "auth_httpsig: unknown default profile \"%V\"",
                               &default_name);
            return NGX_CONF_ERROR;
        }
    }

    ngx_conf_merge_sec_value(conf->profile.expires_max,
                             prev->profile.expires_max,
                             conf->profile.def->expires_max);
    ngx_conf_merge_sec_value(conf->profile.max_skew,
                             prev->profile.max_skew,
                             conf->profile.def->max_skew);

    /* Override, not accumulate: a block that declares its own
     * "auth_httpsig_agent_allow" (including "off") discards
     * whatever the parent inherited, rather than adding to it.
     */
    declared = (conf->directory.allow != NULL);

    if (!declared) {
        conf->directory.allow = prev->directory.allow;
    }

    if (conf->directory.request_uri.len == 0) {
        conf->directory.request_uri = prev->directory.request_uri;
    }

    ngx_conf_merge_size_value(conf->directory.max_size,
                              prev->directory.max_size, 65536);
    ngx_conf_merge_sec_value(conf->directory.cache_min_ttl,
                             prev->directory.cache_min_ttl, 300);
    ngx_conf_merge_sec_value(conf->directory.cache_max_ttl,
                             prev->directory.cache_max_ttl, 3600);
    ngx_conf_merge_sec_value(conf->directory.key_rotation_retry_ttl,
                             prev->directory.key_rotation_retry_ttl, 300);
    ngx_conf_merge_value(conf->directory.path_max_entries,
                         prev->directory.path_max_entries, 64);

    if (conf->directory.path_max_entries < 1) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "auth_httpsig: \"auth_httpsig_agent_path_max_entries\" "
                           "must be at least 1");
        return NGX_CONF_ERROR;
    }

    conf->directory.enabled = (conf->directory.allow != NULL
                               && conf->directory.allow->nelts > 0
                               && conf->directory.request_uri.len > 0);

    if (conf->directory.cache_min_ttl == 0) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "auth_httpsig: \"auth_httpsig_key_cache_min_ttl\" "
                           "must not be 0");
        return NGX_CONF_ERROR;
    }

    if (conf->directory.cache_max_ttl < conf->directory.cache_min_ttl) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "auth_httpsig: \"auth_httpsig_key_cache_max_ttl\" "
                           "must not be less than "
                           "\"auth_httpsig_key_cache_min_ttl\"");
        return NGX_CONF_ERROR;
    }

    if (conf->directory.key_rotation_retry_ttl == 0) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "auth_httpsig: "
                           "\"auth_httpsig_key_rotation_retry_ttl\" "
                           "must not be 0");
        return NGX_CONF_ERROR;
    }

    if (conf->directory.max_size > NGX_AUTH_HTTPSIG_MAX_JWKS_SIZE) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "auth_httpsig: \"auth_httpsig_key_directory_max_size\" "
                           "must not exceed %d bytes",
                           NGX_AUTH_HTTPSIG_MAX_JWKS_SIZE);
        return NGX_CONF_ERROR;
    }

    /* Gate on "declared", not on the merged value: a config that puts
     * "auth_httpsig_agent_allow" on the server block and
     * "auth_httpsig_key_directory_request" only on some of its
     * locations is valid (the other locations inherit both), and must
     * not be rejected just because this specific block's merged
     * request_uri came from the parent. */
    if (declared && conf->directory.allow->nelts > 0) {
        if (conf->directory.request_uri.len == 0) {
            ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                               "auth_httpsig: \"auth_httpsig_agent_allow\" "
                               "is set but no "
                               "\"auth_httpsig_key_directory_request\" is "
                               "configured");
            return NGX_CONF_ERROR;
        }

        mcf = ngx_http_conf_get_module_main_conf(cf,
                                                 ngx_http_auth_httpsig_module);

        if (mcf->shm_zone == NULL) {
            ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                               "auth_httpsig: \"auth_httpsig_agent_allow\" "
                               "is set but no \"auth_httpsig_key_cache_zone\" is "
                               "configured");
            return NGX_CONF_ERROR;
        }
    }

    if (conf->mode != NGX_HTTP_AUTH_HTTPSIG_MODE_OFF
        && conf->jwks.keys == NULL
        && !conf->directory.enabled)
    {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "auth_httpsig: \"auth_httpsig_mode\" is not \"off\" but no "
                           "\"auth_httpsig_jwks_file\" is configured");
        return NGX_CONF_ERROR;
    }

    if (conf->require && conf->mode == NGX_HTTP_AUTH_HTTPSIG_MODE_OFF) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "auth_httpsig: \"auth_httpsig_require\" is \"on\" "
                           "but \"auth_httpsig_mode\" is \"off\"");
        return NGX_CONF_ERROR;
    }

    /* Gate on "declared" like "auth_httpsig_agent_allow" above: a
     * "nonce_store" set at http/server level is inherited by blocks
     * that leave "auth_httpsig_mode" unset or "off", and the check at
     * evaluate() time already skips those, so only a block that sets
     * both is a contradiction. */
    nonce_store_declared = (conf->nonce_store != NGX_CONF_UNSET_UINT);

    ngx_conf_merge_uint_value(conf->nonce_store, prev->nonce_store,
                              NGX_HTTP_AUTH_HTTPSIG_NONCE_STORE_OFF);

    if (nonce_store_declared
        && conf->nonce_store != NGX_HTTP_AUTH_HTTPSIG_NONCE_STORE_OFF
        && conf->mode == NGX_HTTP_AUTH_HTTPSIG_MODE_OFF)
    {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "auth_httpsig: \"auth_httpsig_nonce_store\" is "
                           "not \"off\" but \"auth_httpsig_mode\" is "
                           "\"off\"");
        return NGX_CONF_ERROR;
    }

    /* Gate on "declared" like "nonce_store" above: an inherited
     * "nonce_required on" is skipped at evaluate() time in a block that
     * turns the store off, so only a block that sets it itself is a
     * contradiction. */
    nonce_required_declared = (conf->nonce_required != NGX_CONF_UNSET);

    ngx_conf_merge_value(conf->nonce_required, prev->nonce_required, 0);

    if (nonce_required_declared && conf->nonce_required
        && conf->nonce_store == NGX_HTTP_AUTH_HTTPSIG_NONCE_STORE_OFF)
    {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "auth_httpsig: \"auth_httpsig_nonce_required\" "
                           "is \"on\" but \"auth_httpsig_nonce_store\" is "
                           "\"off\"");
        return NGX_CONF_ERROR;
    }

    ngx_conf_merge_uint_value(conf->nonce_store_failure,
                              prev->nonce_store_failure,
                              NGX_HTTP_AUTH_HTTPSIG_NONCE_FAILURE_OPEN);

    if (conf->nonce_store != NGX_HTTP_AUTH_HTTPSIG_NONCE_STORE_OFF) {
        mcf = ngx_http_conf_get_module_main_conf(cf,
                                                 ngx_http_auth_httpsig_module);

        /* Accumulate/check on the merged value, not declaration order:
         * main-conf directives ("auth_httpsig_nonce_store_redis"/
         * "..._zone") finish parsing before any location's merge runs,
         * the same guarantee "auth_httpsig_agent_allow"'s
         * mcf->shm_zone check below relies on. */
        if (mcf->nonce_store_backend
            == NGX_HTTP_AUTH_HTTPSIG_NONCE_STORE_OFF)
        {
            mcf->nonce_store_backend = conf->nonce_store;

        } else if (mcf->nonce_store_backend != conf->nonce_store) {
            ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                               "auth_httpsig: \"auth_httpsig_nonce_store\" "
                               "must select the same backend (\"shm\" or "
                               "\"redis\") everywhere in the "
                               "configuration");
            return NGX_CONF_ERROR;
        }

#if !(NGX_HAVE_AUTH_HTTPSIG_NONCE_REDIS)
        if (conf->nonce_store == NGX_HTTP_AUTH_HTTPSIG_NONCE_STORE_REDIS) {
            ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                               "auth_httpsig: \"auth_httpsig_nonce_store\" "
                               "is \"redis\" but this binary was built "
                               "without redis support");
            return NGX_CONF_ERROR;
        }
#endif

        if (conf->nonce_store == NGX_HTTP_AUTH_HTTPSIG_NONCE_STORE_REDIS
            && !mcf->nonce_redis.configured)
        {
            ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                               "auth_httpsig: \"auth_httpsig_nonce_store\" "
                               "is \"redis\" but no "
                               "\"auth_httpsig_nonce_store_redis\" is "
                               "configured");
            return NGX_CONF_ERROR;
        }

        if (conf->nonce_store == NGX_HTTP_AUTH_HTTPSIG_NONCE_STORE_SHM
            && mcf->nonce_shm_zone == NULL)
        {
            ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                               "auth_httpsig: \"auth_httpsig_nonce_store\" "
                               "is \"shm\" but no "
                               "\"auth_httpsig_nonce_store_zone\" is "
                               "configured");
            return NGX_CONF_ERROR;
        }
    }

    if (conf->mode == NGX_HTTP_AUTH_HTTPSIG_MODE_ENFORCE || conf->require) {
        mcf = ngx_http_conf_get_module_main_conf(cf,
                                                 ngx_http_auth_httpsig_module);
        mcf->access_used = 1;
    }

    return NGX_CONF_OK;
}


static void
ngx_http_auth_httpsig_cleanup_keys(void *data)
{
    ngx_auth_httpsig_keys_free(data);
}


/*
 * The value must be a "$name" variable reference (same idiom as
 * ngx_http_geo_module's directive), not a bare name: it lets an operator
 * point @scheme reconstruction at a "map"-defined variable (e.g. "map
 * $http_x_forwarded_proto $httpsig_scheme { ... }") since nginx rejects a
 * "map" that redefines the core "scheme" variable itself ("duplicate
 * variable"). The index is resolved once here, at config time, so no
 * lookup by name/hash happens per request.
 */
static char *
ngx_http_auth_httpsig_set_scheme_var(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf)
{
    ngx_http_auth_httpsig_loc_conf_t *lcf = conf;
    ngx_str_t *value, name;

    if (lcf->scheme_index != NGX_CONF_UNSET) {
        return "is duplicate";
    }

    value = cf->args->elts;
    name = value[1];

    if (name.len <= 1 || name.data[0] != '$') {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "auth_httpsig: invalid variable name \"%V\"",
                           &name);
        return NGX_CONF_ERROR;
    }

    name.len--;
    name.data++;

    lcf->scheme_index = ngx_http_get_variable_index(cf, &name);
    if (lcf->scheme_index == NGX_ERROR) {
        return NGX_CONF_ERROR;
    }

    return NGX_CONF_OK;
}


static char *
ngx_http_auth_httpsig_set_jwks_file(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf)
{
    ngx_http_auth_httpsig_loc_conf_t *lcf = conf;
    ngx_str_t *value, path, content;
    ngx_fd_t fd;
    ngx_file_t file;
    ngx_file_info_t fi;
    ngx_pool_cleanup_t *cln;

    if (lcf->jwks.keys != NULL) {
        return "is duplicate";
    }

    value = cf->args->elts;
    path = value[1];

    if (ngx_conf_full_name(cf->cycle, &path, 1) != NGX_OK) {
        return NGX_CONF_ERROR;
    }

    fd = ngx_open_file(path.data, NGX_FILE_RDONLY, NGX_FILE_OPEN, 0);
    if (fd == NGX_INVALID_FILE) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, ngx_errno,
                           ngx_open_file_n " \"%V\" failed", &path);
        return NGX_CONF_ERROR;
    }

    if (ngx_fd_info(fd, &fi) == NGX_FILE_ERROR) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, ngx_errno,
                           ngx_fd_info_n " \"%V\" failed", &path);
        ngx_close_file(fd);
        return NGX_CONF_ERROR;
    }

    if (ngx_file_size(&fi) > NGX_AUTH_HTTPSIG_MAX_JWKS_SIZE) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "auth_httpsig: \"%V\" exceeds the maximum JWKS size of %d bytes",
                           &path, NGX_AUTH_HTTPSIG_MAX_JWKS_SIZE);
        ngx_close_file(fd);
        return NGX_CONF_ERROR;
    }

    content.len = ngx_file_size(&fi);
    content.data = ngx_pnalloc(cf->pool, content.len);
    if (content.data == NULL) {
        ngx_close_file(fd);
        return NGX_CONF_ERROR;
    }

    ngx_memzero(&file, sizeof(ngx_file_t));
    file.fd = fd;
    file.name = path;
    file.log = cf->log;

    if ((size_t) ngx_read_file(&file, content.data, content.len, 0)
        != content.len)
    {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, ngx_errno,
                           ngx_read_file_n " \"%V\" failed", &path);
        ngx_close_file(fd);
        return NGX_CONF_ERROR;
    }

    ngx_close_file(fd);

    if (ngx_auth_httpsig_keys_load_jwks(cf->pool, &content,
                                        NGX_LOG_EMERG, &lcf->jwks.keys)
        != NGX_OK)
    {
        return NGX_CONF_ERROR;
    }

    cln = ngx_pool_cleanup_add(cf->pool, 0);
    if (cln == NULL) {
        return NGX_CONF_ERROR;
    }

    cln->handler = ngx_http_auth_httpsig_cleanup_keys;
    cln->data = lcf->jwks.keys;

    return NGX_CONF_OK;
}


static char *
ngx_http_auth_httpsig_set_profile(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf)
{
    ngx_http_auth_httpsig_loc_conf_t *lcf = conf;
    ngx_str_t *value;
    const ngx_auth_httpsig_profile_t *def;

    if (lcf->profile.def != NULL) {
        return "is duplicate";
    }

    value = cf->args->elts;

    def = ngx_auth_httpsig_profile_get(&value[1]);
    if (def == NULL) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "auth_httpsig: unknown profile \"%V\"",
                           &value[1]);
        return NGX_CONF_ERROR;
    }

    lcf->profile.def = def;

    return NGX_CONF_OK;
}


static ngx_flag_t
ngx_http_auth_httpsig_arg_is_off(const ngx_str_t *value)
{
    return value->len == sizeof("off") - 1
           && ngx_strncasecmp(value->data, (u_char *) "off",
                              sizeof("off") - 1) == 0;
}


/*
 * "off" is a single-argument form that allocates an empty array to mean
 * "explicitly discard whatever the parent block would otherwise
 * inherit"; it must not be mixed with hostnames, either as
 * arguments to one invocation or across repeated invocations in the
 * same block, since either combination as a boolean is deceptive: a
 * host list with an "off" in it either allowed those hosts (surprising)
 * or ignored them (silently, which is worse).
 *
 * Repeated invocations with real hostnames accumulate (push) rather
 * than erroring, matching directives like "allow"/"deny".
 */
static char *
ngx_http_auth_httpsig_set_agent_allow(ngx_conf_t *cf,
    ngx_command_t *cmd, void *conf)
{
    ngx_http_auth_httpsig_loc_conf_t *lcf = conf;
    ngx_http_auth_httpsig_main_conf_t *mcf;
    ngx_str_t *value, *entry, normalized;
    ngx_auth_httpsig_host_reason_t reason;
    ngx_uint_t i;
    size_t j;
    ngx_flag_t is_off;

    value = cf->args->elts;

    is_off = (cf->args->nelts == 2
              && ngx_http_auth_httpsig_arg_is_off(&value[1]));

    if (!is_off) {
        for (i = 1; i < cf->args->nelts; i++) {
            if (ngx_http_auth_httpsig_arg_is_off(&value[i])) {
                ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                                   "auth_httpsig: \"off\" cannot be "
                                   "combined with hostnames in "
                                   "\"auth_httpsig_agent_allow\"");
                return NGX_CONF_ERROR;
            }
        }
    }

    if (lcf->directory.allow != NULL
        && (is_off || lcf->directory.allow->nelts == 0))
    {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "auth_httpsig: \"auth_httpsig_agent_allow "
                           "off\" cannot be combined with other "
                           "\"auth_httpsig_agent_allow\" directives "
                           "in the same block");
        return NGX_CONF_ERROR;
    }

    if (lcf->directory.allow == NULL) {
        lcf->directory.allow = ngx_array_create(cf->pool,
                                                is_off ? 0
                                                       : cf->args->nelts - 1,
                                                sizeof(ngx_str_t));
        if (lcf->directory.allow == NULL) {
            return NGX_CONF_ERROR;
        }
    }

    if (is_off) {
        return NGX_CONF_OK;
    }

    for (i = 1; i < cf->args->nelts; i++) {
        ngx_str_t hostpart, prefix;

        hostpart = value[i];
        ngx_str_null(&prefix);

        for (j = 0; j < value[i].len; j++) {
            if (value[i].data[j] == '/') {
                if (j + 1 < value[i].len && value[i].data[j + 1] == '/') {
                    /* "scheme://..." stays a host error */
                    break;
                }

                hostpart.len = j;
                prefix.data = value[i].data + j;
                prefix.len = value[i].len - j;
                break;
            }
        }

        if (ngx_auth_httpsig_directory_normalize_host(cf->pool, &hostpart,
                                                      &normalized, &reason)
            != NGX_OK)
        {
            ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                               "auth_httpsig: invalid host \"%V\" in "
                               "\"auth_httpsig_agent_allow\"",
                               &value[i]);
            return NGX_CONF_ERROR;
        }

        if (prefix.len > 0
            && !ngx_auth_httpsig_directory_prefix_ok(&prefix))
        {
            ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                               "auth_httpsig: invalid path prefix \"%V\" "
                               "in \"auth_httpsig_agent_allow\"",
                               &value[i]);
            return NGX_CONF_ERROR;
        }

        entry = ngx_array_push(lcf->directory.allow);
        if (entry == NULL) {
            return NGX_CONF_ERROR;
        }

        entry->len = normalized.len + prefix.len;
        entry->data = ngx_pnalloc(cf->pool, entry->len);
        if (entry->data == NULL) {
            return NGX_CONF_ERROR;
        }

        ngx_memcpy(entry->data, normalized.data, normalized.len);
        ngx_memcpy(entry->data + normalized.len, prefix.data, prefix.len);
    }

    mcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_auth_httpsig_module);
    mcf->dynamic = 1;

    return NGX_CONF_OK;
}


/*
 * Rejecting "$" is a structural guarantee, not a style preference:
 * unlike auth_httpsig_jwks_file (a startup-time path) or nginx-auth-jwt
 * (which does allow "$var" in its equivalent directive), this URI is
 * used at request time, so a variable here would be the one path by
 * which client-influenced data could reach the internal fetch location.
 * The host is instead threaded through separately, via
 * $httpsig_directory_host.
 */
static char *
ngx_http_auth_httpsig_set_key_directory_request(ngx_conf_t *cf,
    ngx_command_t *cmd, void *conf)
{
    ngx_http_auth_httpsig_loc_conf_t *lcf = conf;
    ngx_str_t *value;
    ngx_uint_t i;

    if (lcf->directory.request_uri.len) {
        return "is duplicate";
    }

    value = cf->args->elts;

    if (value[1].len == 0 || value[1].data[0] != '/') {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "auth_httpsig: \"auth_httpsig_key_directory_request\" "
                           "must start with \"/\"");
        return NGX_CONF_ERROR;
    }

    for (i = 0; i < value[1].len; i++) {
        if (value[1].data[i] == '$') {
            ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                               "auth_httpsig: \"auth_httpsig_key_directory_request\" "
                               "must not contain variables");
            return NGX_CONF_ERROR;
        }
    }

    lcf->directory.request_uri = value[1];

    return NGX_CONF_OK;
}


/*
 * Shared by "auth_httpsig_key_cache_zone" and "auth_httpsig_nonce_store_zone":
 * both take "<name>:<size>" with the same syntax and 8-page floor as
 * limit_req_zone's "zone=" parameter, and register a zone under this
 * module's tag.
 */
static ngx_shm_zone_t *
ngx_http_auth_httpsig_add_zone(ngx_conf_t *cf, ngx_str_t *arg,
    ngx_shm_zone_init_pt init, size_t ctx_size)
{
    u_char *p;
    ssize_t size;
    ngx_str_t name, s;
    ngx_shm_zone_t *shm_zone;

    p = (u_char *) ngx_strchr(arg->data, ':');
    if (p == NULL) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "auth_httpsig: invalid zone size \"%V\"",
                           arg);
        return NULL;
    }

    name.data = arg->data;
    name.len = p - name.data;

    s.data = p + 1;
    s.len = arg->data + arg->len - s.data;

    size = ngx_parse_size(&s);
    if (size == NGX_ERROR) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "auth_httpsig: invalid zone size \"%V\"",
                           arg);
        return NULL;
    }

    if (size < (ssize_t) (8 * ngx_pagesize)) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "auth_httpsig: zone \"%V\" is too small",
                           arg);
        return NULL;
    }

    shm_zone = ngx_shared_memory_add(cf, &name, size,
                                     &ngx_http_auth_httpsig_module);
    if (shm_zone == NULL) {
        return NULL;
    }

    /* ngx_shared_memory_add() only rejects name collisions against a
     * *different* tag; "auth_httpsig_nonce_store_zone" uses the same
     * module tag, so a shared name would otherwise hand back this same
     * zone and let the two directives silently clobber each other's
     * init/data. */
    if (shm_zone->data) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "auth_httpsig: shared memory zone \"%V\" is "
                           "already used by another directive", &name);
        return NULL;
    }

    shm_zone->init = init;

    shm_zone->data = ngx_pcalloc(cf->pool, ctx_size);
    if (shm_zone->data == NULL) {
        return NULL;
    }

    return shm_zone;
}


static char *
ngx_http_auth_httpsig_set_key_cache_zone(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf)
{
    ngx_http_auth_httpsig_main_conf_t *mcf = conf;

    if (mcf->shm_zone) {
        return "is duplicate";
    }

    mcf->shm_zone = ngx_http_auth_httpsig_add_zone(
        cf, &((ngx_str_t *) cf->args->elts)[1],
        ngx_auth_httpsig_cache_init_zone,
        sizeof(ngx_auth_httpsig_cache_ctx_t));
    if (mcf->shm_zone == NULL) {
        return NGX_CONF_ERROR;
    }

    return NGX_CONF_OK;
}


/*
 * "hostname=" defaults to "127.0.0.1" if omitted, matching
 * nginx-keyval's keyval_zone_redis; every other parameter must be
 * explicit to avoid silently trusting a default port/db/timeout for a
 * production Redis instance.
 */
static char *
ngx_http_auth_httpsig_set_nonce_store_redis(ngx_conf_t *cf,
    ngx_command_t *cmd, void *conf)
{
    ngx_http_auth_httpsig_main_conf_t *mcf = conf;
    u_char *p;
    ngx_int_t n;
    ngx_uint_t i;
    ngx_str_t *value, s;
    time_t timeout;

    if (mcf->nonce_redis.configured) {
        return "is duplicate";
    }

    value = cf->args->elts;

    mcf->nonce_redis.port = 6379;
    mcf->nonce_redis.db = 0;
    mcf->nonce_redis.connect_timeout = 3;
    mcf->nonce_redis.command_timeout = 3;
    mcf->nonce_redis.backoff_max = 30;

    for (i = 1; i < cf->args->nelts; i++) {
        if (ngx_strncmp(value[i].data, "hostname=", 9) == 0) {
            s.len = value[i].len - 9;
            s.data = value[i].data + 9;

            if (s.len == 0) {
                ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                                   "auth_httpsig: invalid hostname value "
                                   "\"%V\"", &value[i]);
                return NGX_CONF_ERROR;
            }

            p = ngx_pnalloc(cf->pool, s.len + 1);
            if (p == NULL) {
                return NGX_CONF_ERROR;
            }

            ngx_memcpy(p, s.data, s.len);
            p[s.len] = '\0';

            mcf->nonce_redis.hostname = p;
            continue;
        }

        if (ngx_strncmp(value[i].data, "port=", 5) == 0) {
            s.len = value[i].len - 5;
            s.data = value[i].data + 5;

            n = ngx_atoi(s.data, s.len);
            if (n == NGX_ERROR || n < 1 || n > 65535) {
                ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                                   "auth_httpsig: invalid port value "
                                   "\"%V\"", &value[i]);
                return NGX_CONF_ERROR;
            }

            mcf->nonce_redis.port = n;
            continue;
        }

        if (ngx_strncmp(value[i].data, "database=", 9) == 0) {
            s.len = value[i].len - 9;
            s.data = value[i].data + 9;

            n = ngx_atoi(s.data, s.len);
            if (n == NGX_ERROR || n < 0) {
                ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                                   "auth_httpsig: invalid database value "
                                   "\"%V\"", &value[i]);
                return NGX_CONF_ERROR;
            }

            mcf->nonce_redis.db = n;
            continue;
        }

        if (ngx_strncmp(value[i].data, "connect_timeout=", 16) == 0) {
            s.len = value[i].len - 16;
            s.data = value[i].data + 16;

            timeout = ngx_parse_time(&s, 1);
            if (timeout == (time_t) NGX_ERROR || timeout == 0) {
                ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                                   "auth_httpsig: invalid connect_timeout "
                                   "value \"%V\"", &value[i]);
                return NGX_CONF_ERROR;
            }

            mcf->nonce_redis.connect_timeout = timeout;
            continue;
        }

        if (ngx_strncmp(value[i].data, "command_timeout=", 16) == 0) {
            s.len = value[i].len - 16;
            s.data = value[i].data + 16;

            timeout = ngx_parse_time(&s, 1);
            if (timeout == (time_t) NGX_ERROR || timeout == 0) {
                ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                                   "auth_httpsig: invalid command_timeout "
                                   "value \"%V\"", &value[i]);
                return NGX_CONF_ERROR;
            }

            mcf->nonce_redis.command_timeout = timeout;
            continue;
        }

        if (ngx_strncmp(value[i].data, "backoff_max=", 12) == 0) {
            s.len = value[i].len - 12;
            s.data = value[i].data + 12;

            timeout = ngx_parse_time(&s, 1);
            if (timeout == (time_t) NGX_ERROR || timeout == 0) {
                ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                                   "auth_httpsig: invalid backoff_max "
                                   "value \"%V\"", &value[i]);
                return NGX_CONF_ERROR;
            }

            mcf->nonce_redis.backoff_max = timeout;
            continue;
        }

        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "auth_httpsig: invalid parameter \"%V\"",
                           &value[i]);
        return NGX_CONF_ERROR;
    }

    if (mcf->nonce_redis.hostname == NULL) {
        p = ngx_pnalloc(cf->pool, sizeof("127.0.0.1"));
        if (p == NULL) {
            return NGX_CONF_ERROR;
        }

        ngx_memcpy(p, "127.0.0.1", sizeof("127.0.0.1"));
        mcf->nonce_redis.hostname = p;
    }

    if (ngx_http_auth_httpsig_resolve_redis_host(cf, &mcf->nonce_redis)
        != NGX_OK)
    {
        return NGX_CONF_ERROR;
    }

    mcf->nonce_redis.configured = 1;

    return NGX_CONF_OK;
}


/*
 * Replaces `hostname` with the text form of its first resolved address.
 * hiredis resolves names with a blocking getaddrinfo() that has no
 * timeout and runs inside the worker's event loop; resolving here keeps
 * that out of the request path. A later change of the name's address
 * therefore needs a reload.
 */
static ngx_int_t
ngx_http_auth_httpsig_resolve_redis_host(ngx_conf_t *cf,
    ngx_auth_httpsig_nonce_redis_conf_t *conf)
{
    ngx_url_t u;
    u_char text[NGX_SOCKADDR_STRLEN];
    u_char *p;
    size_t len;

    ngx_memzero(&u, sizeof(ngx_url_t));
    u.host.data = conf->hostname;
    u.host.len = ngx_strlen(conf->hostname);
    u.port = (in_port_t) conf->port;

    if (ngx_inet_resolve_host(cf->pool, &u) != NGX_OK || u.naddrs == 0) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "auth_httpsig: failed to resolve redis hostname "
                           "\"%s\"", conf->hostname);
        return NGX_ERROR;
    }

    len = ngx_sock_ntop(u.addrs[0].sockaddr, u.addrs[0].socklen, text,
                        NGX_SOCKADDR_STRLEN, 0);

    p = ngx_pnalloc(cf->pool, len + 1);
    if (p == NULL) {
        return NGX_ERROR;
    }

    ngx_memcpy(p, text, len);
    p[len] = '\0';

    conf->hostname = p;

    return NGX_OK;
}


/*
 * Same "<name>:<size>" syntax and 8-page floor as
 * "auth_httpsig_key_cache_zone"; kept as a separate zone (not shared)
 * because the two caches have opposite hit semantics.
 */
static char *
ngx_http_auth_httpsig_set_nonce_store_zone(ngx_conf_t *cf,
    ngx_command_t *cmd, void *conf)
{
    ngx_http_auth_httpsig_main_conf_t *mcf = conf;

    if (mcf->nonce_shm_zone) {
        return "is duplicate";
    }

    mcf->nonce_shm_zone = ngx_http_auth_httpsig_add_zone(
        cf, &((ngx_str_t *) cf->args->elts)[1],
        ngx_auth_httpsig_nonce_store_init_zone,
        sizeof(ngx_auth_httpsig_nonce_store_ctx_t));
    if (mcf->nonce_shm_zone == NULL) {
        return NGX_CONF_ERROR;
    }

    return NGX_CONF_OK;
}


static ngx_table_elt_t *
ngx_http_auth_httpsig_find_header(ngx_list_t *list, const char *name,
    size_t len)
{
    ngx_list_part_t *part;
    ngx_table_elt_t *header;
    ngx_uint_t i;

    part = &list->part;
    header = part->elts;

    for (i = 0; /* void */; i++) {
        if (i >= part->nelts) {
            if (part->next == NULL) {
                break;
            }

            part = part->next;
            header = part->elts;
            i = 0;
        }

        if (header[i].key.len == len
            && ngx_strncasecmp(header[i].key.data, (u_char *) name, len) == 0)
        {
            return &header[i];
        }
    }

    return NULL;
}


/*
 * Collects every occurrence of header `name` in `list`, in receipt
 * order, with leading/trailing OWS stripped -- but not folded into
 * one field value, unlike ngx_auth_httpsig_base_field_value(). Used
 * to resolve Signature-Input and Signature-Agent in the directory
 * fetch handler, which needs the individual lines: the former to pick
 * a profile-tagged label the same way
 * ngx_auth_httpsig_profile_select_label() does, the latter because
 * Signature-Agent must be walked line by line rather than
 * combining lines before parsing.
 */
static ngx_int_t
ngx_http_auth_httpsig_collect_header(ngx_pool_t *pool, ngx_list_t *list,
    const char *name, size_t len, ngx_array_t **out)
{
    ngx_list_part_t *part;
    ngx_table_elt_t *header;
    ngx_array_t *arr;
    ngx_str_t *v, value;
    ngx_uint_t i;

    arr = ngx_array_create(pool, 1, sizeof(ngx_str_t));
    if (arr == NULL) {
        return NGX_ERROR;
    }

    part = &list->part;
    header = part->elts;

    for (i = 0; /* void */; i++) {
        if (i >= part->nelts) {
            if (part->next == NULL) {
                break;
            }

            part = part->next;
            header = part->elts;
            i = 0;
        }

        if (header[i].key.len != len
            || ngx_strncasecmp(header[i].key.data, (u_char *) name, len)
            != 0)
        {
            continue;
        }

        value = header[i].value;

        while (value.len > 0
               && (value.data[0] == ' ' || value.data[0] == '\t'))
        {
            value.data++;
            value.len--;
        }

        while (value.len > 0
               && (value.data[value.len - 1] == ' '
                   || value.data[value.len - 1] == '\t'))
        {
            value.len--;
        }

        v = ngx_array_push(arr);
        if (v == NULL) {
            return NGX_ERROR;
        }

        *v = value;
    }

    *out = arr;

    return NGX_OK;
}


/*
 * @scheme must come from the nginx variable selected by
 * "auth_httpsig_scheme_var" (the "scheme" core variable by default), not
 * r->schema directly: the core "scheme" variable itself cannot be
 * redefined via "map" (nginx rejects it as a "duplicate" variable), so an
 * operator behind a TLS-terminating load balancer points this at a
 * "map"-defined variable instead; the trust-boundary decision of which
 * proxy header to believe stays in that "map", not in this module.
 */
static ngx_int_t
ngx_http_auth_httpsig_build_request(ngx_http_request_t *r,
    ngx_auth_httpsig_request_t *req)
{
    ngx_http_auth_httpsig_loc_conf_t *lcf;
    ngx_http_variable_value_t *vv;
    ngx_str_t host;
    u_char *qmark;
    ngx_list_part_t *part;
    ngx_table_elt_t *header;
    ngx_uint_t i, n, p;
    ngx_auth_httpsig_header_t *h;

    static const struct {
        const char *scheme;
        size_t      scheme_len;
        const char *suffix;
        size_t      suffix_len;
    } default_ports[] = {
        { "http",  sizeof("http") - 1, ":80",  sizeof(":80") - 1 },
        { "https", sizeof("https") - 1, ":443", sizeof(":443") - 1 },
    };

    ngx_memzero(req, sizeof(ngx_auth_httpsig_request_t));

    req->method = r->method_name;

    lcf = ngx_http_get_module_loc_conf(r, ngx_http_auth_httpsig_module);

    /*
     * auth_httpsig_scheme_var may point at a "map"-defined variable,
     * which nginx marks no_cacheable; get_flushed forces re-evaluation
     * instead of returning a value cached before an internal redirect.
     */
    vv = ngx_http_get_flushed_variable(r, lcf->scheme_index);
    if (vv == NULL || vv->not_found) {
        return NGX_ERROR;
    }

    req->scheme.len = vv->len;
    req->scheme.data = vv->data;

    host = r->headers_in.host ? r->headers_in.host->value
                               : r->headers_in.server;

    req->authority.data = ngx_pnalloc(r->pool, host.len);
    if (req->authority.data == NULL) {
        return NGX_ERROR;
    }

    ngx_strlow(req->authority.data, host.data, host.len);
    req->authority.len = host.len;

    for (p = 0; p < sizeof(default_ports) / sizeof(default_ports[0]); p++) {
        if (req->scheme.len == default_ports[p].scheme_len
            && ngx_strncasecmp(req->scheme.data,
                               (u_char *) default_ports[p].scheme,
                               default_ports[p].scheme_len) == 0
            && req->authority.len > default_ports[p].suffix_len
            && ngx_memcmp(req->authority.data
                          + req->authority.len - default_ports[p].suffix_len,
                          default_ports[p].suffix,
                          default_ports[p].suffix_len) == 0)
        {
            req->authority.len -= default_ports[p].suffix_len;
            break;
        }
    }

    req->request_target = r->unparsed_uri;

    if (r->method == NGX_HTTP_CONNECT
        || (r->unparsed_uri.len == 1 && r->unparsed_uri.data[0] == '*'))
    {
        req->target_defined = 0;

    } else {
        ngx_str_t path_query;
        u_char *cp, *end;

        req->target_defined = 1;

        /*
         * Absolute-form request-target (RFC 9112 §3.2.2), e.g.
         * "GET http://example.com/x?y HTTP/1.1", leaves unparsed_uri as
         * the whole "scheme://authority/path?query". @path (§2.2.6) and
         * @query (§2.2.7) are defined against the target URI's path/query
         * components, not against the request-target's literal bytes, so
         * the "scheme://authority" prefix is skipped before splitting on
         * '?'. @request-target above intentionally keeps the untouched
         * unparsed_uri, since §2.2.5 uses the request-target as-is.
         */
        path_query = r->unparsed_uri;
        cp = r->unparsed_uri.data;
        end = cp + r->unparsed_uri.len;

        while (cp < end
               && (((*cp >= 'a' && *cp <= 'z') || (*cp >= 'A' && *cp <= 'Z')
                    || (*cp >= '0' && *cp <= '9') || *cp == '+' || *cp == '-'
                    || *cp == '.')))
        {
            cp++;
        }

        if (cp > r->unparsed_uri.data && end - cp >= 3
            && cp[0] == ':' && cp[1] == '/' && cp[2] == '/')
        {
            cp += 3;

            while (cp < end && *cp != '/' && *cp != '?') {
                cp++;
            }

            path_query.data = cp;
            path_query.len = end - cp;
        }

        qmark = ngx_strlchr(path_query.data,
                            path_query.data + path_query.len, '?');

        if (qmark != NULL) {
            req->has_query = 1;
            req->path.data = path_query.data;
            req->path.len = qmark - path_query.data;
            req->query.data = qmark + 1;
            req->query.len = path_query.data + path_query.len
                             - (qmark + 1);

        } else {
            req->path = path_query;
        }
    }

    n = 0;
    for (part = &r->headers_in.headers.part; part; part = part->next) {
        n += part->nelts;
    }

    req->headers = ngx_array_create(r->pool, n,
                                    sizeof(ngx_auth_httpsig_header_t));
    if (req->headers == NULL) {
        return NGX_ERROR;
    }

    part = &r->headers_in.headers.part;
    header = part->elts;

    for (i = 0; /* void */; i++) {
        if (i >= part->nelts) {
            if (part->next == NULL) {
                break;
            }

            part = part->next;
            header = part->elts;
            i = 0;
        }

        h = ngx_array_push(req->headers);
        if (h == NULL) {
            return NGX_ERROR;
        }

        h->name.len = header[i].key.len;
        h->name.data = ngx_pnalloc(r->pool, header[i].key.len);
        if (h->name.data == NULL) {
            return NGX_ERROR;
        }

        ngx_strlow(h->name.data, header[i].key.data, header[i].key.len);

        h->value = header[i].value;

        while (h->value.len > 0
               && (h->value.data[0] == ' ' || h->value.data[0] == '\t'))
        {
            h->value.data++;
            h->value.len--;
        }

        while (h->value.len > 0
               && (h->value.data[h->value.len - 1] == ' '
                   || h->value.data[h->value.len - 1] == '\t'))
        {
            h->value.len--;
        }
    }

    return NGX_OK;
}


/*
 * Fail-open helpers for ngx_http_auth_httpsig_directory_handler(): every
 * path that cannot complete the key-directory fetch marks
 * ctx->keys_unavailable (so ngx_http_auth_httpsig_evaluate() later reports
 * KEY_UNAVAILABLE instead of aborting the request) and ctx->directory_done
 * (so the phase engine does not re-enter this handler), then declines.
 *
 * ctx->jwks is normally still empty here, but a rotation-triggered claim
 * already set it to the stale-but-valid jwks from the HIT that
 * preceded it before falling through to the claimed-fetch path; if that
 * claim then fails to reach cache_store()/_release() (pool cleanup or
 * subrequest setup failure), keys_unavailable must not clobber a jwks the
 * caller can still verify against.
 */
static ngx_int_t
ngx_http_auth_httpsig_directory_fail_open(ngx_http_auth_httpsig_ctx_t *ctx,
    ngx_auth_httpsig_fetch_reason_t reason)
{
    if (ctx->jwks.len == 0) {
        ctx->keys_unavailable = 1;
    }

    ctx->directory_reason = reason;
    ctx->directory_done = 1;

    return NGX_DECLINED;
}


/*
 * Same as above, but for the paths that already hold the SHM fetch right
 * (ctx->claimed) and must release it first. ctx->claimed is cleared
 * before cache_release() runs so that
 * ngx_http_auth_httpsig_directory_cleanup(), which checks claimed to
 * avoid a double release, does not also release this host.
 */
static ngx_int_t
ngx_http_auth_httpsig_directory_fail_open_release(
    ngx_http_auth_httpsig_ctx_t *ctx, ngx_auth_httpsig_cache_ctx_t *cache,
    time_t retry_ttl, ngx_auth_httpsig_fetch_reason_t reason)
{
    ctx->claimed = 0;
    ngx_auth_httpsig_cache_release(cache, &ctx->directory_key,
                                   ngx_time() + retry_ttl);

    return ngx_http_auth_httpsig_directory_fail_open(ctx, reason);
}


/*
 * Lazily evaluates the request against the configured profile, at most
 * once per request: the ctx is allocated and done=1 is set before any
 * other work, so re-entrancy (this being called again while it is
 * already running) is structurally impossible.
 *
 * Always evaluates against r->main, even when called with a subrequest's
 * r (e.g. an SSI include or an auth_request-style check reading
 * $httpsig_* before the main request has run this phase). A subrequest
 * carries the client's original headers_in but not its original
 * @method/@request-target -- nginx gives every subrequest its own
 * method and URI, which need not match what the client actually signed
 * -- so evaluating against a subrequest's r risks a spurious signature
 * mismatch and a wasted second verification of the same signature.
 *
 * Steps up to selecting a tag-matching Signature-Input label are
 * fail-open ("not signed", ctx->result stays NOT_SIGNED); every step
 * after that is fail-closed (an ordinary declined result). Internal
 * errors leave ctx->result at NOT_SIGNED too and never abort the
 * request here -- evaluate() itself never causes a 500 -- but
 * ctx->internal_error records the distinction so
 * ngx_http_auth_httpsig_access_handler() can escalate to 500 under
 * "enforce" instead of silently treating them as "not
 * signed".
 */
/*
 * r != r->main is checked first, before anything else: the fetch
 * subrequest issued below runs through this same phase, and without this
 * guard it would recurse into itself. ctx is created (but never marked
 * done) as soon as Signature-Input/Signature-Agent are both present, so
 * ngx_http_auth_httpsig_evaluate() -- which may run first if some other
 * module reads $httpsig_* earlier in the phase chain -- can tell "not yet
 * evaluated" (ctx present, done == 0) from "no ctx at all".
 *
 * Returns NGX_AGAIN only once a fetch subrequest has actually been
 * posted; every other outcome (disabled, not eligible, cache hit/miss,
 * allocation failure) is NGX_DECLINED, per this module's fail-open
 * design -- a directory fetch that cannot happen simply leaves
 * ctx->keys_unavailable set, which ngx_http_auth_httpsig_evaluate() later
 * turns into NGX_AUTH_HTTPSIG_RESULT_KEY_UNAVAILABLE instead of aborting
 * the request.
 */
static ngx_int_t
ngx_http_auth_httpsig_directory_handler(ngx_http_request_t *r)
{
    ngx_http_auth_httpsig_loc_conf_t *lcf;
    ngx_http_auth_httpsig_main_conf_t *mcf;
    ngx_http_auth_httpsig_ctx_t *ctx;
    ngx_auth_httpsig_cache_ctx_t *cache;
    ngx_http_auth_httpsig_directory_cleanup_t *cln_data;
    ngx_pool_cleanup_t *cln;
    ngx_http_post_subrequest_t *ps;
    ngx_http_request_t *sr;
    ngx_array_t *sig_input, *sig_agent;
    ngx_auth_httpsig_agent_target_t target;
    ngx_str_t host, jwks, label, keyid;
    ngx_auth_httpsig_host_reason_t host_reason;
    ngx_auth_httpsig_cache_status_t status;
    ngx_auth_httpsig_keys_t *keys;
    ngx_int_t rc;
    time_t retry_ttl, rotation_retry_ttl;

    if (r != r->main) {
        return NGX_DECLINED;
    }

    lcf = ngx_http_get_module_loc_conf(r, ngx_http_auth_httpsig_module);

    if (lcf->mode == NGX_HTTP_AUTH_HTTPSIG_MODE_OFF
        || !lcf->directory.enabled)
    {
        return NGX_DECLINED;
    }

    ctx = ngx_http_get_module_ctx(r, ngx_http_auth_httpsig_module);

    if (ctx != NULL) {
        if (ctx->directory_done) {
            return NGX_DECLINED;
        }

        if (ctx->claimed) {
            /* the fetch subrequest is still in flight; this is a
             * spurious re-entry, not the normal post-subrequest resume
             * (that path always sets directory_done before returning
             * control to the phase engine). */
            return NGX_AGAIN;
        }

        if (ctx->done) {
            /* $httpsig_* was already evaluated by something earlier in
             * the phase chain; a fetch now would never be consumed. */
            ctx->directory_done = 1;
            return NGX_DECLINED;
        }

    } else {
        ctx = ngx_pcalloc(r->pool, sizeof(ngx_http_auth_httpsig_ctx_t));
        if (ctx == NULL) {
            return NGX_ERROR;
        }

        ngx_http_set_ctx(r, ctx, ngx_http_auth_httpsig_module);
    }

    if (ngx_http_auth_httpsig_collect_header(r->pool, &r->headers_in.headers,
                                             "signature-input",
                                             sizeof("signature-input") - 1,
                                             &sig_input)
        != NGX_OK
        || ngx_http_auth_httpsig_collect_header(r->pool,
                                                &r->headers_in.headers,
                                                "signature-agent",
                                                sizeof("signature-agent") - 1,
                                                &sig_agent)
        != NGX_OK)
    {
        return NGX_ERROR;
    }

    if (sig_input->nelts == 0 || sig_agent->nelts == 0) {
        /* Signature-Agent alone must not trigger a fetch: an
         * unauthenticated client could otherwise use it to amplify
         * traffic toward an allow-listed host. */
        ctx->directory_done = 1;
        return NGX_DECLINED;
    }

    ngx_str_null(&keyid);

    rc = ngx_auth_httpsig_profile_select_label(r->pool, lcf->profile.def,
                                               sig_input, &label, &keyid);
    if (rc == NGX_ERROR) {
        return NGX_ERROR;
    }

    if (rc == NGX_DECLINED) {
        /* No Signature-Input label tagged for this profile: the fetch
         * would only ever serve a signature this installation does
         * not verify ("fetch only for what we verify"),
         * and ngx_auth_httpsig_profile_verify() will independently
         * reach the same NOT_SIGNED outcome later. */
        ctx->directory_done = 1;
        return NGX_DECLINED;
    }

    rc = ngx_auth_httpsig_profile_agent_target(r->pool, sig_agent, &label,
                                               lcf->agent_legacy_type,
                                               &lcf->profile.def->directory_path,
                                               &target);
    if (rc == NGX_ERROR) {
        return NGX_ERROR;
    }

    if (rc == NGX_DECLINED
        || ngx_auth_httpsig_directory_normalize_host(r->pool,
                                                     &target.authority,
                                                     &host, &host_reason)
        != NGX_OK
        || !ngx_auth_httpsig_directory_allowed(lcf->directory.allow,
                                               &host, &target.path,
                                               target.well_known))
    {
        return ngx_http_auth_httpsig_directory_fail_open(ctx,
                                                         NGX_AUTH_HTTPSIG_FETCH_NOT_ALLOWED);
    }

    ctx->directory_host = host;
    ctx->directory_path = target.path;
    ctx->directory_key = target.cache_key;

    mcf = ngx_http_get_module_main_conf(r, ngx_http_auth_httpsig_module);
    cache = mcf->shm_zone->data;

    /* A path-scoped URL is minted by the unauthenticated client, so the
     * nodes it may create are capped; the well-known path is one key per
     * allowed host and needs no cap. */
    if (ngx_auth_httpsig_cache_lookup_limited(cache, r->pool,
                                              &ctx->directory_key,
                                              ngx_time(),
                                              &jwks, &status,
                                              &ctx->directory_generation,
                                              target.well_known
                                              ? 0
                                              : (ngx_uint_t) lcf->directory.
                                              path_max_entries)
        != NGX_OK)
    {
        return ngx_http_auth_httpsig_directory_fail_open(ctx,
                                                         NGX_AUTH_HTTPSIG_FETCH_FAILED);
    }

    switch (status) {

    case NGX_AUTH_HTTPSIG_CACHE_HIT:
        ctx->jwks = jwks;

        if (keyid.len > 0) {
            /* This call parses jwks into the worker-local cache keyed on
             * ctx->directory_generation, so evaluate()'s later
             * resolve_keys() call is a cache hit rather than a second
             * parse. Calling it here, rather than deferring to
             * evaluate(), is what lets this HIT branch check keyid
             * coverage before deciding whether the rotation
             * refetch applies. */
            keys = ngx_http_auth_httpsig_resolve_keys(r, ctx);

            if (keys != NULL
                && !ngx_auth_httpsig_keys_has(keys, &keyid)
                && !ngx_auth_httpsig_keys_has_kid(keys, &keyid)
                && !ngx_auth_httpsig_keys_has(lcf->jwks.keys, &keyid))
            {
                /* keyid matches nothing in the cached directory
                 * under either lookup, and nothing in the static
                 * JWKS either: the rotation signal. (No
                 * kid-fallback check against the static JWKS: it
                 * is keyed by thumbprint only, same as the
                 * kid_fallback_keys scoping in evaluate().) Try to
                 * claim a rate-limited forced refetch; on success,
                 * fall through to the same claimed-fetch path used
                 * by NGX_AUTH_HTTPSIG_CACHE_CLAIMED below instead
                 * of returning here. */
                rotation_retry_ttl = lcf->directory.key_rotation_retry_ttl;

                if (ngx_auth_httpsig_cache_claim_rotation_refetch(cache,
                                                                  &ctx->
                                                                  directory_key,
                                                                  ngx_time(),
                                                                  rotation_retry_ttl)
                    == NGX_OK)
                {
                    break;
                }
            }
        }

        ctx->directory_done = 1;
        return NGX_DECLINED;

    case NGX_AUTH_HTTPSIG_CACHE_BUSY:
        if (jwks.len > 0) {
            /* Another worker is already refetching; verifying against
             * the stale jwks this node held before expiry avoids a
             * fail-open window of a fetch RTT on every TTL boundary
             * (stale jwks is already accepted across a failed
             * refetch, so tolerating it across an in-flight one too
             * does not introduce a new risk). */
            ctx->jwks = jwks;
            ctx->directory_done = 1;
            return NGX_DECLINED;
        }

        return ngx_http_auth_httpsig_directory_fail_open(ctx,
                                                         NGX_AUTH_HTTPSIG_FETCH_BUSY);

    case NGX_AUTH_HTTPSIG_CACHE_NEGATIVE:
        return ngx_http_auth_httpsig_directory_fail_open(ctx,
                                                         NGX_AUTH_HTTPSIG_FETCH_UNAVAILABLE);

    case NGX_AUTH_HTTPSIG_CACHE_UNAVAILABLE:
        return ngx_http_auth_httpsig_directory_fail_open(ctx,
                                                         NGX_AUTH_HTTPSIG_FETCH_UNAVAILABLE);

    default: /* NGX_AUTH_HTTPSIG_CACHE_CLAIMED */
        break;
    }

    /* This worker now holds the SHM fetch right for host and must
     * eventually call cache_store() or cache_release(). The pool
     * cleanup backstop is registered before anything else below can
     * fail, so any failure from here on still releases the right
     * instead of leaving host BUSY until the cache entry ages out. */
    ctx->claimed = 1;
    retry_ttl = lcf->directory.cache_min_ttl;

    cln = ngx_pool_cleanup_add(r->pool,
                               sizeof(ngx_http_auth_httpsig_directory_cleanup_t));
    if (cln == NULL) {
        return ngx_http_auth_httpsig_directory_fail_open_release(ctx, cache,
                                                                 retry_ttl,
                                                                 NGX_AUTH_HTTPSIG_FETCH_FAILED);
    }

    cln->handler = ngx_http_auth_httpsig_directory_cleanup;
    cln_data = cln->data;
    cln_data->ctx = ctx;
    cln_data->cache = cache;
    cln_data->host = target.cache_key;
    cln_data->retry_ttl = retry_ttl;

    ps = ngx_palloc(r->pool, sizeof(ngx_http_post_subrequest_t));
    if (ps == NULL) {
        return ngx_http_auth_httpsig_directory_fail_open_release(ctx, cache,
                                                                 retry_ttl,
                                                                 NGX_AUTH_HTTPSIG_FETCH_FAILED);
    }

    ps->handler = ngx_http_auth_httpsig_directory_done;
    ps->data = ctx;

    if (ngx_http_subrequest(r, &lcf->directory.request_uri, NULL, &sr, ps,
                            NGX_HTTP_SUBREQUEST_IN_MEMORY
                            | NGX_HTTP_SUBREQUEST_WAITED)
        != NGX_OK)
    {
        return ngx_http_auth_httpsig_directory_fail_open_release(ctx, cache,
                                                                 retry_ttl,
                                                                 NGX_AUTH_HTTPSIG_FETCH_FAILED);
    }

    /* From here on the subrequest is posted and its post_subrequest
     * handler will run to completion (releasing the fetch right and
     * setting directory_done) regardless of what happens next in this
     * function, so every remaining failure mode falls through to
     * NGX_AGAIN rather than declining. */

    sr->request_body = ngx_pcalloc(r->pool, sizeof(ngx_http_request_body_t));

    return NGX_AGAIN;
}


/*
 * post_subrequest handler for the key-directory fetch. Classifies the
 * response, copies out what is needed before the subrequest's pool is
 * torn down, loads it into a keyset on success, and always releases the
 * SHM fetch right claimed by ngx_http_auth_httpsig_directory_handler()
 * before returning -- this is the only ordinary (non-backstop) release
 * path.
 *
 * sr->upstream->schema is "<scheme>://" (e.g. "https://"), while
 * ngx_auth_httpsig_directory_check_response() expects a bare scheme (e.g.
 * "https"); the trailing "://" is stripped before the call.
 *
 * The response body lands in sr->out->buf (a single link), not in
 * sr->upstream->buffer -- NGX_HTTP_SUBREQUEST_IN_MEMORY routes output
 * through ngx_http_postpone_filter_in_memory(), which accumulates into
 * the subrequest's own output chain.
 */
static ngx_int_t
ngx_http_auth_httpsig_directory_done(ngx_http_request_t *sr, void *data,
    ngx_int_t rc)
{
    ngx_http_auth_httpsig_ctx_t *ctx = data;
    ngx_http_auth_httpsig_loc_conf_t *lcf;
    ngx_http_auth_httpsig_main_conf_t *mcf;
    ngx_http_core_loc_conf_t *clcf;
    ngx_auth_httpsig_cache_ctx_t *cache;
    ngx_str_t schema, content_type, body, cache_control, new_jwks;
    ngx_table_elt_t *h, *age_header;
    ngx_uint_t status;
    time_t now, age, ttl;
    size_t len;
    u_char *p;
    ngx_flag_t accepted;
    ngx_auth_httpsig_fetch_reason_t reason;
    ngx_auth_httpsig_keys_t *validated;

    /* directory_handler() only ever posts this subrequest from r->main
     * (it declines otherwise), so sr->parent is always that protected
     * location's request -- use its loc_conf for every directive the
     * operator sets on the protected location (max_size, media type,
     * cache TTLs), matching the lcf directory_handler() already used to
     * claim the SHM fetch right and compute retry_ttl. */
    lcf = ngx_http_get_module_loc_conf(sr->parent,
                                       ngx_http_auth_httpsig_module);
    mcf = ngx_http_get_module_main_conf(sr, ngx_http_auth_httpsig_module);
    cache = mcf->shm_zone->data;

    /* sr's own location is resolved by now (its own phase engine ran
     * the find-config phase before this post_subrequest handler
     * fires), so clcf reflects the fetch location's own directive
     * (subrequest_output_buffer_size), which is what actually caps the
     * response nginx hands to this module -- unlike lcf above, this one
     * intentionally stays on sr, not sr->parent. */
    clcf = ngx_http_get_module_loc_conf(sr, ngx_http_core_module);

    if (clcf->subrequest_output_buffer_size < lcf->directory.max_size) {
        ngx_log_error(NGX_LOG_WARN, sr->connection->log, 0,
                      "auth_httpsig: \"subrequest_output_buffer_size\" "
                      "(%uz) in \"%V\" is below "
                      "\"auth_httpsig_key_directory_max_size\" (%uz); "
                      "nginx will reject a larger key-directory response "
                      "before this module sees it",
                      clcf->subrequest_output_buffer_size,
                      &lcf->directory.request_uri, lcf->directory.max_size);
    }

    accepted = 0;
    ngx_str_null(&body);
    ngx_str_null(&cache_control);
    age = 0;

    if (rc == NGX_OK && sr->upstream != NULL) {
        schema = sr->upstream->schema;

        if (schema.len >= 3
            && ngx_memcmp(schema.data + schema.len - 3, "://", 3) == 0)
        {
            schema.len -= 3;
        }

        status = sr->headers_out.status;

        content_type.len = 0;
        content_type.data = NULL;

        if (sr->headers_out.content_type.len) {
            content_type = sr->headers_out.content_type;
        }

        if (sr->out != NULL) {
            body.data = sr->out->buf->pos;
            body.len = sr->out->buf->last - sr->out->buf->pos;
        }

        if (sr->upstream->headers_in.cache_control != NULL) {
            len = 0;

            for (h = sr->upstream->headers_in.cache_control; h != NULL;
                 h = h->next)
            {
                len += h->value.len + (h->next != NULL ? 2 : 0);
            }

            p = ngx_pnalloc(sr->parent->pool, len);

            if (p != NULL) {
                cache_control.data = p;

                for (h = sr->upstream->headers_in.cache_control; h != NULL;
                     h = h->next)
                {
                    p = ngx_cpymem(p, h->value.data, h->value.len);

                    if (h->next != NULL) {
                        *p++ = ',';
                        *p++ = ' ';
                    }
                }

                cache_control.len = p - cache_control.data;
            }
        }

        age_header = ngx_http_auth_httpsig_find_header(
            &sr->upstream->headers_in.headers, "age", sizeof("age") - 1);

        if (age_header != NULL) {
            age = ngx_atotm(age_header->value.data, age_header->value.len);

            if (age == (time_t) NGX_ERROR) {
                age = 0;
            }
        }

        if (ngx_auth_httpsig_directory_check_response(&schema, status,
                                                      &content_type,
                                                      &lcf->profile.def->
                                                      directory_media_type,
                                                      body.len,
                                                      lcf->directory.max_size,
                                                      &reason)
            == NGX_OK)
        {
            accepted = 1;

        } else {
            ngx_log_error(NGX_LOG_INFO, sr->connection->log, 0,
                          "auth_httpsig: key directory fetch for \"%V\" "
                          "rejected, reason=%s, status=%ui",
                          &ctx->directory_host,
                          ngx_auth_httpsig_directory_reason_name(reason),
                          status);
        }

    } else {
        reason = NGX_AUTH_HTTPSIG_FETCH_FAILED;

        ngx_log_error(NGX_LOG_INFO, sr->connection->log, 0,
                      "auth_httpsig: key directory fetch for \"%V\" "
                      "failed, rc=%i", &ctx->directory_host, rc);
    }

    now = ngx_time();

    if (accepted) {
        /* Held in a local until the parse below confirms the document
         * is well-formed: ctx->jwks may already hold a stale-but-valid
         * jwks from a rotation-triggered refetch, and a
         * failed fetch must leave that in place rather than clobber it
         * with a partial or NULL buffer. */
        new_jwks.data = ngx_pnalloc(sr->parent->pool, body.len);

        if (new_jwks.data != NULL) {
            ngx_memcpy(new_jwks.data, body.data, body.len);
            new_jwks.len = body.len;

            /* Parsed here only to gate the SHM store against a
             * malformed document; the parsed keyset itself is
             * discarded -- evaluate() re-resolves ctx->jwks through
             * the worker-local parse cache, keyed on the generation
             * cache_store() assigns below, rather than reusing this
             * pointer (see ngx_http_auth_httpsig_resolve_keys()). */
            if (ngx_auth_httpsig_keys_load_jwks(sr->parent->pool, &new_jwks,
                                                NGX_LOG_WARN, &validated)
                == NGX_OK)
            {
                ctx->jwks = new_jwks;

                ttl = ngx_auth_httpsig_directory_ttl(&cache_control, age,
                                                     lcf->directory.
                                                     cache_min_ttl,
                                                     lcf->directory.
                                                     cache_max_ttl);

                ngx_auth_httpsig_cache_store(cache, &ctx->directory_key,
                                             &ctx->jwks, now + ttl,
                                             lcf->directory.cache_min_ttl,
                                             &ctx->directory_generation);

            } else {
                accepted = 0;
                reason = NGX_AUTH_HTTPSIG_FETCH_INVALID;
            }

        } else {
            accepted = 0;
            reason = NGX_AUTH_HTTPSIG_FETCH_FAILED;
        }
    }

    if (!accepted) {
        /* ctx->jwks is untouched above on failure, so a rotation-
         * triggered refetch that fails still leaves the
         * prior stale-but-valid jwks in place; only flag key
         * unavailability when there was never anything to fall back
         * to. */
        if (ctx->jwks.len == 0) {
            ctx->keys_unavailable = 1;
        }

        ctx->directory_reason = reason;
        ngx_auth_httpsig_cache_release(cache, &ctx->directory_key,
                                       now + lcf->directory.cache_min_ttl);
    }

    ctx->claimed = 0;
    ctx->directory_done = 1;

    return NGX_OK;
}


/*
 * Backstop for ngx_http_auth_httpsig_directory_handler(): runs whenever
 * r->pool is destroyed, whether or not
 * ngx_http_auth_httpsig_directory_done() ran to completion first. If
 * ctx->claimed is still set here, the ordinary release path never ran
 * (client abort, worker shutdown mid-fetch, ...), so this releases the
 * SHM fetch right for host instead of leaving it stuck BUSY until some
 * other worker's fetching_since staleness check reclaims it.
 */
static void
ngx_http_auth_httpsig_directory_cleanup(void *data)
{
    ngx_http_auth_httpsig_directory_cleanup_t *cln = data;

    if (cln->ctx->claimed) {
        cln->ctx->claimed = 0;
        ngx_auth_httpsig_cache_release(cln->cache, &cln->host,
                                       ngx_time() + cln->retry_ttl);
    }
}


/*
 * Resolves ctx->jwks -- the key-directory document the PREACCESS phase
 * handler fetched or found cached, identified only by bytes and SHM
 * generation -- into a parsed keyset for this request. Prefers the
 * worker-local parse cache (mcf->local_keys) over reparsing, falling
 * back to a direct parse into r->pool when the cache is unavailable or
 * generation is 0 (dynamic directory not enabled, or nothing fetched).
 *
 * The returned pointer is borrowed from either mcf->local_keys or
 * r->pool; ngx_http_auth_httpsig_evaluate() uses it up synchronously in
 * its call into ngx_auth_httpsig_profile_verify() and never stores it
 * in ctx, so no reference to worker-local memory survives past this
 * call chain (see ngx_auth_httpsig_keys_cache.c's module comment for
 * why that matters).
 *
 * Returns NULL if ctx->jwks is empty (nothing was fetched) or the
 * document could not be parsed at all.
 */
static ngx_auth_httpsig_keys_t *
ngx_http_auth_httpsig_resolve_keys(ngx_http_request_t *r,
    ngx_http_auth_httpsig_ctx_t *ctx)
{
    ngx_http_auth_httpsig_main_conf_t *mcf;
    ngx_auth_httpsig_keys_t *keys;

    if (ctx->jwks.len == 0) {
        return NULL;
    }

    mcf = ngx_http_get_module_main_conf(r, ngx_http_auth_httpsig_module);

    if (mcf->local_keys != NULL && ctx->directory_generation != 0) {
        keys = ngx_auth_httpsig_keys_cache_get(mcf->local_keys,
                                               &ctx->directory_key,
                                               ctx->directory_generation);
        if (keys != NULL) {
            return keys;
        }

        if (ngx_auth_httpsig_keys_cache_put(mcf->local_keys,
                                            &ctx->directory_key, &ctx->jwks,
                                            ctx->directory_generation,
                                            r->connection->log, &keys)
            == NGX_OK)
        {
            return keys;
        }
    }

    if (ngx_auth_httpsig_keys_load_jwks(r->pool, &ctx->jwks, NGX_LOG_WARN,
                                        &keys)
        != NGX_OK)
    {
        return NULL;
    }

    return keys;
}


/*
 * Memoizes the nonce-store verdict for a request in r->pool, not in
 * ctx: ngx_http_internal_redirect() (try_files, error_page, an
 * upstream X-Accel-Redirect, the index module) zeroes every module's
 * r->ctx and reruns the phases from the top, but leaves r->pool alone.
 * ngx_http_auth_httpsig_evaluate() is memoized on ctx->done, so it
 * fully reruns after such a redirect; re-verifying the signature is
 * harmless (idempotent), but "SET NX EX" is not -- a second run would
 * see its own first write and misreport a legitimate request as
 * NGX_AUTH_HTTPSIG_RESULT_NONCE_REPLAYED. The lookup mirrors
 * nginx-keyval's ngx_keyval_store_redis_get_ctx(): a pool cleanup
 * whose handler pointer is used purely as a marker to find (and here,
 * not to release anything).
 */
typedef struct {
    ngx_auth_httpsig_result_t  result;
    unsigned                   unavailable:1;
    unsigned                   internal_error:1; /* memoized alongside
                                                  * result/unavailable so a
                                                  * second evaluate() pass
                                                  * for the same request
                                                  * (internal redirect)
                                                  * does not silently drop
                                                  * an error the first
                                                  * pass hit */
} ngx_http_auth_httpsig_nonce_verdict_t;


static void
ngx_http_auth_httpsig_nonce_verdict_noop(void *data)
{
}


static ngx_http_auth_httpsig_nonce_verdict_t *
ngx_http_auth_httpsig_nonce_verdict_find(ngx_http_request_t *r)
{
    ngx_pool_cleanup_t *cln;

    for (cln = r->pool->cleanup; cln; cln = cln->next) {
        if (cln->handler == ngx_http_auth_httpsig_nonce_verdict_noop) {
            return cln->data;
        }
    }

    return NULL;
}


/*
 * Consults the configured nonce store for a signature that has
 * already passed Ed25519 verification (never write before that, so an
 * attacker without a valid key cannot burn a legitimate signer's
 * nonce). Returns the result unchanged
 * (NGX_AUTH_HTTPSIG_RESULT_OK) when no store is configured or the
 * signature carries no nonce and "auth_httpsig_nonce_required" is off
 * (nothing for this to check), returns _NONCE_MISSING for a nonce-less
 * signature when it is on, and otherwise returns
 * NGX_AUTH_HTTPSIG_RESULT_OK / _NONCE_REPLAYED / _NONCE_TOO_LONG. On
 * an unreachable store this sets ctx->nonce_store_unavailable and
 * returns NGX_AUTH_HTTPSIG_RESULT_OK (fail-open, the default) or
 * _NONCE_STORE_UNAVAILABLE ("auth_httpsig_nonce_store_failure closed");
 * an oversized nonce is NOT fail-open.
 * ctx->internal_error is set, and NGX_AUTH_HTTPSIG_RESULT_OK is
 * still returned so the caller's NOT_SIGNED/OK handling covers it, on
 * pool allocation failure or a caller-bug return from the store
 * backend.
 */
static ngx_auth_httpsig_result_t
ngx_http_auth_httpsig_check_nonce(ngx_http_request_t *r,
    ngx_http_auth_httpsig_ctx_t *ctx, ngx_http_auth_httpsig_loc_conf_t *lcf,
    ngx_auth_httpsig_signature_t *sig, time_t now)
{
    ngx_http_auth_httpsig_main_conf_t *mcf;
    time_t ttl;
    ngx_http_auth_httpsig_nonce_verdict_t *verdict;
    ngx_pool_cleanup_t *cln;
    ngx_str_t key;
    ngx_int_t rc;

    if (lcf->nonce_store == NGX_HTTP_AUTH_HTTPSIG_NONCE_STORE_OFF) {
        return NGX_AUTH_HTTPSIG_RESULT_OK;
    }

    if (sig->nonce.len == 0) {
        return lcf->nonce_required ? NGX_AUTH_HTTPSIG_RESULT_NONCE_MISSING
                                   : NGX_AUTH_HTTPSIG_RESULT_OK;
    }

    verdict = ngx_http_auth_httpsig_nonce_verdict_find(r);

    if (verdict != NULL) {
        ctx->nonce_store_unavailable = verdict->unavailable;
        ctx->internal_error |= verdict->internal_error;
        return verdict->result;
    }

    cln = ngx_pool_cleanup_add(r->pool,
                               sizeof(ngx_http_auth_httpsig_nonce_verdict_t));
    if (cln == NULL) {
        ctx->internal_error = 1;
        return NGX_AUTH_HTTPSIG_RESULT_OK;
    }

    cln->handler = ngx_http_auth_httpsig_nonce_verdict_noop;
    verdict = cln->data;
    ngx_memzero(verdict, sizeof(ngx_http_auth_httpsig_nonce_verdict_t));
    verdict->result = NGX_AUTH_HTTPSIG_RESULT_OK;

    if (sig->nonce.len > NGX_AUTH_HTTPSIG_NONCE_MAX_LEN) {
        verdict->result = NGX_AUTH_HTTPSIG_RESULT_NONCE_TOO_LONG;
        return verdict->result;
    }

    if (ngx_auth_httpsig_nonce_store_key(r->pool, &sig->agent_url,
                                         &sig->keyid, &sig->nonce, &key)
        != NGX_OK)
    {
        /* Recorded on verdict, not just ctx: this outcome is memoized
         * on r->pool below the "verdict != NULL" check above, so a
         * second evaluate() pass for the same request (internal
         * redirect) must see the same internal_error, not silently
         * fall back to the verdict's zeroed defaults. */
        verdict->internal_error = 1;
        ctx->internal_error = 1;
        return NGX_AUTH_HTTPSIG_RESULT_OK;
    }

    ttl = ngx_auth_httpsig_nonce_store_ttl(sig->expires,
                                           lcf->profile.max_skew, now);
    mcf = ngx_http_get_module_main_conf(r, ngx_http_auth_httpsig_module);

    switch (lcf->nonce_store) {

    case NGX_HTTP_AUTH_HTTPSIG_NONCE_STORE_SHM:
        rc = ngx_auth_httpsig_nonce_store_shm_check(mcf->nonce_shm_zone->data,
                                                    &key, ttl, now,
                                                    r->connection->log);
        break;

#if (NGX_HAVE_AUTH_HTTPSIG_NONCE_REDIS)
    case NGX_HTTP_AUTH_HTTPSIG_NONCE_STORE_REDIS:
        rc = ngx_auth_httpsig_nonce_store_redis_check(&mcf->nonce_redis,
                                                      &key, ttl,
                                                      r->connection->log);
        break;
#endif

    default:
        /* Unreachable: merge_loc_conf() rejects "redis" on a build
         * without hiredis and an "off" store returned before this
         * switch. Report it as an internal error rather than failing
         * open, so a loosened validation is noticed instead of silently
         * disabling replay checks. */
        rc = NGX_ERROR;
        break;
    }

    switch (rc) {
    case NGX_OK:
        verdict->result = NGX_AUTH_HTTPSIG_RESULT_OK;
        break;

    case NGX_DECLINED:
        verdict->result = NGX_AUTH_HTTPSIG_RESULT_NONCE_REPLAYED;
        break;

    case NGX_ABORT:
        verdict->result = lcf->nonce_store_failure
                          == NGX_HTTP_AUTH_HTTPSIG_NONCE_FAILURE_CLOSED
                          ? NGX_AUTH_HTTPSIG_RESULT_NONCE_STORE_UNAVAILABLE
                          : NGX_AUTH_HTTPSIG_RESULT_OK;
        verdict->unavailable = 1;
        break;

    default:
        verdict->internal_error = 1;
        ctx->internal_error = 1;
        return NGX_AUTH_HTTPSIG_RESULT_OK;
    }

    ctx->nonce_store_unavailable = verdict->unavailable;

    return verdict->result;
}


static ngx_int_t
ngx_http_auth_httpsig_evaluate(ngx_http_request_t *r,
    ngx_http_auth_httpsig_ctx_t **out)
{
    ngx_http_auth_httpsig_loc_conf_t *lcf;
    ngx_http_auth_httpsig_ctx_t *ctx;
    ngx_auth_httpsig_request_t req;
    ngx_auth_httpsig_signature_t sig;
    ngx_auth_httpsig_profile_ctx_t pctx;
    ngx_auth_httpsig_result_t result;
    ngx_auth_httpsig_keys_t *dynamic_keys;
    ngx_int_t rc;

    r = r->main;

    lcf = ngx_http_get_module_loc_conf(r, ngx_http_auth_httpsig_module);

    if (lcf->mode == NGX_HTTP_AUTH_HTTPSIG_MODE_OFF) {
        *out = NULL;
        return NGX_OK;
    }

    ctx = ngx_http_get_module_ctx(r, ngx_http_auth_httpsig_module);

    if (ctx != NULL && ctx->done) {
        *out = ctx;
        return NGX_OK;
    }

    if (ctx == NULL) {
        ctx = ngx_pcalloc(r->pool, sizeof(ngx_http_auth_httpsig_ctx_t));
        if (ctx == NULL) {
            *out = NULL;
            return NGX_ERROR;
        }

        ngx_http_set_ctx(r, ctx, ngx_http_auth_httpsig_module);
    }

    ctx->done = 1;
    ctx->result = NGX_AUTH_HTTPSIG_RESULT_NOT_SIGNED;
    *out = ctx;

    if (ngx_http_auth_httpsig_find_header(&r->headers_in.headers,
                                          "signature-input",
                                          sizeof("signature-input") - 1)
        == NULL)
    {
        return NGX_OK;
    }

    if (ngx_http_auth_httpsig_build_request(r, &req) != NGX_OK) {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      "auth_httpsig: failed to build the request snapshot");
        ctx->internal_error = 1;
        return NGX_OK;
    }

    ngx_memzero(&sig, sizeof(ngx_auth_httpsig_signature_t));

    pctx.profile = lcf->profile.def;

    dynamic_keys = ngx_http_auth_httpsig_resolve_keys(r, ctx);

    if (dynamic_keys == NULL && ctx->jwks.len != 0) {
        ctx->keys_unavailable = 1;
        ctx->directory_reason = NGX_AUTH_HTTPSIG_FETCH_INVALID;
    }

    pctx.keys = ngx_auth_httpsig_keys_chain(r->pool, dynamic_keys,
                                            lcf->jwks.keys);

    /* Scoped to dynamic_keys only, never lcf->jwks.keys (the static
     * JWKS): the operator already vouches for the static JWKS's
     * thumbprints out of band, so a non-thumbprint keyid never needs
     * this fallback there. Left NULL unless the directive is on. */
    pctx.kid_fallback_keys = lcf->keyid_fallback_allow ? dynamic_keys : NULL;

    pctx.agent_legacy_type = lcf->agent_legacy_type;
    pctx.expires_max = lcf->profile.expires_max;
    pctx.max_skew = lcf->profile.max_skew;

    /* Captured here, not left at 0, so the nonce TTL derived below
     * reuses the exact "now" the time-window check below used;
     * pctx is const to the callee, so this caller has no other way
     * to recover that value afterwards. */
    pctx.now = ngx_time();

    rc = ngx_auth_httpsig_profile_verify(r->pool, &pctx, &req, &sig, &result);

    if (rc == NGX_ERROR) {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      "auth_httpsig: verification failed internally");
        ctx->internal_error = 1;
        return NGX_OK;
    }

    if ((result == NGX_AUTH_HTTPSIG_RESULT_UNKNOWN_KEYID
         || result == NGX_AUTH_HTTPSIG_RESULT_KEYID_NOT_THUMBPRINT)
        && ctx->keys_unavailable)
    {
        result = NGX_AUTH_HTTPSIG_RESULT_KEY_UNAVAILABLE;
    }

    if (result == NGX_AUTH_HTTPSIG_RESULT_OK) {
        result = ngx_http_auth_httpsig_check_nonce(r, ctx, lcf, &sig,
                                                   pctx.now);
    }

    ctx->result = result;

    if (result != NGX_AUTH_HTTPSIG_RESULT_OK
        && result != NGX_AUTH_HTTPSIG_RESULT_NOT_SIGNED)
    {
        ngx_log_error(NGX_LOG_INFO, r->connection->log, 0,
                      "auth_httpsig: verification declined: %s, "
                      "keyid=\"%V\", tag=\"%V\"",
                      ngx_auth_httpsig_result_name(result), &sig.keyid,
                      &sig.tag);
    }

    if (result == NGX_AUTH_HTTPSIG_RESULT_OK) {
        ctx->keyid = sig.keyid;
        ctx->agent = sig.agent_host;
        ctx->agent_url = sig.agent_url;
    }

    return NGX_OK;
}


/*
 * Advertises the signature the profile accepts so a client that sent
 * none (or an unusable one) can retry. Failing to add the header only
 * loses that hint, so allocation failure is not reported.
 */
static void
ngx_http_auth_httpsig_add_accept_signature(ngx_http_request_t *r)
{
    ngx_http_auth_httpsig_loc_conf_t *lcf;
    ngx_table_elt_t *h;
    const ngx_str_t *tag;
    u_char *p;
    size_t len;

    lcf = ngx_http_get_module_loc_conf(r, ngx_http_auth_httpsig_module);

    if (!lcf->accept_signature || lcf->profile.def == NULL) {
        return;
    }

    tag = &lcf->profile.def->tag;

    len = sizeof("sig1=(\"@authority\" \"signature-agent\";key=\"sig1\")"
                 ";created;expires;keyid;nonce;tag=\"\"") + tag->len;

    p = ngx_pnalloc(r->pool, len);
    if (p == NULL) {
        return;
    }

    h = ngx_list_push(&r->headers_out.headers);
    if (h == NULL) {
        return;
    }

    h->hash = 1;
    ngx_str_set(&h->key, "Accept-Signature");
    h->value.data = p;

    p = ngx_cpymem(p, "sig1=(\"@authority\" \"signature-agent\";key=\"sig1\")"
                   ";created;expires;keyid",
                   sizeof(
                       "sig1=(\"@authority\" \"signature-agent\";key=\"sig1\")"
                       ";created;expires;keyid") - 1);

    /* nonce_required can be inherited by a child location that turns the
     * store off; the nonce is not checked there, so it must not be asked
     * for */
    if (lcf->nonce_required
        && lcf->nonce_store != NGX_HTTP_AUTH_HTTPSIG_NONCE_STORE_OFF)
    {
        p = ngx_cpymem(p, ";nonce", sizeof(";nonce") - 1);
    }

    p = ngx_cpymem(p, ";tag=\"", sizeof(";tag=\"") - 1);
    p = ngx_cpymem(p, tag->data, tag->len);
    *p++ = '"';

    h->value.len = p - h->value.data;
}


/*
 * The pending flag lives on r->pool, not in the module ctx: an
 * error_page internal redirect zeroes r->ctx but keeps the pool, and the
 * rewritten 403 is exactly the response that must carry the hint. A
 * cleanup entry with a dedicated handler serves as the marker.
 */
static void
ngx_http_auth_httpsig_accept_signature_marker(void *data)
{
}


static ngx_flag_t
ngx_http_auth_httpsig_accept_signature_pending(ngx_http_request_t *r)
{
    ngx_pool_cleanup_t *cln;

    for (cln = r->pool->cleanup; cln != NULL; cln = cln->next) {
        if (cln->handler == ngx_http_auth_httpsig_accept_signature_marker) {
            return 1;
        }
    }

    return 0;
}


static void
ngx_http_auth_httpsig_accept_signature_mark(ngx_http_request_t *r)
{
    ngx_pool_cleanup_t *cln;

    if (ngx_http_auth_httpsig_accept_signature_pending(r)) {
        return;
    }

    /* Losing the marker only loses the hint. */
    cln = ngx_pool_cleanup_add(r->pool, 0);
    if (cln != NULL) {
        cln->handler = ngx_http_auth_httpsig_accept_signature_marker;
    }
}


static ngx_int_t
ngx_http_auth_httpsig_header_filter(ngx_http_request_t *r)
{
    if (r->headers_out.status == NGX_HTTP_FORBIDDEN
        && ngx_http_auth_httpsig_accept_signature_pending(r))
    {
        ngx_http_auth_httpsig_add_accept_signature(r);
    }

    return ngx_http_auth_httpsig_next_header_filter(r);
}


/*
 * Clamp: with "satisfy any", ngx_http_core_access_phase()
 * only feeds 403/401 back into its OR aggregation -- any other code
 * finalizes the request immediately, bypassing "satisfy" entirely.
 * Callers never pass the fixed internal-error 500 here (the handler
 * returns it directly), so every code this function sees is subject
 * to the clamp regardless of its default/overridden value. "satisfy
 * all" is left untouched since ngx_http_core_access_phase() already
 * finalizes anything but NGX_OK there regardless of this module's
 * code.
 */
static ngx_uint_t
ngx_http_auth_httpsig_deny_code(ngx_http_request_t *r, ngx_uint_t code)
{
    ngx_http_core_loc_conf_t *clcf;

    clcf = ngx_http_get_module_loc_conf(r, ngx_http_core_module);

    if (clcf->satisfy == NGX_HTTP_SATISFY_ANY
        && code != NGX_HTTP_FORBIDDEN
        && code != NGX_HTTP_UNAUTHORIZED)
    {
        code = NGX_HTTP_FORBIDDEN;
    }

    if (code == NGX_HTTP_FORBIDDEN) {
        /* Deferred to the header filter: with "satisfy any" another access
         * module may still allow the request, and a 200 must not carry
         * the hint. */
        ngx_http_auth_httpsig_accept_signature_mark(r);
    }

    return code;
}


/*
 * OK/DECLINED contract: NGX_OK is returned only for
 * RESULT_OK (cryptographically verified), never merely because
 * "require" is satisfied or "mode" is enforce -- "satisfy any" treats
 * NGX_OK as an unconditional pass that skips every other access
 * module, so a KEY_UNAVAILABLE or config-mismatch state must never
 * produce it. Everything else that ends up denying returns the
 * matching status code through ngx_http_auth_httpsig_deny_code() so
 * "satisfy any" can still OR it with other access modules; anything
 * this handler does not have an opinion on returns NGX_DECLINED.
 *
 * ctx->internal_error (and evaluate() returning NGX_ERROR, which only
 * happens on pool allocation failure) is checked ahead of
 * ctx->result: evaluate() leaves ctx->result at NOT_SIGNED for both,
 * which would otherwise be misread as "not signed" and, under
 * "require", turned into a 403 instead of the 500 required
 * for internal errors. In "observe" mode (reachable here only via
 * "require on"), an internal error still cannot be attributed to the
 * client, so it declines rather than escalating to 500 -- "observe"
 * never turns a verification outcome into a denial.
 *
 * evaluate() only returns NGX_OK with *out left NULL when the
 * effective mode is off; "require on" with effective
 * mode off is a startup error, so the guard above guarantees ctx is
 * non-NULL whenever evaluate() reports NGX_OK here.
 */
static ngx_int_t
ngx_http_auth_httpsig_access_handler(ngx_http_request_t *r)
{
    ngx_http_auth_httpsig_loc_conf_t *lcf;
    ngx_http_auth_httpsig_ctx_t *ctx;

    lcf = ngx_http_get_module_loc_conf(r, ngx_http_auth_httpsig_module);

    if (lcf->mode != NGX_HTTP_AUTH_HTTPSIG_MODE_ENFORCE && !lcf->require) {
        return NGX_DECLINED;
    }

    if (ngx_http_auth_httpsig_evaluate(r, &ctx) != NGX_OK) {
        return lcf->mode == NGX_HTTP_AUTH_HTTPSIG_MODE_ENFORCE
               ? NGX_HTTP_INTERNAL_SERVER_ERROR : NGX_DECLINED;
    }

    if (ctx->internal_error) {
        return lcf->mode == NGX_HTTP_AUTH_HTTPSIG_MODE_ENFORCE
               ? NGX_HTTP_INTERNAL_SERVER_ERROR : NGX_DECLINED;
    }

    switch (ctx->result) {

    case NGX_AUTH_HTTPSIG_RESULT_OK:
        return NGX_OK;

    case NGX_AUTH_HTTPSIG_RESULT_NOT_SIGNED:
        if (!lcf->require) {
            return NGX_DECLINED;
        }

        return ngx_http_auth_httpsig_deny_code(r, lcf->status.status_missing);

    case NGX_AUTH_HTTPSIG_RESULT_KEY_UNAVAILABLE:
        return NGX_DECLINED;

    case NGX_AUTH_HTTPSIG_RESULT_NONCE_REPLAYED:
        if (lcf->mode != NGX_HTTP_AUTH_HTTPSIG_MODE_ENFORCE) {
            return NGX_DECLINED;
        }

        return ngx_http_auth_httpsig_deny_code(r, lcf->status.status_replay);

    case NGX_AUTH_HTTPSIG_RESULT_NONCE_STORE_UNAVAILABLE:
        if (lcf->mode != NGX_HTTP_AUTH_HTTPSIG_MODE_ENFORCE) {
            return NGX_DECLINED;
        }

        /* A store outage is not the signer's fault, so it is not
         * reported with the signature-invalid status. */
        return ngx_http_auth_httpsig_deny_code(r,
                                               NGX_HTTP_SERVICE_UNAVAILABLE);

    default:
        if (lcf->mode != NGX_HTTP_AUTH_HTTPSIG_MODE_ENFORCE) {
            return NGX_DECLINED;
        }

        if (ctx->result == NGX_AUTH_HTTPSIG_RESULT_PARSE_ERROR) {
            return ngx_http_auth_httpsig_deny_code(r,
                                                   lcf->status.
                                                   status_parse_error);
        }

        return ngx_http_auth_httpsig_deny_code(r, lcf->status.status_invalid);
    }
}


static ngx_int_t
ngx_http_auth_httpsig_variable_unset(ngx_http_variable_value_t *v)
{
    v->not_found = 1;

    return NGX_OK;
}


static ngx_int_t
ngx_http_auth_httpsig_variable_set(ngx_http_variable_value_t *v,
    u_char *data, size_t len)
{
    v->data = data;
    v->len = len;
    v->valid = 1;
    v->no_cacheable = 1;
    v->not_found = 0;

    return NGX_OK;
}


static ngx_int_t
ngx_http_auth_httpsig_variable_verified(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    ngx_http_auth_httpsig_ctx_t *ctx;

    if (ngx_http_auth_httpsig_evaluate(r, &ctx) != NGX_OK || ctx == NULL
        || ctx->result == NGX_AUTH_HTTPSIG_RESULT_NOT_SIGNED
        || ctx->result == NGX_AUTH_HTTPSIG_RESULT_KEY_UNAVAILABLE)
    {
        return ngx_http_auth_httpsig_variable_unset(v);
    }

    return ngx_http_auth_httpsig_variable_set(v,
                                              (ctx->result ==
                                               NGX_AUTH_HTTPSIG_RESULT_OK)
        ? (u_char *) "1" : (u_char *) "0", 1);
}


static ngx_int_t
ngx_http_auth_httpsig_variable_keyid(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    ngx_http_auth_httpsig_ctx_t *ctx;

    if (ngx_http_auth_httpsig_evaluate(r, &ctx) != NGX_OK || ctx == NULL
        || ctx->result != NGX_AUTH_HTTPSIG_RESULT_OK)
    {
        return ngx_http_auth_httpsig_variable_unset(v);
    }

    return ngx_http_auth_httpsig_variable_set(v, ctx->keyid.data,
                                              ctx->keyid.len);
}


static ngx_int_t
ngx_http_auth_httpsig_variable_agent(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    ngx_http_auth_httpsig_ctx_t *ctx;

    if (ngx_http_auth_httpsig_evaluate(r, &ctx) != NGX_OK || ctx == NULL
        || ctx->result != NGX_AUTH_HTTPSIG_RESULT_OK
        || ctx->agent.len == 0)
    {
        return ngx_http_auth_httpsig_variable_unset(v);
    }

    return ngx_http_auth_httpsig_variable_set(v, ctx->agent.data,
                                              ctx->agent.len);
}


/*
 * Reads r->main's ctx, not r's: a subrequest shares its parent's
 * r->variables array (ngx_http_subrequest() sets sr->variables =
 * r->variables) but gets a fresh, pcalloc'd sr->ctx, so the internal
 * fetch location's proxy_set_header/proxy_pass -- which evaluate this
 * variable on the subrequest -- would otherwise always see it unset.
 *
 * Deliberately does not call ngx_http_auth_httpsig_evaluate(): doing so
 * would run signature verification while a directory-fetch subrequest
 * is in flight, breaking the lazy-evaluation premise that evaluate()
 * runs at most once per (main) request.
 */
static ngx_int_t
ngx_http_auth_httpsig_variable_directory_host(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    ngx_http_auth_httpsig_ctx_t *ctx;

    ctx = ngx_http_get_module_ctx(r->main, ngx_http_auth_httpsig_module);

    if (ctx == NULL || ctx->directory_host.len == 0) {
        return ngx_http_auth_httpsig_variable_unset(v);
    }

    return ngx_http_auth_httpsig_variable_set(v, ctx->directory_host.data,
                                              ctx->directory_host.len);
}


static ngx_int_t
ngx_http_auth_httpsig_variable_directory_path(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    ngx_http_auth_httpsig_ctx_t *ctx;

    ctx = ngx_http_get_module_ctx(r->main, ngx_http_auth_httpsig_module);

    if (ctx == NULL || ctx->directory_path.len == 0) {
        return ngx_http_auth_httpsig_variable_unset(v);
    }

    return ngx_http_auth_httpsig_variable_set(v, ctx->directory_path.data,
                                              ctx->directory_path.len);
}


static ngx_int_t
ngx_http_auth_httpsig_variable_agent_url(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    ngx_http_auth_httpsig_ctx_t *ctx;

    if (ngx_http_auth_httpsig_evaluate(r, &ctx) != NGX_OK || ctx == NULL
        || ctx->result != NGX_AUTH_HTTPSIG_RESULT_OK
        || ctx->agent_url.len == 0)
    {
        return ngx_http_auth_httpsig_variable_unset(v);
    }

    return ngx_http_auth_httpsig_variable_set(v, ctx->agent_url.data,
                                              ctx->agent_url.len);
}


/*
 * Same r->main ctx access as $httpsig_directory_host above (subrequest
 * variable-array sharing); returns the port-stripped hostname
 * (ngx_auth_httpsig_directory_hostname()) for use as
 * `proxy_ssl_name`, since `$httpsig_directory_host` itself must keep
 * its port for `Host`/`proxy_pass`.
 */
static ngx_int_t
ngx_http_auth_httpsig_variable_directory_hostname(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    ngx_http_auth_httpsig_ctx_t *ctx;
    ngx_str_t hostname;

    ctx = ngx_http_get_module_ctx(r->main, ngx_http_auth_httpsig_module);

    if (ctx == NULL || ctx->directory_host.len == 0) {
        return ngx_http_auth_httpsig_variable_unset(v);
    }

    ngx_auth_httpsig_directory_hostname(&ctx->directory_host, &hostname);

    return ngx_http_auth_httpsig_variable_set(v, hostname.data,
                                              hostname.len);
}


/*
 * A single lowercase token, distinct from $httpsig_verified (which stays
 * pinned to "1"/"0"/unset for fail-open compatibility):
 * internal errors and directory-fetch failures both leave ctx->result at
 * NOT_SIGNED or KEY_UNAVAILABLE, so this reads ctx->internal_error and
 * ctx->directory_reason to recover the finer-grained reason.
 */
static ngx_int_t
ngx_http_auth_httpsig_variable_error(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    ngx_http_auth_httpsig_ctx_t *ctx;
    const char *name;

    if (ngx_http_auth_httpsig_evaluate(r, &ctx) != NGX_OK || ctx == NULL) {
        return ngx_http_auth_httpsig_variable_unset(v);
    }

    if (ctx->internal_error) {
        name = "internal";

    } else if (ctx->nonce_store_unavailable) {
        /* Checked ahead of the plain OK/NOT_SIGNED unset case below:
         * the store-unavailable fail-open path leaves ctx->result at
         * OK, so without this branch the outage would be
         * invisible on $httpsig_error. */
        name = "nonce_store_unavailable";

    } else if (ctx->result == NGX_AUTH_HTTPSIG_RESULT_OK
               || ctx->result == NGX_AUTH_HTTPSIG_RESULT_NOT_SIGNED)
    {
        return ngx_http_auth_httpsig_variable_unset(v);

    } else if (ctx->result == NGX_AUTH_HTTPSIG_RESULT_KEY_UNAVAILABLE
               && ctx->directory_reason != NGX_AUTH_HTTPSIG_FETCH_OK)
    {
        name = ngx_auth_httpsig_directory_reason_name(ctx->directory_reason);

    } else {
        name = ngx_auth_httpsig_result_name(ctx->result);
    }

    return ngx_http_auth_httpsig_variable_set(v, (u_char *) name,
                                              ngx_strlen(name));
}
