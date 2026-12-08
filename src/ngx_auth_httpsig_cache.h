/*
 * Copyright (c) Tatsuya Kamijo
 * Copyright (c) Bengo4.com, Inc.
 *
 * ngx_auth_httpsig_cache.h - shared-memory storage for dynamically
 * fetched key-directory JWKS documents, keyed by the Signature-Agent
 * host. This covers only what auth_httpsig_key_cache_zone needs to
 * reserve and initialize the zone; node lookup/store belongs to the
 * fetch path that consumes this cache.
 */

#ifndef NGX_AUTH_HTTPSIG_CACHE_H
#define NGX_AUTH_HTTPSIG_CACHE_H


#include <ngx_config.h>
#include <ngx_core.h>


typedef struct {
    ngx_rbtree_t       rbtree;
    ngx_rbtree_node_t  sentinel;
    ngx_uint_t         generation; /* zone-wide monotonic counter; touched
                                    * only under shpool->mutex. Each
                                    * successful store() takes the next
                                    * value, so a generation number is
                                    * never reused across nodes even when
                                    * eviction recycles the slab memory
                                    * behind it (unlike a per-node
                                    * counter, which restarts at 0 after
                                    * ngx_memzero() in alloc_node()). */
    ngx_uint_t         limited_nodes; /* live nodes created under a
                                       * max_limited quota; touched only
                                       * under shpool->mutex */
    time_t             limit_warned;  /* last "quota exhausted" warning,
                                       * so it is not logged per request;
                                       * touched only under
                                       * shpool->mutex */
} ngx_auth_httpsig_cache_sh_t;

typedef struct {
    ngx_rbtree_node_t  node;
    ngx_str_t          host;   /* immutable once allocated; stored right
                                * after this struct in the same slab
                                * allocation */
    ngx_str_t          jwks;   /* separate slab allocation; replaced
                                * wholesale on each successful fetch */
    time_t             expires_at;
    time_t             fetching_since; /* lets another worker reclaim a
                                        * fetching flag stranded by a
                                        * worker that died mid-fetch */
    time_t             forced_refetch_at; /* last time a rotation-triggered
                                           * refetch was claimed via
                                           * _claim_rotation_refetch(); 0
                                           * means "never" */
    ngx_uint_t         generation; /* sh->generation as of the last
                                    * successful store(); 0 means "never
                                    * stored" */
    unsigned           fetching:1;
    unsigned           limited:1;  /* counted in sh->limited_nodes */
} ngx_auth_httpsig_cache_node_t;

typedef struct {
    ngx_auth_httpsig_cache_sh_t *sh;
    ngx_slab_pool_t             *shpool;
} ngx_auth_httpsig_cache_ctx_t;

typedef enum {
    NGX_AUTH_HTTPSIG_CACHE_HIT = 0,   /* a valid jwks was copied into *jwks */
    NGX_AUTH_HTTPSIG_CACHE_CLAIMED,   /* caller now holds the fetch right */
    NGX_AUTH_HTTPSIG_CACHE_BUSY,      /* another worker is fetching; *jwks
                                       * holds the previous fetch's stale
                                       * jwks if one exists (len > 0), or
                                       * is left untouched (len == 0) if
                                       * this is the first fetch for host */
    NGX_AUTH_HTTPSIG_CACHE_NEGATIVE,  /* the last fetch failed; too soon
                                       * to retry */
    NGX_AUTH_HTTPSIG_CACHE_UNAVAILABLE /* the zone has no room for a new
                                        * node; caller must fail open
                                        * without fetching, rather than
                                        * proceed as if it held the fetch
                                        * right */
} ngx_auth_httpsig_cache_status_t;


/*
 * ngx_shm_zone_t.init callback for auth_httpsig_key_cache_zone. Mirrors
 * ngx_http_limit_req_module's init_zone: on reload, `data` carries the
 * previous cycle's ctx, so the existing rbtree is reattached rather than
 * re-initialized. A fresh ngx_slab_alloc()/ngx_rbtree_init() here would
 * strand the previous cycle's nodes while other workers are still
 * walking the old tree, corrupting it out from under them.
 */
ngx_int_t ngx_auth_httpsig_cache_init_zone(ngx_shm_zone_t *shm_zone,
    void *data);

/*
 * Looks up `host`'s cached key-directory JWKS, or claims the right to
 * fetch it if no other worker currently holds that right.
 *
 * `generation` (may be NULL) receives the zone-wide generation number
 * that produced the returned jwks. It is set to a non-zero value only
 * for NGX_AUTH_HTTPSIG_CACHE_HIT; every other status writes 0. Callers
 * that keep a worker-local cache keyed on this number must
 * not treat 0 as a valid generation.
 *
 * Return value: NGX_OK with `*status` set, or NGX_ERROR (a required
 * argument is NULL, or `pool` allocation failed while copying a hit).
 * `generation` is not part of the required-argument NULL check.
 *
 *   NGX_AUTH_HTTPSIG_CACHE_HIT         `*jwks` holds a copy of the
 *                                      cached document, allocated from
 *                                      `pool`.
 *   NGX_AUTH_HTTPSIG_CACHE_CLAIMED     the caller now holds the fetch
 *                                      right for `host` and must
 *                                      eventually call _store() or
 *                                      _release().
 *   NGX_AUTH_HTTPSIG_CACHE_BUSY        another worker holds the fetch
 *                                      right; try again later.
 *   NGX_AUTH_HTTPSIG_CACHE_NEGATIVE    the last fetch failed too
 *                                      recently to retry.
 *   NGX_AUTH_HTTPSIG_CACHE_UNAVAILABLE the zone has no room to track
 *                                      `host` at all; the caller must
 *                                      fail open without fetching.
 */
ngx_int_t ngx_auth_httpsig_cache_lookup(ngx_auth_httpsig_cache_ctx_t *ctx,
    ngx_pool_t *pool, const ngx_str_t *host, time_t now, ngx_str_t *jwks,
    ngx_auth_httpsig_cache_status_t *status, ngx_uint_t *generation);

/*
 * Same as _lookup(), but a node created by this call is counted against
 * `max_limited` (the number of such nodes the zone may hold at once). At
 * the limit a miss first reclaims an expired, non-fetching limited node;
 * if none exists it reports NGX_AUTH_HTTPSIG_CACHE_UNAVAILABLE without
 * creating a node, so keys an unauthenticated client can mint cannot
 * crowd out the rest of the zone. Existing nodes are served regardless.
 */
ngx_int_t ngx_auth_httpsig_cache_lookup_limited(
    ngx_auth_httpsig_cache_ctx_t *ctx, ngx_pool_t *pool, const ngx_str_t *host,
    time_t now, ngx_str_t *jwks, ngx_auth_httpsig_cache_status_t *status,
    ngx_uint_t *generation, ngx_uint_t max_limited);

/*
 * Claims a rate-limited, out-of-band fetch right for `host` after
 * _lookup() already reported NGX_AUTH_HTTPSIG_CACHE_HIT but the caller
 * determined the cached jwks does not cover a keyid the client
 * presented (a key-rotation signal). Unlike the CLAIMED
 * status from _lookup(), this does not create a node: `host` must
 * already have one.
 *
 * The existing `jwks` is left untouched by the claim itself, so a caller
 * that ends up not calling _store() (via _release()) keeps serving the
 * stale-but-valid jwks. `expires_at` is left untouched too,
 * but _release() unconditionally rewrites it to its own `retry_at`
 * argument regardless of how much of the node's original TTL remained,
 * same as it does after an ordinary failed refetch.
 *
 * Return value:
 *   NGX_OK        the caller now holds the fetch right and must
 *                 eventually call _store() or _release(), exactly as
 *                 after a CLAIMED result from _lookup().
 *   NGX_DECLINED  no node exists for `host`, another worker already
 *                 holds its fetch right, or the last rotation-triggered
 *                 refetch for `host` was claimed less than `retry_ttl`
 *                 seconds ago.
 *   NGX_ERROR     a required argument is NULL.
 */
ngx_int_t ngx_auth_httpsig_cache_claim_rotation_refetch(
    ngx_auth_httpsig_cache_ctx_t *ctx, const ngx_str_t *host, time_t now,
    time_t retry_ttl);

/*
 * Records a successful fetch for `host` and releases the fetch right.
 * `jwks` is copied into the shared zone, replacing any previous value.
 *
 * `generation` (may be NULL) receives the new generation number on
 * success. It is left at 0 if the store failed (node or jwks slab
 * allocation failure), including the case where the node already
 * existed with an older jwks and generation: this deliberately avoids
 * pairing a stale generation number with a byte string that was never
 * actually stored.
 *
 * If the node already exists but the shared zone has no room for the
 * jwks bytes, the fetch right is released as if by _release(), using
 * `now + retry_ttl` as the new expiry: this keeps serving any prior
 * jwks while backing off retries to once per `retry_ttl`
 * instead of once per request until the zone frees up room.
 */
ngx_int_t ngx_auth_httpsig_cache_store(ngx_auth_httpsig_cache_ctx_t *ctx,
    const ngx_str_t *host, const ngx_str_t *jwks, time_t expires_at,
    time_t retry_ttl, ngx_uint_t *generation);

/*
 * Releases `host`'s fetch right after a failed fetch, without touching
 * any previously cached jwks (keep serving a stale key set
 * across a failed refetch). `retry_at` becomes the new expiry, so a
 * lookup before then reports NGX_AUTH_HTTPSIG_CACHE_NEGATIVE if there is
 * no prior jwks, or NGX_AUTH_HTTPSIG_CACHE_HIT with the stale jwks
 * otherwise.
 */
void ngx_auth_httpsig_cache_release(ngx_auth_httpsig_cache_ctx_t *ctx,
    const ngx_str_t *host, time_t retry_at);


#endif /* NGX_AUTH_HTTPSIG_CACHE_H */
