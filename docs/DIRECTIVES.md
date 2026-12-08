# Directive reference

Configuration directive and `$httpsig_*` variable reference for
`nginx-auth-httpsig`.

See also: [INSTALL](INSTALL.md) · [EXAMPLES](EXAMPLES.md) ·
[SECURITY](SECURITY.md) · [TROUBLESHOOTING](TROUBLESHOOTING.md)

## Directives

| Directive | Context |
|---|---|
| [auth_httpsig_mode](#auth_httpsig_mode) | http, server, location |
| [auth_httpsig_profile](#auth_httpsig_profile) | http, server, location |
| [auth_httpsig_scheme_var](#auth_httpsig_scheme_var) | http, server, location |
| [auth_httpsig_require](#auth_httpsig_require) | http, server, location |
| [auth_httpsig_status_parse_error](#auth_httpsig_status_parse_error) | http, server, location |
| [auth_httpsig_status_missing](#auth_httpsig_status_missing) | http, server, location |
| [auth_httpsig_status_replay](#auth_httpsig_status_replay) | http, server, location |
| [auth_httpsig_status_invalid](#auth_httpsig_status_invalid) | http, server, location |
| [auth_httpsig_jwks_file](#auth_httpsig_jwks_file) | http, server, location |
| [auth_httpsig_agent_allow](#auth_httpsig_agent_allow) | http, server, location |
| [auth_httpsig_key_directory_request](#auth_httpsig_key_directory_request) | http, server, location |
| [auth_httpsig_key_directory_max_size](#auth_httpsig_key_directory_max_size) | http, server, location |
| [auth_httpsig_key_cache_zone](#auth_httpsig_key_cache_zone) | http |
| [auth_httpsig_key_cache_min_ttl](#auth_httpsig_key_cache_min_ttl--auth_httpsig_key_cache_max_ttl) | http, server, location |
| [auth_httpsig_key_cache_max_ttl](#auth_httpsig_key_cache_min_ttl--auth_httpsig_key_cache_max_ttl) | http, server, location |
| [auth_httpsig_key_rotation_retry_ttl](#auth_httpsig_key_rotation_retry_ttl) | http, server, location |
| [auth_httpsig_agent_path_max_entries](#auth_httpsig_agent_path_max_entries) | http, server, location |
| [auth_httpsig_expires_max](#auth_httpsig_expires_max) | http, server, location |
| [auth_httpsig_max_skew](#auth_httpsig_max_skew) | http, server, location |
| [auth_httpsig_nonce_store](#auth_httpsig_nonce_store) | http, server, location |
| [auth_httpsig_nonce_store_failure](#auth_httpsig_nonce_store_failure) | http, server, location |
| [auth_httpsig_nonce_store_redis](#auth_httpsig_nonce_store_redis) | http |
| [auth_httpsig_nonce_store_zone](#auth_httpsig_nonce_store_zone) | http |
| [auth_httpsig_keyid_fallback_allow](#auth_httpsig_keyid_fallback_allow) | http, server, location |
| [auth_httpsig_agent_legacy_type](#auth_httpsig_agent_legacy_type) | http, server, location |
| [auth_httpsig_accept_signature](#auth_httpsig_accept_signature) | http, server, location |

All directives are valid in `http`, `server`, and `location` blocks, except
`auth_httpsig_key_cache_zone`, `auth_httpsig_nonce_store_redis`, and
`auth_httpsig_nonce_store_zone`, which are `http`-only (each configures a
process-global resource — a shared memory zone or the single Redis
connection — not a per-location one).

A directive left unset in a block inherits from the parent block, with one
exception noted under `auth_httpsig_agent_allow`.

## Verification mode

### auth_httpsig_mode

```text
Syntax:  auth_httpsig_mode off | observe | enforce;
Default: auth_httpsig_mode off;
Context: http, server, location
```

Turns verification on for a block.
`observe` and `enforce` both verify only requests that are in scope for
the active `auth_httpsig_profile`; a signed request with no
Signature-Input label tagged for that profile gets no verdict, the same
as an unsigned request.
For in-scope requests, both modes expose the outcome through
`$httpsig_*`.

`observe` never rejects the request based on the outcome — that is a
design invariant, not a stopgap: unsigned or out-of-scope requests, and
a failed verification, are always treated as "no verdict" or "not
grounds to deny" (see [SECURITY.md](SECURITY.md#fail-open-by-design)).

`enforce` rejects a request whose signature is present, in scope, and
fails verification, with a status code selected by failure category
(see `auth_httpsig_status_parse_error` and `auth_httpsig_status_invalid`
below).
An unsigned or out-of-scope request still passes through under
`enforce` alone, and so does a `key_unavailable` outcome (a
key-directory fetch problem) — pair `enforce` with
`auth_httpsig_require` to also reject a request that never presented an
in-scope signature at all.

### auth_httpsig_profile

```text
Syntax:  auth_httpsig_profile name;
Default: auth_httpsig_profile web-bot-auth;
Context: http, server, location
```

Selects the profile table that governs which `Signature-Input` tag,
required parameters, required covered components, `alg` value, and
`expires` ceiling a request must satisfy.
`web-bot-auth` is the only profile currently defined and requires
`alg=ed25519` when the parameter is present; a mismatch on any of these
constraints is reported as `profile_mismatch`.

A signature whose `tag` does not match the active profile is treated as
out of scope and passed through unverified, not rejected.
This is what keeps this module from misclassifying draft-cavage-style
signatures used by other ecosystems (e.g. ActivityPub) as failures.

### auth_httpsig_scheme_var

```text
Syntax:  auth_httpsig_scheme_var $name;
Default: auth_httpsig_scheme_var $scheme;
Context: http, server, location
```

Names the variable consulted for the `@scheme` derived component (and, by
extension, `@target-uri`).
The argument must be `$`-prefixed; nginx rejects a bare name.

nginx refuses to redefine the core `$scheme` variable via `map`, so an
operator running this module behind a TLS-terminating load balancer that
forwards `X-Forwarded-Proto` points this at a `map`-defined variable
instead of trying to override `$scheme` itself.
See [EXAMPLES.md](EXAMPLES.md#behind-a-tls-terminating-load-balancer).

## Enforcement

`auth_httpsig_mode enforce` and `auth_httpsig_require` are independent
switches that combine additively: `enforce` rejects a signature that is
present but fails verification, `require` additionally rejects the
absence of an in-scope signature.
Either works without the other — `require on` with `mode observe`
rejects only a missing/out-of-scope signature while still fail-opening
a failed verification; `enforce` with `require` left at its default
(`off`) rejects only a present-and-failed signature while still passing
an unsigned request through.
A location with `require on` requires an effective (merged)
`auth_httpsig_mode` other than `off` — nginx refuses to start otherwise,
since silently ignoring `require` would let unsigned traffic through
while the operator believes it is being rejected.
See [EXAMPLES.md](EXAMPLES.md#enforcing-signatures) for worked
configurations.

### auth_httpsig_require

```text
Syntax:  auth_httpsig_require on | off;
Default: auth_httpsig_require off;
Context: http, server, location
```

Rejects a request with no in-scope `Signature-Input` label — unsigned,
or signed under a `tag` that doesn't match the active
`auth_httpsig_profile` — with the status from `auth_httpsig_status_missing`.
This is independent of whether verification of a present signature
succeeds: a request whose signature is present but fails verification
is governed by `auth_httpsig_mode enforce`, not by this directive.
A `key_unavailable` outcome (a key-directory fetch problem) is not
treated as "missing" — a signature was present, so `require` is
satisfied, and the request fails open exactly as it would without
`require` (see [SECURITY.md](SECURITY.md#fail-open-by-design)).

Because an out-of-scope signature is indistinguishable from an unsigned
request at this layer, `require on` rejects both the same way, and
leaves `$httpsig_verified` and `$httpsig_error` unset on the rejected
response — check the response status code, not `$httpsig_error`, to
recognize this case (see
[TROUBLESHOOTING.md](TROUBLESHOOTING.md#first-remember-this-module-mostly-fails-open)).

### auth_httpsig_status_parse_error

```text
Syntax:  auth_httpsig_status_parse_error code;
Default: auth_httpsig_status_parse_error 400;
Context: http, server, location
```

Status code `auth_httpsig_mode enforce` returns when
`Signature-Input`/`Signature`/`Signature-Agent` fails to parse as
Structured Fields (`$httpsig_error` = `parse_error`).
`code` must be between `400` and `599` (checked at configuration time).

### auth_httpsig_status_missing

```text
Syntax:  auth_httpsig_status_missing code;
Default: auth_httpsig_status_missing 403;
Context: http, server, location
```

Status code `auth_httpsig_require` returns when a request has no
in-scope signature.
`code` must be between `400` and `599`.

### auth_httpsig_status_replay

```text
Syntax:  auth_httpsig_status_replay code;
Default: auth_httpsig_status_replay 429;
Context: http, server, location
```

Status code `auth_httpsig_mode enforce` returns for a replayed nonce
(`$httpsig_error` = `nonce_replayed`), when `auth_httpsig_nonce_store` is
`shm` or `redis` — see [Replay prevention](#replay-prevention).
`code` must be between `400` and `599`.
An oversized or missing nonce (`$httpsig_error` = `nonce_too_long` /
`nonce_missing`) is not treated as a replay and uses
`auth_httpsig_status_invalid` instead (see
[SECURITY.md](SECURITY.md#replay)).

### auth_httpsig_status_invalid

```text
Syntax:  auth_httpsig_status_invalid code;
Default: auth_httpsig_status_invalid 403;
Context: http, server, location
```

Status code `auth_httpsig_mode enforce` returns when a signature is
present and in scope but fails verification for any reason other than a
parse error — `unknown_keyid`, `keyid_not_thumbprint`,
`signature_mismatch`, `expired`, or `profile_mismatch`.
`code` must be between `400` and `599`.
Under `auth_httpsig_mode enforce`, an internal evaluation error
(`$httpsig_error` = `internal`) always returns `500` regardless of this
or any other status directive.
With `mode observe`, the same error fails open regardless of
`auth_httpsig_require`, like every other internal condition described
in [SECURITY.md](SECURITY.md#fail-open-by-design).

### auth_httpsig_agent_legacy_type

```text
Syntax:  auth_httpsig_agent_legacy_type on | off;
Default: auth_httpsig_agent_legacy_type off;
Context: http, server, location
```

A `Signature-Agent` member carrying parameters is ignored by default, as
the protocol requires.
`on` accepts the older `type=directory` member (and only that parameter)
for crawlers that have not moved to plain URL members.

### auth_httpsig_accept_signature

```text
Syntax:  auth_httpsig_accept_signature on | off;
Default: auth_httpsig_accept_signature on;
Context: http, server, location
```

Sends `Accept-Signature` with a `403` this module returns, so a client
learns what to sign.
The value is
`sig1=("@authority" "signature-agent";key="sig1");created;expires;keyid;tag="web-bot-auth"`,
with `;nonce` added under `auth_httpsig_nonce_required on`.
Other status codes carry no `Accept-Signature`.
With `satisfy any`, the header can remain on a response another access
module allowed.

### `satisfy any` and status codes

With `satisfy any`, nginx OR-aggregates this module's rejection against
every other access-phase module in the block, but only `403` and `401`
participate in that aggregation — any other code would otherwise
finalize the request immediately and skip the other modules entirely.
To keep every rejection compatible with `satisfy any`, this module
clamps its own status code to `403` whenever `satisfy any` is active and
the code it would otherwise return is neither `403` nor `401`; this
clamp applies even when this module is the only access-phase directive
in the block, so an operator using `satisfy any` sees `403` where a
`satisfy all` (default) configuration would show `400`/`429`/a custom
override.
`$httpsig_error` always keeps its precise value regardless of the
clamp — only the HTTP response code is affected.
The fixed `500` for `$httpsig_error` = `internal` under `enforce` is
never clamped; that error finalizes the request immediately, bypassing
`satisfy any`.
A `401` from another access-phase module (e.g. `auth_basic`) always
wins over this module's (possibly clamped) `403` once both have run,
and the final response then carries that module's `WWW-Authenticate`
header — this module never sends `WWW-Authenticate`, even when a status
directive above is overridden to `401`.

## Key sources

A location with `auth_httpsig_mode` other than `off` must configure at
least one key source: `auth_httpsig_jwks_file`, or the dynamic key
directory (`auth_httpsig_agent_allow` + `auth_httpsig_key_directory_request`).
Configuring neither is a configuration-time error.

### auth_httpsig_jwks_file

```text
Syntax:  auth_httpsig_jwks_file path;
Default: -
Context: http, server, location
```

Loads a static JWKS document from `path` at startup (relative paths
resolve against the nginx prefix).
Keys are matched against a request's `keyid` Signature-Input parameter by
RFC 7638 JWK thumbprint, never by the JWKS `kid` field.
The file must not exceed the internal JWKS size ceiling (256 KiB); a
larger file is a configuration-time error, not a runtime fallback.

### auth_httpsig_agent_allow

```text
Syntax:  auth_httpsig_agent_allow host[:port][/prefix] ...;
         auth_httpsig_agent_allow off;
Default: -
Context: http, server, location
```

Enables the dynamic key directory: the module fetches the key directory
named by the `Signature-Agent` member only when a
request carries a `Signature-Input` label tagged for the active
`auth_httpsig_profile` *and* a `Signature-Agent` whose host and path are
allowed by this list (see [SECURITY.md](SECURITY.md) for why this list
exists at all — it is the SSRF gate for that fetch).
`Signature-Agent` alone never triggers a fetch — an unauthenticated
client could otherwise use it to amplify traffic toward an allow-listed
host.

Each argument is an authority (`host` or `host:port`; the host matches
exactly — no wildcards), optionally followed by a path prefix, or the
single keyword `off`.

| Entry | Paths fetched |
|---|---|
| `host[:port]` | the well-known path only |
| `host[:port]/prefix` | `/prefix` and everything below it (`/prefix/...`) |

A prefix may not contain control characters, spaces, `%`, `?`, `#`, `;`,
backslashes, or `.` / `..` segments.
A path outside every entry of its host is not fetched.

Each `Signature-Agent` member is a direct `https` URL of the JWK Set:

- An origin-only value (`https://host` or `https://host/`) is completed to
  `/.well-known/http-message-signatures-directory`.
- Any other path is fetched as sent, with the fragment dropped.
- A member carrying a query is never fetched.
- A path over 1024 bytes, or one with control characters, spaces,
  backslashes, `%2e` / `%2f`, or `.` / `..` segments, is not fetched.
- Members carrying parameters are ignored (see
  [auth_httpsig_agent_legacy_type](#auth_httpsig_agent_legacy_type)).

A member that is not fetched ends in `agent_not_allowed`.
A static JWKS, when configured, is still used through the normal
static-key path.

Repeated invocations in the same block accumulate (like `allow`/`deny`).
`off` is special: it explicitly discards whatever the parent block would
otherwise have inherited, and cannot be combined with hostnames, either in
the same invocation or across invocations in the same block — a host list
containing `off` would be ambiguous about whether those hosts are allowed.
This is the one directive that does **not** simply inherit silently: a
block that declares `auth_httpsig_agent_allow` (including `off`) always
overrides the parent's value instead of adding to it.

Setting this to a non-empty list requires both
`auth_httpsig_key_directory_request` and `auth_httpsig_key_cache_zone` to
be configured somewhere the block can see.
Otherwise nginx refuses to start.

### auth_httpsig_key_directory_request

```text
Syntax:  auth_httpsig_key_directory_request uri;
Default: -
Context: http, server, location
```

Names the internal location nginx issues the key-directory fetch
subrequest against.
The argument is a path starting with `/`, containing no `$` variables.

Variables are rejected deliberately: this URI is consumed at request time,
so allowing a variable here would be the one path by which
client-controlled input could reach the fetch subrequest's target
location.
The target is instead threaded through separately, via
`$httpsig_directory_host` and `$httpsig_directory_path` — see
[EXAMPLES.md](EXAMPLES.md#dynamic-key-directory) for the internal location
this points at.

This internal location must set `proxy_pass_request_headers off;` in
addition to `proxy_set_header Host`.
nginx subrequests share the parent request's `headers_in`, so without
this, the client's `Cookie` / `Authorization` and similar headers are
forwarded as-is to the allow-listed agent's fetch target host (see
[SECURITY.md](SECURITY.md) for detail).

### auth_httpsig_key_directory_max_size

```text
Syntax:  auth_httpsig_key_directory_max_size size;
Default: auth_httpsig_key_directory_max_size 64k;
Context: http, server, location
```

Caps the size of a fetched key-directory response, up to a hard ceiling of
`256k` — a larger value is a configuration-time error.
Responses over this limit are rejected (`$httpsig_error` =
`directory_too_large`) and the request fails open (no verdict).

This is enforced by the module itself, *after* the response is received.
The internal fetch location's `subrequest_output_buffer_size` must
independently be set to at least this value, or nginx's own subrequest
buffer limit (default `ngx_pagesize`, usually 4096 bytes) rejects a larger
response before the module ever sees it — this can suppress
`directory_too_large` for a response that only exceeds nginx's smaller
limit.
The module logs a warning once a key-directory fetch completes if it
detects this is not the case, but cannot enforce it, since
`subrequest_output_buffer_size` belongs to nginx core.

### auth_httpsig_key_cache_zone

```text
Syntax:  auth_httpsig_key_cache_zone name:size;
Default: -
Context: http
```

Declares the shared-memory zone that caches fetched key-directory
documents across workers, keyed by host.
Required if any location in the configuration enables the dynamic key
directory.
The argument is a shared-memory zone name and size, minimum 8 pages (same
syntax and floor as `limit_req_zone`'s `zone=` parameter).

This directive may be declared at most once per nginx instance — the
cache is process-global, not per-location, so every protected location
referencing the same directory host shares one cache entry (see the
multi-location caveats in [SECURITY.md](SECURITY.md)).

### auth_httpsig_key_cache_min_ttl / auth_httpsig_key_cache_max_ttl

```text
Syntax:  auth_httpsig_key_cache_min_ttl time;
Default: auth_httpsig_key_cache_min_ttl 5m;
Context: http, server, location
```

```text
Syntax:  auth_httpsig_key_cache_max_ttl time;
Default: auth_httpsig_key_cache_max_ttl 1h;
Context: http, server, location
```

Clamps the TTL a fetched key directory is cached for.
The TTL is derived from the response's `Cache-Control` header —
`s-maxage` takes priority over `max-age` when both are present — minus
its `Age` header, then clamped into `[min_ttl, max_ttl]`.
`no-store`, `no-cache`, and `private` do not disable caching: they yield
the same pre-clamp value as an absent or unparseable max-age/s-maxage, so
the entry is still cached for at least `min_ttl`.
`min_ttl` must not be `0`; `max_ttl` must not be less than `min_ttl` (both
checked at configuration time).

This TTL governs only how long the *key set* is reused.
It is deliberately independent of a signature's own `expires` parameter,
which is still checked on every request regardless of cache state —
conflating the two would mean a cached key set could keep verifying
signatures a rotated key should no longer accept.

### auth_httpsig_key_rotation_retry_ttl

```text
Syntax:  auth_httpsig_key_rotation_retry_ttl time;
Default: auth_httpsig_key_rotation_retry_ttl 5m;
Context: http, server, location
```

Rate limit, per key-directory host, on a forced refetch triggered when
a cached key directory doesn't cover an incoming request's `keyid` —
and no static `auth_httpsig_jwks_file` entry covers it either.
A signer that just rotated its key looks identical, from a single
request, to an unknown or malicious `keyid`; this forced refetch lets a
legitimately-rotated key start verifying again without waiting for the
normal cache TTL to expire, while the per-host limit keeps a stream of
bogus `keyid`s from forcing a fetch on every single request.
Only one such rescue fetch happens per host within this TTL; a second
unmatched `keyid` for the same host inside the window is not rescued.
If a stale-but-parseable JWKS is still cached, this resolves to
`unknown_keyid`, which `auth_httpsig_mode enforce` rejects as a failed
verification (see [SECURITY.md](SECURITY.md#fail-open-by-design)); only
when no usable JWKS is available at all does it fall back to the
`key_unavailable` fail-open path.
This is independent of `auth_httpsig_key_cache_min_ttl` /
`auth_httpsig_key_cache_max_ttl`, which govern how long a *successfully
fetched* key set is trusted, not how often a forced refetch may be
attempted.
Must not be `0` (checked at configuration time) — `0` would let a
stream of unknown `keyid`s force an unlimited rate of refetches against
the target host.

## Time-window validation

### auth_httpsig_agent_path_max_entries

```text
Syntax:  auth_httpsig_agent_path_max_entries number;
Default: auth_httpsig_agent_path_max_entries 64;
Context: http, server, location
```

Caps how many key-cache entries a `Signature-Agent` URL with a path other than the well-known one (allowed by an `auth_httpsig_agent_allow` `host/prefix` entry) may occupy in the key cache zone.
The URL is chosen by the client before any signature is verified, so without a cap a stream of distinct paths would fill the zone and push legitimate agents into the `key_unavailable` fail-open path.
At the cap, an expired entry (one not currently being fetched) is reclaimed to make room; if none is expired, a not-yet-cached path is not fetched and resolves to `key_unavailable`.
Already cached paths keep working, and well-known-path entries are not counted.
Must be at least `1`.
Pair a wide prefix with `limit_req`, since each admitted path still costs one outbound fetch.

### auth_httpsig_expires_max

```text
Syntax:  auth_httpsig_expires_max time;
Default: -
Context: http, server, location
```

Caps the allowed lifetime of a signature: `expires` must not precede
`created`, and `expires - created` must not exceed this value, or the
signature is rejected (`$httpsig_error` = `expired`).
Defaults to the active profile's value (`86400s` / 24h for
`web-bot-auth`).

An explicit value overrides the active profile's default ceiling in
either direction: tightening it below the default is a valid way to
require freshly-signed requests, but raising it — e.g. to `7d` — is
equally possible and extends how long a captured signature stays
replayable past `web-bot-auth`'s 24h default when no nonce store is
configured (`auth_httpsig_nonce_store off`, the default).
With a nonce store enabled, this ceiling instead bounds how long the
store must remember each nonce (see
[Replay prevention](#replay-prevention)).

### auth_httpsig_max_skew

```text
Syntax:  auth_httpsig_max_skew time;
Default: -
Context: http, server, location
```

Allowed clock skew when checking `created` (not in the future by more
than this) and `expires` (not in the past by more than this).
Defaults to the active profile's value (`60s` for `web-bot-auth`).

This is tolerance for clock drift between the signer and this server, not
a replay-prevention window by itself: without a nonce store
(`auth_httpsig_nonce_store off`, the default), a signature can be
replayed verbatim until it expires.
See [Replay prevention](#replay-prevention) for the nonce-based store
that closes this gap when enabled.

## Replay prevention

A location with `auth_httpsig_nonce_store` set to `shm` or `redis` checks
each verified signature's `nonce` Signature-Input parameter against a
store, and rejects a repeat within the signature's own validity window.
`nonce` is optional in the `web-bot-auth` profile: a signature that omits
it is not replay-checked at all, unless `auth_httpsig_nonce_required` is
on (see [SECURITY.md](SECURITY.md#replay) for what this means for
operators).

### auth_httpsig_nonce_store

```text
Syntax:  auth_httpsig_nonce_store off | shm | redis;
Default: auth_httpsig_nonce_store off;
Context: http, server, location
```

Selects the replay-prevention store backend for this block.
`off` (the default) performs no replay checking at all.
`shm` and `redis` both check-and-record a per-signature key (see below)
before a signature is otherwise treated as valid.

Every block across the whole configuration that sets this to something
other than `off` must agree on the same backend — mixing `shm` in one
location with `redis` in another on the same nginx instance is a
configuration-time error, since the store is a single global resource,
not a per-location one.
`shm` additionally requires `auth_httpsig_nonce_store_zone`; `redis`
requires both `auth_httpsig_nonce_store_redis` and a binary built with
Redis support (see [INSTALL.md](INSTALL.md#build)).
nginx refuses to start otherwise.
There is no automatic fallback between backends.

### auth_httpsig_nonce_store_failure

```text
Syntax:  auth_httpsig_nonce_store_failure open | closed;
Default: auth_httpsig_nonce_store_failure open;
Context: http, server, location
```

Decides what happens when the nonce store cannot be consulted
(Redis unreachable, or the `shm` zone full).
`open` lets the request proceed with its already-successful signature
verdict (`$httpsig_verified` = `1`); `$httpsig_error` is
`nonce_store_unavailable`.
`closed` treats the request as unverified (`$httpsig_verified` = `0`,
`$httpsig_error` = `nonce_store_unavailable`) and, under
`auth_httpsig_mode enforce`, rejects it with 503.
The status is fixed and not configurable, since a store outage is not
the signer's fault.
Under `satisfy any`, a 503 is clamped to 403 like any other status
outside 401/403.

### auth_httpsig_nonce_required

```text
Syntax:  auth_httpsig_nonce_required on | off;
Default: auth_httpsig_nonce_required off;
Context: http, server, location
```

With this on, a signature that verifies but carries no `nonce` is
rejected as a failed verification (`$httpsig_error` = `nonce_missing`,
denied via `auth_httpsig_status_invalid`), instead of skipping the replay
check.
This closes the gap where a signer could opt out of replay prevention by
omitting `nonce`.
It only has an effect together with `auth_httpsig_nonce_store`: setting it
`on` in a block whose `auth_httpsig_nonce_store` is `off` is a
configuration-time error.
Like every other verification failure, the rejection applies only under
`auth_httpsig_mode enforce`.

### auth_httpsig_nonce_store_redis

```text
Syntax:  auth_httpsig_nonce_store_redis [hostname=name] [port=number]
                                        [database=number]
                                        [connect_timeout=time]
                                        [command_timeout=time]
                                        [backoff_max=time];
Default: -
Context: http
```

Configures the single Redis connection used when `auth_httpsig_nonce_store`
selects `redis` anywhere in the configuration.
May be declared at most once per nginx instance.
`hostname` defaults to `127.0.0.1`, `port` to `6379`, `database` to `0`,
`connect_timeout` / `command_timeout` to `3s` each, and `backoff_max` to
`30s` (`0` is not allowed).

The connection is synchronous: connecting and each nonce check block the
worker for up to `connect_timeout` / `command_timeout`, so keep both small.
A `hostname` is resolved to an IP address once, while the configuration is
loaded (an unresolvable name is a configuration error), so no DNS lookup
blocks a worker at request time.
If the address behind a name changes, reload nginx.
After a failed connect or command the connection is dropped and further
signed requests skip Redis (treated as the store being unavailable) for a
backoff window: 1 second after the first failure, doubling on each
consecutive failure up to `backoff_max`, reset by the first successful
reply.
A single request can block for at most `connect_timeout` +
`command_timeout`, or twice that when an I/O error forces a reconnect and
a retry within the same request; with Redis down, a worker blocks roughly
once per backoff window rather than once per request.
Neither `AUTH` nor TLS is supported: use an instance without `requirepass`
(a `NOAUTH` reply is treated as the store being unavailable and fails
open) that is reachable only over a trusted network, and give nonces a
dedicated `database` or instance with `maxmemory-policy noeviction`.

This directive is parsed and stored regardless of how the module was
built; choosing `auth_httpsig_nonce_store redis` on a binary built
without Redis support (see [INSTALL.md](INSTALL.md#build)) is what
actually fails config-time validation.

### auth_httpsig_nonce_store_zone

```text
Syntax:  auth_httpsig_nonce_store_zone name:size;
Default: -
Context: http
```

Declares the shared-memory zone the `shm` backend stores nonces in,
minimum 8 pages (same syntax and floor as `auth_httpsig_key_cache_zone` /
`limit_req_zone`'s `zone=`).
May be declared at most once per nginx instance.
Kept separate from `auth_httpsig_key_cache_zone` even though both use the
same rbtree-plus-slab storage, since the two caches have opposite hit
semantics: a key-directory cache hit means reuse, while a nonce-store hit
means reject as a replay.

Expired entries are reclaimed in expiry order: each new entry frees up
to two expired ones, earliest-expiring first, so the zone recovers on its
own once its entries expire.
A live entry is never evicted.
If the zone is full of live entries, a new entry fails to allocate and the
request fails open (`$httpsig_error` = `nonce_store_unavailable`), or is
rejected with 503 under `auth_httpsig_nonce_store_failure closed`.
An entry with a long `expires` does not delay reclaim of shorter-lived
entries stored after it.
Size this zone for the nonces stored over the maximum signature lifetime
plus `max_skew`, not only for those currently unexpired.
This is the operator's primary control point; see
[SECURITY.md](SECURITY.md#replay) for guidance.

### Nonce key, TTL, and size limit

The store key joins the normalized URL of the `Signature-Agent` member
(`$httpsig_agent_url`), `keyid`, and `nonce` — the URL is included so two
signers sharing a non-thumbprint `keyid` fallback label cannot collide
with each other's nonces.
The store entry's TTL is `expires + auth_httpsig_max_skew - now`: exactly
as long as the signature itself remains inside its own time window, no
longer.

A `nonce` longer than 256 bytes is rejected outright (`$httpsig_error` =
`nonce_too_long`, denied via `auth_httpsig_status_invalid`) rather than
truncated or stored unbounded.
This is not a fail-open condition: silently accepting an oversized nonce
without storing it would let a signer bypass replay detection entirely.

## Key trust

### auth_httpsig_keyid_fallback_allow

```text
Syntax:  auth_httpsig_keyid_fallback_allow on | off;
Default: auth_httpsig_keyid_fallback_allow off;
Context: http, server, location
```

Opt-in fallback for a `keyid` that is not an RFC 7638 thumbprint but does
match a JWKS entry's `kid` field.
With this off (the default), such a signature is reported as
`$httpsig_error` = `keyid_not_thumbprint` and never verified.
With this on, the module additionally attempts verification keyed by the
raw `kid`.

This applies only to keys resolved through the dynamic key directory
(`auth_httpsig_agent_allow`); it never applies to `auth_httpsig_jwks_file`.
See [SECURITY.md](SECURITY.md#keyid-trust-model) for what this trades
away.

## `$httpsig_*` variables

All variables are read-only and `NGX_HTTP_VAR_NOCACHEABLE` (re-evaluated on
every access within a request, not cached after the first read).
The verdict variables (`$httpsig_verified`, `$httpsig_keyid`,
`$httpsig_agent`, `$httpsig_error`) are "unset" (`not_found`), not empty
string, when there is no verdict to report — check with an existence
test, not string comparison against `""`.
`if ($httpsig_verified) { ... }` is a success check, not an existence
test: it is false both for a reached failure verdict (`0`) and for no
verdict at all (unset).
Use `$httpsig_error` or an explicit comparison against
`$httpsig_verified` when a policy must distinguish failure from no
verdict.
The directory variables (`$httpsig_directory_host`,
`$httpsig_directory_hostname`) are fetch-location values, not verdicts;
they are populated during a dynamic key-directory lookup and intended
only for internal fetch configuration — never pass them to a
client-facing response.

| Variable | Set when | Value |
|---|---|---|
| `$httpsig_verified` | a verdict was reached | `1` (success) or `0` (failure); unset for unsigned or out-of-scope requests, for a key-resolution failure (`key_unavailable`, including dynamic-directory fetch failures), and for an internal evaluation error |
| `$httpsig_keyid` | verification succeeded | the verified `keyid`; normally an RFC 7638 thumbprint, but it may be a raw JWKS `kid` when `auth_httpsig_keyid_fallback_allow` is on |
| `$httpsig_agent` | verification succeeded and the directory is the well-known one | the host extracted from `Signature-Agent`; unset for a directory at any other path, because such a URL does not name the domain |
| `$httpsig_agent_url` | verification succeeded and the `Signature-Agent` member names a directory URL | the normalized URL of that member (RFC 3986 syntax- and scheme-based normalization, query and fragment dropped); the directory URL the signer claims, and the key of the cache and the nonce store; it does not prove that the directory was fetched or allow-listed, or that the verifying key belongs to that directory, for example when keys come from a static JWKS |
| `$httpsig_error` | a verdict of failure, or a fail-open decline, was reached | one of the tokens below |
| `$httpsig_directory_host` | a dynamic key-directory lookup was triggered | the authority (host[:port]) to fetch from — pass to `Host` / `proxy_pass`, never to a client-facing response |
| `$httpsig_directory_path` | a dynamic key-directory lookup was triggered | the request path to fetch (`/path`); the well-known path when the member is origin-only — pass to `proxy_pass` right after `$httpsig_directory_host` |
| `$httpsig_directory_hostname` | a dynamic key-directory lookup was triggered | `$httpsig_directory_host` with any `:port` suffix stripped (IPv6 brackets kept) — pass to `proxy_ssl_name` (SNI) only |

`$httpsig_directory_host`, `$httpsig_directory_path` and `$httpsig_directory_hostname` exist
specifically to keep client-influenced input (the `Signature-Agent` host)
out of the `location` block's own configuration text, while still letting
that host reach `Host` / `proxy_pass` / `proxy_ssl_name` inside the
dedicated internal fetch location.
See [EXAMPLES.md](EXAMPLES.md#dynamic-key-directory).

A replayed, oversized, or missing nonce (`$httpsig_error` =
`nonce_replayed` / `nonce_too_long` / `nonce_missing`) leaves `$httpsig_keyid` and `$httpsig_agent` unset even
though the signature's cryptographic verification itself already
succeeded — the nonce-store check runs only after that, but its own
failure is exposed the same as any other failed verification, not as
success (see [Replay prevention](#replay-prevention)).

### `$httpsig_error` values

| Value | Meaning |
|---|---|
| `internal` | An internal error occurred while evaluating the request (never a client-caused rejection) |
| `parse_error` | `Signature-Input` / `Signature` / `Signature-Agent` failed to parse as Structured Fields |
| `unknown_keyid` | `keyid` does not match any known key's thumbprint or `kid` |
| `keyid_not_thumbprint` | `keyid` matches a `kid` but not a thumbprint (see `auth_httpsig_keyid_fallback_allow`) |
| `signature_mismatch` | Cryptographic verification failed against the resolved key |
| `expired` | The signature is outside the `created`/`expires` time window |
| `profile_mismatch` | Required parameters or covered components for the active profile are missing, or the supplied `alg` does not match the active profile |
| `nonce_replayed` | The verified signature's `nonce` was already recorded as used within its validity window (denies only under `auth_httpsig_mode enforce`; see `auth_httpsig_status_replay`) |
| `nonce_too_long` | The signature's `nonce` exceeded the fixed 256-byte limit (rejected outright, not fail-open; see `auth_httpsig_status_invalid`) |
| `nonce_missing` | The signature carries no `nonce` while `auth_httpsig_nonce_required` is on (see `auth_httpsig_status_invalid`) |
| `key_unavailable` | The key directory fetch did not yield usable keys (fail-open; see below) |
| `agent_not_allowed` | `Signature-Agent` resolves to a host not on `auth_httpsig_agent_allow` |
| `directory_busy` | Another worker is already fetching this host's key directory |
| `directory_unavailable` | The shared cache zone had no room to track this host, or the last fetch for it failed too recently to retry |
| `directory_not_https` | The fetch target did not resolve to an HTTPS upstream |
| `directory_redirect` | The key-directory response was a redirect (not followed) |
| `directory_status` | The key-directory response status was not 200 |
| `directory_media_type` | The key-directory response media type did not match |
| `directory_too_large` | The key-directory response exceeded `auth_httpsig_key_directory_max_size` |
| `directory_empty` | The key-directory response body was empty |
| `directory_invalid` | The key-directory response body did not parse as a JWKS |
| `directory_failed` | The fetch subrequest itself failed (connect/timeout/DNS) or another internal error prevented the fetch |
| `nonce_store_unavailable` | The configured nonce store could not be consulted (Redis unreachable, or the `shm` zone had no room); fail-open, but differently from the rest of this group — see below |

Every `directory_*` value and `key_unavailable` are fail-open outcomes: the
request proceeds with no verdict, exactly as if it were unsigned.
This holds regardless of `auth_httpsig_mode` or `auth_httpsig_require` —
neither enforce nor require turns a `key_unavailable` or `directory_*`
outcome into a rejection (see `auth_httpsig_require` above).
`nonce_store_unavailable` is also fail-open, but the signature was already
verified before the nonce check ran, so the request proceeds with that
successful verdict intact (`$httpsig_verified` = `1`) rather than with no
verdict at all — see [Replay prevention](#replay-prevention).
With `auth_httpsig_nonce_store_failure closed` it is instead a rejection:
`$httpsig_verified` = `0`, and 503 under `auth_httpsig_mode enforce`.
They exist purely for operational diagnosis (see
[TROUBLESHOOTING.md](TROUBLESHOOTING.md)), not to signal a rejection.
