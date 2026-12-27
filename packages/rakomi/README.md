# rakomi

Python client for [Rakomi](https://rakomi.com): sign users in with the authorization code flow and PKCE, exchange and
refresh tokens, revoke them, build the logout URL, and verify access tokens in your API. Python 3.10 or later; the
only dependency is [`cryptography`](https://pypi.org/project/cryptography/).

```sh
pip install rakomi
```

## Configure a client

```python
import os

from rakomi import Client

client = Client(
    os.environ["RAKOMI_ISSUER"],  # e.g. https://api.rakomi.com/t/tn_…
    client_id=os.environ["RAKOMI_CLIENT_ID"],
    client_secret=os.environ["RAKOMI_CLIENT_SECRET"],  # leave out for a public client
)
```

Build one client per issuer and OAuth client and share it: it is safe to use from many threads. Its calls block; from
asyncio, run them with `asyncio.to_thread`.

The issuer is the one of the environment whose tokens you accept, exactly as its tokens carry it
in `iss`. There is no default: `https://api.rakomi.com` on its own is the issuer of the Rakomi
platform, not of your tenant, and its keys never verify your tokens.

| Option | Default | |
|---|---|---|
| `issuer` | none, required | An `https` URL without user information, query or fragment; plain `http` only for `localhost`, `127.0.0.1` or `[::1]`. Compared character for character, never normalised. |
| `client_id` | none | Needed by every operation except `discover` and `verify_access_token`. |
| `client_secret` | none | A confidential client. Without it the client is public and sends `client_id` in the body. |
| `client_auth_method` | `"client_secret_basic"` | Or `"client_secret_post"`. Both need a secret. |
| `timeout` | `10.0` | Seconds one token or revocation request, one discovery or one later read of the keys may take in all. A refresh request takes at most 6 seconds. |
| `http` | built-in | Your own transport, see below. |
| `clock` | `time.time` | A callable returning the current time in seconds. |
| `clock_tolerance` | `30` | Seconds of clock skew accepted on `exp`, `nbf` and `iat`, kept within 0 to 120. |

A missing or invalid option raises `ConfigurationError`, before any request.

## Sign a user in

```python
# 1. Sign-in: redirect the browser, keep the three values on the server side.
request = client.build_authorization_request("https://app.example.com/callback")
session["rakomi"] = {"state": request.state, "nonce": request.nonce, "code_verifier": request.code_verifier}
# redirect to request.url

# 2. Callback: check it, then exchange the code. query_string is the query of the callback URL.
stored = session.pop("rakomi")
code = client.validate_callback(query_string, expected_state=stored["state"])
tokens = client.exchange_code(
    code,
    code_verifier=stored["code_verifier"],
    redirect_uri="https://app.example.com/callback",
    nonce=stored["nonce"],
)
tokens.id_token_claims["sub"]  # the user
```

`build_authorization_request(redirect_uri, *, scope="openid profile email", extra=None)` returns `url`, `state`,
`nonce` and `code_verifier`. The verifier, state and nonce are 32 random bytes each from `secrets`; the challenge is
always S256. `extra` may set `prompt`, `login_hint`, `resource`, `ui_locales`, `max_age` and `acr_values`, nothing
else. `redirect_uri` must have a shape a Rakomi client can register: `https`; `http` only on `127.0.0.1`, `[::1]` or
`localhost`; or a reverse-DNS private-use scheme such as `com.example.app:/callback`; never a fragment or a `*`.

`validate_callback(query, *, expected_state)` takes the callback's parameters (a mapping or the query string) and
returns the code. It compares `state` in constant time, then `iss`: when the issuer advertises RFC 9207
(`authorization_response_iss_parameter_supported`), a callback without `iss` is refused; an `iss` that is present is
always compared (`oauth/issuer_mismatch`). A `code`, `state` or `iss` repeated in the query string is refused
(`oauth/invalid_request`; RFC 6749 section 3.1). An `error` parameter raises `OAuthError` with the code `oauth/<error>`,
for example `oauth/access_denied`.

`exchange_code` verifies the ID token of the answer: its signature with the issuer's keys, `iss`, `aud` (your
`client_id`; a list must contain it and `azp` must be it), `exp`, `iat` and the `nonce` you stored.

## Refresh tokens

```python
tokens = client.refresh_token(stored_refresh_token)
save(tokens.refresh_token)  # first
use(tokens.access_token)  # then
```

Rakomi rotates the refresh token on every use. **Store the new refresh token before you use the new access
token**; the old one is spent. An answer without a new refresh token is an error (`oauth/invalid_token_response`).

- Concurrent `refresh_token` calls with the same token on one client send one request and all get its result, also when
  their scopes differ: the first one's scope is asked for.
- When the answer is lost (no response, or a 5xx other than 503 and 521 to 523, arriving within 8 seconds), the
  request is sent once more at once; the server hands a rotation whose answer was lost to an identical retry. If
  that retry does not settle it, the call raises `RefreshOutcomeUnknownError` (`auth/refresh_outcome_unknown`): end
  the session and sign the user in again. Never present that refresh token again.
- A 503, 521 to 523, 429 or 408 raises `oauth/temporarily_unavailable` with `retry_after_seconds` (from
  `Retry-After`, at most 120). The token was not used; try again later.
- `oauth/network_error` means the request was never sent (the issuer's name was not found, or no connection could be
  made): the refresh token is still good. Keep the session and try again later. The same holds for a
  `DiscoveryError`: the token endpoint was not known, so nothing was sent.
- `oauth/invalid_token_response` or a `TokenError` means the answer could not be used: the old refresh token is spent and
  the new one was given up. Sign the user in again.
- `oauth/invalid_grant` means the refresh token is no longer valid: sign the user in again.

### Interrupted calls

An exception raised into the calling thread (a signal handler, for example the soft time limit of a task queue) ends
`exchange_code` or `refresh_token` at once, and nothing is retried. A request that has begun to leave is answered in the
background, within the same time limit, and the tokens it brings are revoked. When another thread waits for the same
refresh, that thread gets them instead.

After an interrupted `refresh_token` the outcome is unknown, because the server may have used the refresh token up: never
present it again; the user may have to sign in again. At most 10 such requests run at a time in a process; one more is
stopped. A process that ends does not wait for them, and a process forked meanwhile starts without them; tokens whose
request was cut off stay valid until they expire. In a forked process, a refresh its parent has sent raises
`RefreshOutcomeUnknownError`.

Prefer a signal handler that sets a flag, which your code checks between calls, over one that raises. Python can raise
the exception between any two steps of a call, and the client does not cover every such moment:

- The tokens of an interrupted call are, rarely, not revoked: they stay valid until they expire.
- An exception at one exact moment of `refresh_token` can leave a lock of the client taken. Every later
  `refresh_token` of that client then waits without a limit; a new `Client` is not affected.
- The call can end with another exception than the handler's, for example a `RuntimeError` of Python's own locks. Treat
  it like an interrupted call.

Where a handler you do not control raises, make the call in another thread: Python runs signal handlers in the main
thread only, so the call itself is never interrupted. Let that thread store the new tokens itself, before it returns:
an exception raised in the thread that waits for the result drops the result, new refresh token included. After such an
exception never present the old refresh token again; read what the other thread stored.

Cancelling an asyncio task that awaits `asyncio.to_thread(client.refresh_token, …)` does not interrupt the thread: the
call goes on and its result is dropped, new refresh token included. Await it through `asyncio.shield` and store the
result when it arrives.

## Revoke and sign out

```python
client.revoke_token(tokens.refresh_token)  # RFC 7009; succeeds for an unknown token too
logout = client.build_end_session_url(
    id_token_hint=tokens.id_token, post_logout_redirect_uri="https://app.example.com/bye"
)
session["logout_state"] = logout.state
# redirect to logout.url
```

`build_end_session_url` does not request the logout URL. It returns the issuer's `end_session_endpoint` with
`client_id`, `id_token_hint`, `post_logout_redirect_uri` and `ui_locales` when given, and a new `state`, which you
compare with the one returned to `post_logout_redirect_uri`. An issuer without a revocation or end-session endpoint
raises `config/unsupported_operation`.

### Dropped answers

When a token answer cannot be used (no access token, an unknown `token_type`, an `expires_in` that is not an
integer, a refresh without a new refresh token, or an ID token that fails verification), the client revokes the
tokens that answer carried before it raises (RFC 7009), so the session it started does not outlive the error: its
refresh token, then, on a code exchange, its access token. A failed revocation is logged as a warning of the
`rakomi` logger, without the token, and does not change the error.

## Verify access tokens in your API

```python
verified = client.verify_access_token(bearer_token, audience="https://api.example.com")
verified.user_id  # the user; None for a machine-to-machine token
verified.client_id  # the client the token was issued to
verified.is_m2m  # True for a machine-to-machine token
verified.is_anonymous  # True for a guest
verified.claims["tenant_id"]
```

- `audience`: the resource your API is known as; `aud` must be exactly that string.
- Without `audience`, `aud` must be the Rakomi platform audience and `required_tenant_id` is mandatory.
- `required_client_id` also pins the client the token was issued to.

The client is the `client_id` claim (RFC 9068 section 2.2), else `azp` (OpenID Connect Core section 2). A claim that
is there must be a non-empty string (`token/missing_claims`), and two different ones are refused
(`token/client_id_conflict`). A machine-to-machine token must name its client.

Verification accepts only RS256, PS256 and ES256 (never `none` or `HS*`). The key is chosen by `kid` from the
issuer's own key set only (`jku`, `x5u`, `jwk` and `x5c` in the header are ignored), and the algorithm is the key's:
a header naming another one is refused, and so is a header with `crit`. An RSA key needs at least 2048 bits and an
odd exponent of at least 65537. It checks `typ` (`at+jwt`), `iss` exactly,
`aud`, `exp`, `nbf`, `iat` (at most 3660 seconds old), the required claims (`sub`, `tenant_id`, `jti`, plus `sid` and
`email` for a user token; a guest token, `is_anonymous` true, has no `email`), `rkm_env`, and the issuer's
`revocation_epoch`. Tokens bound to a DPoP key (`cnf.jkt`) are refused by this method.

## Caching, and an issuer that does not answer

- The discovery document is kept for 5 minutes. Sign-in, refresh, revocation and logout need it: when it is older and
  cannot be read again, they fail.
- The key set is read again every 5 minutes, by one thread while the others use the keys kept, and at most once per
  30 seconds for an unknown `kid` (`jwks/no_matching_key`, or `jwks/fetch_failed` while the last read is a failed
  one). While the issuer does not answer, `verify_access_token` goes on with the keys kept
  until their `max-age` has passed (at most 1 hour), with a warning of the `rakomi` logger; then it fails. In that
  time a new `revocation_epoch` cannot arrive, so tokens it revokes are still accepted until then.
- When a document that is needed cannot be read, every thread that waited for it gets that one failure, and so does
  every call in the next 5 seconds; then the issuer is asked again.

## Errors

Every failure is a `RakomiError` with a stable `code`, which is what your code compares:

| Class | Codes |
|---|---|
| `ConfigurationError` | `config/missing_issuer`, `config/invalid_issuer`, `config/missing_client_id`, `config/invalid_option`, `config/missing_pin`, `config/missing_nonce`, `config/unsupported_operation` |
| `DiscoveryError` | `discovery/failed`, `discovery/issuer_mismatch`, `discovery/timeout`, `discovery/too_large`, `discovery/invalid_document` |
| `StateMismatchError` | `state/mismatch` |
| `OAuthError` | `oauth/<error>` as the server sent it (an unknown one as `oauth/server_error`), `oauth/issuer_mismatch`, `oauth/invalid_token_response`, `oauth/network_error`, `oauth/temporarily_unavailable` |
| `RefreshOutcomeUnknownError` | `auth/refresh_outcome_unknown` |
| `TokenError` | `token/malformed`, `token/invalid_algorithm`, `token/invalid_signature`, `token/invalid_issuer`, `token/invalid_audience`, `token/invalid_type`, `token/expired`, `token/not_yet_valid`, `token/missing_claims`, `token/revoked`, `token/tenant_mismatch`, `token/client_mismatch`, `token/client_id_conflict`, `token/invalid_nonce`, `token/invalid_dpop_proof`, `jwks/fetch_failed`, `jwks/no_matching_key`, `auth/environment_mismatch` |

When the server answered, the error also has `status`, `error`, `error_description`, `request_id` and
`retry_after_seconds`. Messages never contain the client secret, a code, a PKCE verifier or a token.

## A private certificate authority

The built-in transport verifies certificates with the default roots of the OpenSSL that Python uses. When your issuer
is behind a private authority, such as a company's own, set the environment variable `SSL_CERT_FILE` to a PEM file. It
replaces the default file for the whole process, it does not add to it: put your authority and the public ones you need
into that one file.

## Your own transport

`Client(..., http=transport)` replaces the built-in transport. `transport(method, url, headers, body)` gets `"GET"`
or `"POST"`, a URL, a mapping of headers and a string body (or `None`), and returns a `rakomi.Response` (`status`,
`headers`, `body`) whatever the status, or raises when no answer arrives: `rakomi.RequestNotSent` when the request
was certainly not sent (a refresh is then `oauth/network_error` and its token is still good), any other exception when
it may have been. It must verify TLS certificates, must not
follow redirects (a followed one would send the code, the verifier or a token to another host) and must not send a
request again on its own. The built-in transport allows 5 seconds to connect to the token and revocation endpoints,
and reads at most 1 MiB.

## Discovery

```python
from rakomi import discover

result = discover("https://api.rakomi.com/t/tn_…", timeout=5.0)
print(result.issuer, result.token_endpoint)
print(result.jwks["keys"])
```

`discover`, and `client.discover()`, return the issuer's metadata and the JSON Web Key Set at its `jwks_uri` as a
`Discovery` (`metadata`, `jwks`). `discovery_urls(issuer)` lists the two metadata URLs in the order they are tried.

### What `discover` checks

- The issuer is an `https` URL without user information, query or fragment. Plain `http` is
  accepted only for `localhost`, `127.0.0.1` and `[::1]`, for local development.
- It reads the issuer's OAuth 2.0 Authorization Server Metadata (RFC 8414,
  `https://host/.well-known/oauth-authorization-server/t/tn_…` for the issuer `https://host/t/tn_…`)
  and, when that cannot be fetched or read, its OpenID Connect discovery document
  (`https://host/t/tn_…/.well-known/openid-configuration`). A document cannot be read when the
  request fails, answers with a status other than 200 or a redirect, or returns more than 1 MiB,
  invalid JSON or a JSON value that is not an object.
- A document that is read must pass every check below, or discovery stops; the next URL is not
  tried.
- The metadata names exactly the issuer you passed (`"https://api.rakomi.com/t/tn_…"` and
  `"https://api.rakomi.com/t/tn_…/"` are different issuers).
- The metadata carries `issuer`, `authorization_endpoint`, `token_endpoint`, `jwks_uri` and
  `response_types_supported`; an OpenID Connect document also `subject_types_supported` and
  `id_token_signing_alg_values_supported`. None of them may be empty.
- `jwks_uri` and every `*_endpoint` member are `https` URLs without user information (`http` only
  on a loopback host, and only when the issuer is on one too), and all of them except
  `authorization_endpoint` and `end_session_endpoint` are on the issuer's origin (scheme, host, port). `response_types_supported`,
  `subject_types_supported`, `id_token_signing_alg_values_supported`, `scopes_supported`,
  `grant_types_supported`, `response_modes_supported`, `token_endpoint_auth_methods_supported`,
  `code_challenge_methods_supported` and `claims_supported`, when present, are lists of strings.
- The JWKS is a JSON object with a non-empty `keys` list of JSON objects, each
  with a string `kty` and no private or secret member (`d`, `p`, `q`, `dp`, `dq`, `qi`, `oth`, `k`).
- Redirects are not followed.
- The whole call has one deadline (10 seconds by default, the `timeout` argument) and each
  document is limited to 1 MiB.

Each request runs in a thread that `discover` waits for at most the time left. When the deadline
passes, the default opener's connections are shut down and the thread ends. An `opener` you pass
that does not build on urllib's HTTP handlers is not shut down: its thread and socket stay until
the server ends the request. At most 64 request threads run at once, those `discover` gave up on
included; over that, `discover` raises `DiscoveryError` without making a request.

A refused issuer or timeout raises `ConfigurationError`, before any request; any other refusal raises
`DiscoveryError`. When an `opener` you pass, or a response it returns, fails,
the error names only the exception class (or an HTTP status from 100 to 999), never its text, and
carries no `__cause__` or `__context__`: that text could hold the URL or its host. This holds for an
exception that derives from `BaseException` only, too; `KeyboardInterrupt`, `SystemExit` and
`GeneratorExit` go on unwrapped. `discover` does not verify tokens.

## Security

Report vulnerabilities to security@rakomi.com. See
[SECURITY.md](https://github.com/rakomidev/rakomi-python/blob/main/SECURITY.md).

## License

MIT
