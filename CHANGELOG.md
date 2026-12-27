# Changelog

Every distribution of this repository (`rakomi`, `rakomi-sdk`, `rakomi-cli`, `rakomi-mcp`) shares
one version.

## Unreleased

- An interrupt of the calling thread (a signal handler that raises, for example the time limit of a task queue) during
  `exchange_code` or `refresh_token` no longer loses the tokens the server issues, except at a few exact moments (see
  "Interrupted calls" in the README, which also says how to avoid them). The caller is still released at once;
  a request that has begun to leave is answered in the background within its time limit, and its tokens are revoked.
  Before, the request was cut off, and the session it had started stayed open with nobody to use or end it.
- Threads that wait for a refresh whose own thread is interrupted get the outcome of its request, or
  `RefreshOutcomeUnknownError` when no usable answer comes; before, they could get that thread's own exception. When
  the request certainly never left, they get `oauth/network_error`: the refresh token is still good.
- An interrupt that lands while a request is being started or ends can no longer leave the lock of the limit on
  concurrent requests taken, after which every later request of the process waited forever, nor one of its slots.
- A thread that waits for the refresh of another thread waits no longer than a refresh can take; then it gets
  `RefreshOutcomeUnknownError`. Before, a refresh whose thread was interrupted at an unlucky moment held every later call
  with the same refresh token forever.
- A forked process no longer waits forever for a refresh, a discovery or a request its parent had in progress. A refresh
  the parent has sent is `RefreshOutcomeUnknownError` there.

## 0.3.0

The full sign-in flow: `rakomi.Client`, also exported by `rakomi_sdk`.

- `Client(issuer, client_id=, client_secret=, client_auth_method=, http=, timeout=, clock=, clock_tolerance=)` with
  `discover`, `build_authorization_request` (PKCE S256, state, nonce), `validate_callback` (constant-time state,
  RFC 9207 `iss`), `exchange_code` (ID token verification with the nonce), `refresh_token` (rotation required, one
  request for concurrent calls with the same token, one immediate retry of a lost answer,
  `auth/refresh_outcome_unknown`), `revoke_token` (RFC 7009), `build_end_session_url` and `verify_access_token`
  (RS256, PS256 and ES256, by the key's own algorithm).
- A token answer the client cannot use has its tokens revoked before the error is raised.
- While the issuer does not answer, access tokens are verified with the keys kept until their `max-age` has passed;
  threads that waited for a read that failed share its failure, and the issuer is asked again 5 seconds later at the
  earliest.
- The 8 seconds within which a lost refresh is retried are measured with the monotonic clock and the system clock
  together, and the larger answer counts.
- A refresh request that was never sent (the issuer's name not found, connection refused or timed out, TLS handshake
  failed) is `oauth/network_error` and its refresh token is still good; a transport of your own says so by raising
  `RequestNotSent`.
- Every error derives from `RakomiError` and has a stable `code`; when the server answered, also `status`, `error`,
  `error_description`, `request_id` and `retry_after_seconds`.
- `Discovery` gains `jwks_max_age`, `revocation_epoch` and a property for each endpoint the client uses.
- `rakomi` now depends on `cryptography` (42 or later), for the signature checks.
- Breaking: a refused issuer or timeout raises `ConfigurationError`, not `DiscoveryError`. To catch both, catch
  `RakomiError`.
- Breaking: discovery refuses a document whose `jwks_uri` or any `*_endpoint` other than `authorization_endpoint` and
  `end_session_endpoint` is not on the issuer's origin (scheme, host, port), so a client secret, a code or a token
  never goes to another host.
- Breaking: a JSON Web Key Set in which any key carries a private or secret member (`d`, `p`, `q`, `dp`, `dq`, `qi`,
  `oth` or `k`; RFC 7517 section 4, RFC 7518 sections 6.3.2 and 6.4) is refused with a `DiscoveryError`, the whole set,
  not just that key. Before, such a set was returned as it was.
- The tests run the shared conformance vectors of the Rakomi server-side SDKs (`conformance/v1`).

## 0.2.5

Security: fixes from the review of 0.2.4's discovery.

- An interrupt (`KeyboardInterrupt`, a signal handler raising) that lands right after a request slot
  is taken no longer leaves the slot taken: the object that gives the slot back now exists before
  the slot is taken. Before, 64 such interrupts stopped every later discovery in the process.
- An HTTP status (a response `status` or an `HTTPError` code from an `opener` you pass) is shown only
  when it is an integer from 100 to 999. Before, a code of more than 4300 digits could not be turned
  into text and raised a `ValueError` whose `__context__` was the opener's exception.
- An exception from an `opener` you pass that derives from `BaseException` only (not `Exception`) is
  wrapped like any other: a `DiscoveryError` naming only its class, with no `__cause__` or
  `__context__`. Before, it went on as is, with its text. `KeyboardInterrupt`, `SystemExit` and
  `GeneratorExit` still go on unwrapped.
- Once the deadline has passed, discovery raises the timeout error and never moves on to the next URL,
  also when a response came in late with an error status (404 included), a redirect or an answer from
  another URL, or when the deadline passed while a body that cannot be read was checked. Before, such
  a response on the first URL moved on, and on the last URL its own failure was raised. The same holds
  for `jwks_uri`: a JWKS request that fails or a JWKS body that cannot be read once the deadline has
  passed raises the timeout error, not the JWKS failure.

## 0.2.4

Security: fixes from the review of 0.2.3's discovery.

- An error from an `opener` you pass never shows its text: a `DiscoveryError` it raises is treated
  like any other exception (the message names only its class; before, its text was passed on as
  is), an `HTTPError` code or a response `status` that is not an integer is not shown (the message
  says the status is not a number), and the `DiscoveryError` raised carries no `__context__` (before,
  `from None` only hid the opener's exception from the traceback; it stayed reachable as
  `__context__`, with the URL in its text).
- The timeout error raised when an opener's exception is a socket timeout, or comes after the
  deadline, carries no `__context__` either.
- A request thread holds its slot until its request ends: when `start()` is interrupted after the
  thread began its request, the slot stays taken and the request's connections are shut down; before,
  the slot was given back while the request still ran. An interrupt between taking the slot and
  starting the thread gives it back; before, it was lost.
- A document that is not UTF-8 or not valid JSON, and a document URL Python's URL parser refuses,
  raise a `DiscoveryError` with no `__context__`: before, the decoder's or parser's exception, which
  holds the document's bytes or text (or quotes the URL), stayed reachable there.
- Tests: no text of the opener's error, nor of anything in its exception chain, reaches the error
  raised, on a discovery URL and on `jwks_uri`.

## 0.2.3

Security: fixes from the review of 0.2.2's discovery.

- Error messages also escape unassigned (Unicode category Cn, as known to the running Python) and
  private-use (Co) characters as `\uxxxx`.
- The scan of a body before parsing runs in constant memory: it looks for one escape, quote or
  bracket at a time. Before, a 1 MiB string could make the regex engine hold memory in proportion to
  its length.
- Any exception an `opener` or the body read raises, whatever its class, becomes a `DiscoveryError`
  that names only the exception class and carries no exception chain (its text could hold the URL):
  on a discovery URL it moves on to the next URL, on `jwks_uri` it stops discovery. Before, only
  urllib, `http.client`, `OSError` and `ValueError` errors were wrapped; others left `discover`
  unchanged. A failure after the deadline is still the timeout error.
- A request thread's slot is released exactly once, also when starting the thread fails or is
  interrupted. A thread that cannot be started stops discovery with `DiscoveryError`.
- Tests: a body that is not UTF-8 moves on even when it starts as a too-deep object or holds an
  unpaired surrogate escape; only JSON whitespace (space, tab, newline, carriage return) may come
  before the `{` of a body that starts as an object; closing brackets before the first opening one
  cannot hide the depth that follows; depth 500 is read and 501 stops; brackets after an escaped
  quote inside a string are not counted; the slot is released when the opener raises.

## 0.2.2

Security: fixes from the review of 0.2.1's discovery.

- Issuers and member names in error messages escape every character of the Unicode categories Cc,
  Cf, Zl and Zp (DEL, NEL, C1 controls, bidirectional controls such as U+202E, U+2028 and U+2029)
  and every lone surrogate as `\uxxxx`. Before, only the C0 controls were escaped.
- At most 64 request threads run at once, those `discover` stopped waiting for included. Over that,
  `discover` raises `DiscoveryError` without making a request, and does not move on to the next URL.
  An `opener` you pass that does not build on urllib's HTTP handlers is not shut down at the
  deadline: its thread and socket stay until the server ends the request (see the README).
- A request whose deadline has passed opens no connection, and its connections are shut down also
  when the deadline passes between starting the request thread and waiting for it.
- A body that starts as a JSON object and holds a `\u` escape of an unpaired UTF-16 surrogate (such
  as `"\ud800"`), or nests more than 500 levels deep, stops discovery, also when the rest of it is
  malformed, as in every Rakomi SDK. Before, such an object was read (and could be returned), and a
  malformed one moved on to the next URL. A deep array, a body that is not UTF-8 and other invalid
  JSON still move on.
- Tests: wider margins for the wall-clock deadline tests.

## 0.2.1

Security: fixes from the review of 0.2.0's discovery.

- The `timeout` deadline now bounds every step of each request: name resolution, connecting, TLS
  and the response headers as well as the body. Before, those steps were bounded only by a socket
  timeout per read, so a server sending its headers slowly could hold `discover` far past the
  deadline. A caller's `opener` is bounded the same way.
- A socket timeout (also wrapped in `URLError`) stops discovery as the deadline does; when it came
  just before the deadline it used to move on to the next URL.
- Breaking: every key in the JWKS must carry a string `kty`, as in the other Rakomi SDKs.
- An error while fetching the JWKS names the field `jwks_uri` only; it showed the URL read from the
  metadata document, which 0.2.0 already said it no longer did.
- A member name read from a metadata document appears in an error message quoted, escaped and cut
  after 80 characters, as the issuer does.
- A metadata document whose root is a JSON object nested too deep to parse stops discovery instead
  of moving on to the next URL: an object was received, as in every Rakomi SDK. Other invalid JSON,
  a too-deep array included, still moves on.

## 0.2.0

Security: discovery checks every metadata document the same way, and the URLs in it more strictly.

- Breaking: a metadata document that is a JSON object must pass every check, or discovery stops
  without trying the next URL. The `issuer` is compared first and must be a string equal to the
  issuer you passed, character for character. Then the required fields must be present and not
  empty, and the fields `discover` knows must have the right type: `jwks_uri` and every
  `*_endpoint` member an `https` URL without user information, the `*_supported` lists named in
  the README lists of strings. A JSON `null` counts as the wrong type.
- Breaking: `userinfo_endpoint`, `revocation_endpoint`, `end_session_endpoint` and every other
  `*_endpoint` member are refused when they are not `https`; before, only `authorization_endpoint`,
  `token_endpoint` and `jwks_uri` were checked.
- Breaking: `timeout` (and `rakomi-discover --timeout`) is the deadline of the whole call, all
  requests together, 10 seconds by default; it was the timeout of each request. When it passes,
  `discover` raises `DiscoveryError` and does not try the next URL.
- Breaking: the JWKS must hold at least one key.
- A document that cannot be read still moves on to the next URL: a failed request, a status other
  than 200, a redirect, more than 1 MiB, invalid JSON (nesting too deep included) or a JSON value
  that is not an object. Every such failure is a `DiscoveryError`.
- The 1 MiB limit and the deadline are checked after every read of the connection, so a body that
  arrives slowly or in many chunks is cut off.
- Plain `http` is accepted for an issuer on `localhost`, `127.0.0.1` or `[::1]`, for local
  development, and for a URL in its metadata only when that URL is on one of those hosts too.
  `localhost.`, other `127.x.x.x` addresses and other spellings of `::1` are refused.
- Error messages no longer show user information or a URL read from a metadata document, and cut an
  issuer or URL after 80 characters.
