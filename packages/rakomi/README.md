# rakomi

Authorization server metadata discovery (RFC 8414 and OpenID Connect) for
[Rakomi](https://rakomi.com) issuers. Python 3.10 or later, no dependencies outside the standard
library.

```sh
pip install rakomi
```

```python
from rakomi import DiscoveryError, discover

try:
    result = discover("https://api.rakomi.com/t/tn_…", timeout=5.0)
except DiscoveryError as exc:
    raise SystemExit(f"discovery failed: {exc}")

print(result.issuer)
print(result.metadata["authorization_endpoint"])
print(result.jwks["keys"])
```

The issuer is the one of the environment whose tokens you accept, exactly as its tokens carry it
in `iss`. There is no default: `https://api.rakomi.com` on its own is the issuer of the Rakomi
platform, not of your tenant, and its keys never verify your tokens.

`discover` returns the issuer's metadata and the JSON Web Key Set at its `jwks_uri` as a
`Discovery` (`metadata`, `jwks`). `discovery_urls(issuer)` lists the two metadata URLs in the order
they are tried.

## What `discover` checks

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
  on a loopback host, and only when the issuer is on one too). `response_types_supported`,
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

Any refusal raises `DiscoveryError`. When an `opener` you pass, or a response it returns, fails,
the error names only the exception class (or an HTTP status from 100 to 999), never its text, and
carries no `__cause__` or `__context__`: that text could hold the URL or its host. This holds for an
exception that derives from `BaseException` only, too; `KeyboardInterrupt`, `SystemExit` and
`GeneratorExit` go on unwrapped. `discover` does not verify tokens.

## Security

Report vulnerabilities to security@rakomi.com. See
[SECURITY.md](https://github.com/rakomidev/rakomi-python/blob/main/SECURITY.md).

## License

MIT
