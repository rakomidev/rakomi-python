# rakomi-sdk

[Rakomi](https://rakomi.com) SDK for Python: sign users in with the authorization code flow and PKCE, refresh and
revoke tokens, sign out, and verify access tokens in your API. It is the client of the
[`rakomi`](https://pypi.org/project/rakomi/) package under the `rakomi_sdk` import name; that package's page
describes every operation. Python 3.10 or later.

```sh
pip install rakomi-sdk
```

```python
import os

from rakomi_sdk import Client

client = Client(
    os.environ["RAKOMI_ISSUER"],  # e.g. https://api.rakomi.com/t/tn_…
    client_id=os.environ["RAKOMI_CLIENT_ID"],
    client_secret=os.environ["RAKOMI_CLIENT_SECRET"],  # leave out for a public client
)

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

The issuer is the one of the environment whose tokens you accept, exactly as its tokens carry it
in `iss`. There is no default: `https://api.rakomi.com` on its own is the issuer of the Rakomi
platform, not of your tenant, and its keys never verify your tokens.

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

A refused issuer or timeout raises `ConfigurationError`, before any request; any other refusal raises
`DiscoveryError`. `discover` does not verify tokens; `Client.verify_access_token` does.

## Security

Report vulnerabilities to security@rakomi.com. See
[SECURITY.md](https://github.com/rakomidev/rakomi-python/blob/main/SECURITY.md).

## License

MIT
