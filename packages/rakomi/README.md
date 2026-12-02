# rakomi

OpenID Connect discovery for [Rakomi](https://rakomi.com) issuers. Python 3.10 or later, no
dependencies outside the standard library.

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

`discover` fetches the issuer's OAuth 2.0 Authorization Server Metadata (RFC 8414,
`https://host/.well-known/oauth-authorization-server/t/tn_…` for the issuer `https://host/t/tn_…`)
and, when that cannot be fetched, its OpenID Connect discovery document
(`https://host/t/tn_…/.well-known/openid-configuration`). Then it fetches the JSON Web Key Set at the
document's `jwks_uri` and returns both as a `Discovery` (`metadata`, `jwks`). `discovery_urls(issuer)`
lists the two URLs in that order.

## What `discover` checks

- The issuer and every endpoint it reads use `https`; an issuer with credentials, a query or a
  fragment is refused.
- Redirects are refused.
- The metadata names exactly the issuer you passed (`"https://api.rakomi.com/t/tn_…"` and
  `"https://api.rakomi.com/t/tn_…/"` are different issuers). A document naming another issuer stops
  discovery; the next URL is not tried.
- The metadata carries `issuer`, `authorization_endpoint`, `token_endpoint`, `jwks_uri` and
  `response_types_supported`; an OpenID Connect document also `subject_types_supported` and
  `id_token_signing_alg_values_supported`.
- The JWKS is a JSON object with a `keys` list.
- Each request has a timeout (10 seconds by default) and each document is limited to 1 MiB.

Any refusal raises `DiscoveryError`. `discover` does not verify tokens.

## Security

Report vulnerabilities to security@rakomi.com. See
[SECURITY.md](https://github.com/rakomidev/rakomi-python/blob/main/SECURITY.md).

## License

MIT
