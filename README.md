# rakomi-python

Python packages for [Rakomi](https://rakomi.com).

| Package | What it provides today |
|---|---|
| [`rakomi`](packages/rakomi) | `Client`: sign-in with the authorization code flow and PKCE, token refresh and revocation, logout, access-token verification for an API; `discover(issuer)`: RFC 8414 and OpenID Connect discovery |
| [`rakomi-sdk`](packages/rakomi-sdk) | The same client under the `rakomi_sdk` import name |
| [`rakomi-cli`](packages/rakomi-cli) | The `rakomi-discover <issuer>` command |
| [`rakomi-mcp`](packages/rakomi-mcp) | Early package for MCP integrations; it currently provides discovery only |

All four are at version 0.3.0 and need Python 3.10 or later.

```python
import os

from rakomi import Client

client = Client(
    os.environ["RAKOMI_ISSUER"],  # e.g. https://api.rakomi.com/t/tn_…
    client_id=os.environ["RAKOMI_CLIENT_ID"],
    client_secret=os.environ["RAKOMI_CLIENT_SECRET"],  # leave out for a public client
)

verified = client.verify_access_token(bearer_token, audience="https://api.example.com")
print(verified.user_id, verified.client_id)
```

The sign-in flow and every option are in the [`rakomi` README](packages/rakomi/README.md).

The issuer is the one of the environment whose tokens you accept, exactly as its tokens carry it
in `iss`. There is no default: `https://api.rakomi.com` on its own is the issuer of the Rakomi
platform, not of your tenant, and its keys never verify your tokens.

## Development

```sh
uv run --no-project --with-requirements tests/requirements.txt pytest
for d in packages/*; do uv build "$d" --out-dir dist; done
```

The tests run the shared conformance vectors of the Rakomi server-side SDKs (`conformance/v1`) and tests of
their own. They connect to nothing but local servers on the loopback interface.

## Security

See [SECURITY.md](SECURITY.md).

## License

MIT. See [LICENSE](LICENSE).
