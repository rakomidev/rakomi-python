# rakomi-python

Python packages for [Rakomi](https://rakomi.com).

| Package | What it provides today |
|---|---|
| [`rakomi`](packages/rakomi) | `discover(issuer)`: RFC 8414 and OpenID Connect discovery of an issuer and its JWKS, standard library only |
| [`rakomi-sdk`](packages/rakomi-sdk) | The same client under the `rakomi_sdk` import name |
| [`rakomi-cli`](packages/rakomi-cli) | The `rakomi-discover <issuer>` command |
| [`rakomi-mcp`](packages/rakomi-mcp) | Early package for MCP integrations; it currently provides discovery only |

All four are at version 0.2.5 and need Python 3.10 or later.

```python
from rakomi import discover

result = discover("https://api.rakomi.com/t/tn_…")
print(result.metadata["token_endpoint"])
print([key["kid"] for key in result.jwks["keys"]])
```

The issuer is the one of the environment whose tokens you accept, exactly as its tokens carry it
in `iss`. There is no default: `https://api.rakomi.com` on its own is the issuer of the Rakomi
platform, not of your tenant, and its keys never verify your tokens.

## Development

```sh
uv run --with pytest pytest
for d in packages/*; do uv build "$d" --out-dir dist; done
```

The tests use an in-memory stand-in for the HTTP layer and open no network connections.

## Security

See [SECURITY.md](SECURITY.md).

## License

MIT. See [LICENSE](LICENSE).
