# Configuration

Configuration options are evolving. Treat the checked-out source and the installed CLI help as authoritative.

## Validation defaults observed in the current development code

The validation configuration has included these defaults:
- Connection timeout: 5 seconds
- Read timeout: 10 seconds
- Attempts: 3
- Expected country: `DE`

Defaults may be overridden by a particular command, test, or configuration file. Confirm the effective values for the exact run.

## Proxy protocols represented by the data model

- SOCKS5
- SOCKS4
- HTTP
- HTTPS

Protocol availability in the data model does not guarantee that every endpoint supports every protocol.

## Safe configuration practices

- Prefer explicit timeouts and bounded retries.
- Keep TLS certificate verification enabled.
- Avoid storing proxy credentials in source control or public logs.
- Redact private IPs, credentials, and tokens before sharing diagnostics.
- Do not enable system-wide routing or proxy settings without a tested rollback procedure.
