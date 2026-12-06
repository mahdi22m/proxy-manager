# User guide

## Start with the command-line help

The exact command set can change during development. Begin with:

```bash
proxy-manager --help
proxy-manager validate --help
```

Use the help output from the installed checkout as the source of truth.

## Run a limited validation

A command exercised during development:

```bash
proxy-manager validate --limit 1 --country DE --json
```

Important:
- This command performs network operations.
- The validation workflow may save reports to the local database.
- A country filter expresses the expected country; it does not guarantee that the observed exit IP will be in that country.
- Do not interpret a successful TCP connection as full proxy functionality.

## Read-only diagnostics

For a read-only SQLite connection:

```python
import sqlite3

db = sqlite3.connect(
    "file:data/proxies.sqlite3?mode=ro",
    uri=True,
)
```

A read-only connection prevents accidental database writes through that connection. It does not make network probes read-only with respect to remote services; remote services may rate-limit requests or log traffic.

## Interpreting exit-IP results

For stronger confidence:
1. Use more than one independent IP-echo service.
2. Keep TLS certificate verification enabled.
3. Record the timestamp and exact service used.
4. Expect occasional differences between services.
5. Treat GeoIP country and city as estimates.
6. Avoid rapid repeated requests; services may return HTTP 429.

Do not label a proxy as physically located in a country based only on one GeoIP lookup.
