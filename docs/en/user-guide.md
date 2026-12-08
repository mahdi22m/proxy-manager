# User Guide

> **Development status:** Ubuntu Proxy Manager is under active development. Command options and behavior may change between versions. Always check the help output from your installed checkout.

## 1. Start with command-line help

Display the available commands:

```bash
proxy-manager --help
```

Inspect help for an individual command:

```bash
proxy-manager list --help
proxy-manager collect --help
proxy-manager validate --help
proxy-manager select --help
```

The installed command's help output is the source of truth for the options available in your version.

## 2. Inspect the local database

Show proxy counts grouped by status:

```bash
proxy-manager status
```

List stored proxies:

```bash
proxy-manager list
```

Filter the list by status and protocol:

```bash
proxy-manager list --status healthy --protocol socks5 --limit 10
```

Request structured output:

```bash
proxy-manager list --json
```

The default database path is:

```text
data/proxies.sqlite3
```

The global `--db` option can be used to select another database path. Check `proxy-manager --help` for its placement and usage.

## 3. Collect proxy candidates

The collection command retrieves candidates from configured public sources and stores them in the local database.

Example:

```bash
proxy-manager collect --country DE --source all
```

Available source choices include:

- `all`
- `proxifly`
- `proxy-scraper`

The command also supports protocol filtering, worker configuration, and JSON output. Inspect `proxy-manager collect --help` for the exact options and defaults in your version.

**Network and data note:** Collection makes network requests to external sources and may add or update records in the local database. Public proxy lists can contain unavailable, misconfigured, or untrusted endpoints.

## 4. Validate a small number of candidates

Start with a limited validation run:

```bash
proxy-manager validate --limit 1 --country DE --json
```

The validation command accepts a limit from 1 to 5. Increase it only when you understand the network and database effects.

Important considerations:

- Validation performs network operations against proxy candidates and test destinations.
- Validation results and reports may be stored in the local database.
- A country option specifies the expected country; it does not guarantee that the observed exit IP will be in that country.
- A successful TCP connection does not prove that a proxy can successfully tunnel the protocols or destinations you need.
- Only test endpoints and destinations you are authorized to use.

## 5. Select eligible proxies

Selection ranks healthy proxies that meet the configured eligibility requirements:

```bash
proxy-manager select
```

Examples:

```bash
proxy-manager select --country DE --limit 5
proxy-manager select --protocol socks5 --limit 3
proxy-manager select --country DE --json
```

The default expected country is `DE`, and the default result limit is `10`.

Selection reads proxy records and validation history from the local database. It does not perform proxy network probes or change operating-system network settings.

For details about eligibility rules and score calculation, see [Proxy Selection and Scoring](selection-and-scoring.md).

## 6. Read-only SQLite diagnostics

For diagnostics that should not write to the database, open SQLite in read-only mode:

```python
import sqlite3

db = sqlite3.connect(
    "file:data/proxies.sqlite3?mode=ro",
    uri=True,
)
```

A read-only connection prevents writes through that connection. It does not make network probes read-only with respect to remote services; external services may log requests or apply rate limits.

## 7. Interpreting exit-IP results

For stronger confidence when checking an exit IP:

1. Use more than one independent IP-echo service.
2. Keep TLS certificate verification enabled.
3. Record the timestamp and exact service used.
4. Expect occasional differences between services.
5. Treat GeoIP country and city values as estimates.
6. Avoid rapid repeated requests; services may return HTTP 429.

Do not claim that a proxy is physically located in a country based only on one GeoIP lookup.

## 8. Safety and system configuration

Installing or using the current CLI does not automatically enable a system-wide proxy, TUN mode, firewall rules, or routing changes.

Review any future feature that changes system networking carefully before enabling it. Keep a recovery path available and understand which settings it modifies.

## 9. Further documentation

- [Installation and development setup](installation.md)
- [Proxy Selection and Scoring](selection-and-scoring.md)
- [Architecture](architecture.md)
- [Configuration](configuration.md)
- [Troubleshooting](troubleshooting.md)
