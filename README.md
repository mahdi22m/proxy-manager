# Ubuntu Proxy Manager

**A modular proxy discovery, validation, and selection toolkit for Ubuntu and Linux.**

[فارسی](README.fa.md)

> **Project status:** Under active development. This repository's documentation describes the capabilities and workflows currently verified by the maintainer. Some operational features and deployment instructions are still being finalized.

## Overview

Ubuntu Proxy Manager is intended to provide a structured, testable workflow for working with proxy endpoints. Its validation pipeline is designed to assess connectivity, protocol negotiation, useful functionality, exit-IP visibility, and geolocation evidence without treating an open TCP port as proof that a proxy is usable.

The project is being developed with an emphasis on:
- Modular components that can be tested independently.
- Explicit validation stages and observable failure reasons.
- Persistent local proxy records and validation data.
- Careful handling of network operations and system-level changes.

## Current development areas

The codebase is organized around these areas:

| Area | Responsibility |
|---|---|
| `sources` | Proxy-source integrations |
| `collector` | Collecting and normalizing discovered endpoints |
| `storage` | Proxy models and SQLite persistence |
| `validator` | Connectivity, protocol, functionality, exit-IP, and related checks |
| `scoring` | Evaluating proxy quality |
| `monitor` | Reserved for future availability monitoring; no active monitoring workflow is currently exposed |
| `selector` | Selecting candidates according to configured criteria |
| `cli` | Command-line interface |

The presence of a module does not mean every planned feature is complete. Refer to the command help and the implementation before relying on a particular workflow.

## Validation example

A validation command used during development is:

```bash
proxy-manager validate --limit 1 --country DE --json
```

This runs validation for a limited number of candidates matching the requested country and prints JSON output. **The command may persist validation reports.** Do not use it when you require a read-only diagnostic; inspect the CLI help and implementation first.

For a read-only database inspection, the development database can be opened with SQLite's read-only URI mode:

```python
import sqlite3

connection = sqlite3.connect(
    "file:data/proxies.sqlite3?mode=ro",
    uri=True,
)
```

## Development environment

The maintainer's recently used development environment includes:
- Ubuntu 26.04.1 LTS
- Python 3.14.4
- pytest 9.2.0
- SQLite for local persistence

These are environment notes, not yet a guaranteed compatibility matrix. Supported Python and Ubuntu versions will be documented after CI and packaging requirements are finalized.

## Documentation

- [Installation and development setup](docs/en/installation.md)
- [User guide](docs/en/user-guide.md)
- [Proxy selection and scoring](docs/en/selection-and-scoring.md)
- [Architecture](docs/en/architecture.md)
- [Configuration](docs/en/configuration.md)
- [Troubleshooting](docs/en/troubleshooting.md)
- [فارسی: راهنمای فارسی](README.fa.md)

## Safety notes

- A successful TCP connection does not prove that a proxy can tunnel the protocols or destinations you need.
- An exit IP's geolocation database result is an estimate, not proof of the machine's physical location.
- Different IP-check services may report different addresses because of routing, proxy behavior, load balancing, or intermediary infrastructure.
- Do not disable TLS certificate verification just to make a proxy test pass.
- Do not apply a proxy to the whole operating system, enable TUN mode, or change firewall/routing settings without an explicit user decision and a tested rollback path.
- Only test proxy endpoints and destinations you are authorized to use.

## Security

Please read [SECURITY.md](SECURITY.md) before reporting a vulnerability. Do not publish proxy credentials, private endpoints, access tokens, local database files, or unredacted diagnostic logs.

## Contributing

Contributions are welcome once the public contribution workflow is finalized. Start with [CONTRIBUTING.md](CONTRIBUTING.md), keep changes focused, and include tests for behavioral changes.

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE) for details.
