# Architecture

The project is organized into focused Python packages:

```text
proxy_manager/
  sources/
  collector/
  storage/
  validator/
  scoring/
  monitor/
  selector/
  cli/
```

## Responsibilities

- **Sources:** integrations that retrieve candidate proxy endpoints.
- **Collector:** collection and normalization of discovered endpoints.
- **Storage:** proxy data models and SQLite persistence.
- **Validator:** staged checks, including transport connectivity, protocol negotiation, functionality, and exit-IP probing.
- **Scoring:** quality evaluation based on validation evidence.
- **Monitor:** repeat checks over time.
- **Selector:** candidate selection based on policy and score.
- **CLI:** user-facing command interface.

## Validation pipeline

The development workflow separates several kinds of evidence:
1. Can the client connect to the proxy endpoint?
2. Can the requested proxy protocol establish a tunnel?
3. Can the tunnel carry the required application traffic?
4. What exit IP is observed by the remote service?
5. What geolocation information is associated with that IP?

These checks answer different questions. A timeout, refused connection, TLS verification error, or protocol negotiation failure should not be collapsed into a generic “dead proxy” result without preserving useful diagnostic context.

## Persistence and side effects

The project uses SQLite for local records. Some CLI validation workflows can persist reports. Always inspect the command implementation and help before assuming a command is read-only.

System-wide proxy configuration, TUN activation, routing, firewall changes, and rollback behavior must be documented separately and tested before being advertised as supported.
