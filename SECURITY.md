# Security policy

## Reporting a vulnerability

Do not disclose exploitable vulnerabilities in public issues.

Until a dedicated private security contact is published, contact the repository maintainer through a verified private channel associated with the project. Do not send secrets or live proxy credentials in a public issue.

## Sensitive data

Do not publish:
- Proxy usernames, passwords, or authenticated proxy URLs.
- Private/internal IP addresses where disclosure is not intended.
- Access tokens, API keys, cookies, or session data.
- Local SQLite databases or raw operational logs containing sensitive endpoints.
- Personal machine identifiers or network configuration.

## Network safety

Only test endpoints and destinations you are authorized to use. Keep TLS verification enabled. Treat geolocation as an estimate. System-wide proxy, routing, TUN, and firewall changes require explicit authorization and a tested rollback procedure.

A supported security contact and coordinated disclosure SLA are not yet established.
