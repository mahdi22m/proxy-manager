# Troubleshooting

## Connection timed out

Possible causes include an unavailable endpoint, packet filtering, congestion, or an endpoint that accepts connections but does not complete the requested proxy handshake. Retry sparingly and preserve the original error.

## Connection refused

The destination host actively refused the TCP connection. The endpoint may be offline, the port may be closed, or the service may not be listening.

## TLS certificate verification errors

Do not disable certificate verification as a workaround. Check the hostname, certificate chain, system clock, and whether the endpoint is actually an HTTPS proxy or a different protocol.

## HTTP 429 from an IP-check service

The remote service is rate-limiting requests. This does not by itself prove that the proxy tunnel failed. Wait before retrying and use a reasonable request frequency.

## Different exit IPs from different services

Possible explanations include routing differences, load balancing, proxy egress pools, transparent intermediaries, or service-side behavior. Compare results close in time and record the service name. Do not infer a physical location from the IP alone.

## Preserve useful diagnostics

Record the proxy protocol, endpoint (redacted if necessary), target service, timestamp, elapsed time, HTTP status, and exception class. Never publish credentials or private operational data.
