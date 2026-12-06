from dataclasses import dataclass
from enum import StrEnum


class ProxyStatus(StrEnum):
    DISCOVERED = "discovered"
    PENDING = "pending"
    REACHABLE = "reachable"
    PROTOCOL_VALID = "protocol_valid"
    DEGRADED = "degraded"
    GEO_UNVERIFIED = "geo_unverified"
    HEALTHY = "healthy"
    QUARANTINED = "quarantined"
    REJECTED = "rejected"
    EXPIRED = "expired"


class ProxyProtocol(StrEnum):
    SOCKS5 = "socks5"
    SOCKS4 = "socks4"
    HTTP = "http"
    HTTPS = "https"


@dataclass(frozen=True)
class Proxy:
    id: int
    ip: str
    port: int
    protocol: str
    country_expected: str | None
    country_detected: str | None
    exit_ip: str | None
    status: str
    score: float | None
    first_seen_at: str
    last_seen_at: str
    last_tested_at: str | None


@dataclass(frozen=True)
class ProxyTest:
    id: int
    proxy_id: int
    test_type: str
    success: bool
    latency_ms: float | None
    error_code: str | None
    error_message: str | None
    tested_at: str
    status: str = "passed"
