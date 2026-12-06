from dataclasses import dataclass, field
from typing import Mapping, Protocol

from proxy_manager.storage.models import ProxyProtocol


@dataclass(frozen=True)
class ProxyCandidate:
    ip: str
    port: int
    protocol: ProxyProtocol
    country: str | None = None

    # Claims reported by the source; never proof of proxy health.
    advertised_anonymity: str | None = None
    advertised_latency_ms: float | None = None
    advertised_uptime: float | None = None
    source_checked_at: str | None = None

    metadata: Mapping[str, object] = field(default_factory=dict)


@dataclass(frozen=True)
class SourceFetchResult:
    source_name: str
    source_url: str
    fetched_at: str
    candidates: tuple[ProxyCandidate, ...]
    warnings: tuple[str, ...] = ()


class ProxySource(Protocol):
    name: str
    url: str

    def fetch(self) -> SourceFetchResult:
        ...


class SourceError(Exception):
    """Base exception for proxy source failures."""


class SourceUnavailable(SourceError):
    """The source could not be reached."""


class SourceFormatError(SourceError):
    """The source returned data in an unsupported format."""
