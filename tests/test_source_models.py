from datetime import datetime, timezone

from proxy_manager.sources.models import (
    ProxyCandidate,
    SourceFetchResult,
)
from proxy_manager.storage.models import ProxyProtocol


def test_proxy_candidate_normalized_fields():
    candidate = ProxyCandidate(
        ip="91.107.179.68",
        port=10809,
        protocol=ProxyProtocol.SOCKS5,
        country="DE",
        advertised_anonymity="elite",
        advertised_latency_ms=250.0,
        advertised_uptime=80.0,
    )

    assert candidate.ip == "91.107.179.68"
    assert candidate.protocol == ProxyProtocol.SOCKS5
    assert candidate.country == "DE"
    assert candidate.advertised_anonymity == "elite"


def test_source_fetch_result():
    now = datetime.now(timezone.utc).isoformat()

    candidate = ProxyCandidate(
        ip="91.107.179.68",
        port=10809,
        protocol=ProxyProtocol.SOCKS5,
        country="DE",
    )

    result = SourceFetchResult(
        source_name="test-source",
        source_url="https://example.com/proxies",
        fetched_at=now,
        candidates=(candidate,),
    )

    assert result.source_name == "test-source"
    assert len(result.candidates) == 1
    assert result.warnings == ()


def test_source_fetch_result_can_report_warnings():
    result = SourceFetchResult(
        source_name="test-source",
        source_url="https://example.com/proxies",
        fetched_at="2026-12-05T00:00:00+00:00",
        candidates=(),
        warnings=("Some records were malformed",),
    )

    assert result.candidates == ()
    assert len(result.warnings) == 1
