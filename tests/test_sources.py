import json

import pytest

from proxy_manager.sources.http import fetch_text
from proxy_manager.sources.models import SourceUnavailable
from proxy_manager.sources.proxifly import ProxiflySource
from proxy_manager.sources.proxy_scraper import ProxyScraperSource
from proxy_manager.storage.models import ProxyProtocol


class FakeResponse:
    def __init__(self, body: bytes, status_error=None):
        self.body = body
        self.status_error = status_error
        self.closed = False

    def raise_for_status(self):
        if self.status_error:
            raise self.status_error

    def iter_content(self, chunk_size):
        yield self.body

    def close(self):
        self.closed = True


class FakeSession:
    def __init__(self, body: bytes):
        self.response = FakeResponse(body)
        self.calls = []

    def get(self, url, **kwargs):
        self.calls.append((url, kwargs))
        return self.response


def test_proxifly_parses_yaml_records():
    body = b"""
- ip: 91.107.179.68
  port: 10809
  protocol: socks5
  anonymity: elite
  https: true
  geolocation:
    country: DE
    city: Berlin
- ip: invalid-ip
  port: 1080
  protocol: socks5
"""

    session = FakeSession(body)
    source = ProxiflySource(session=session)

    result = source.fetch()

    assert result.source_name == "proxifly"
    assert len(result.candidates) == 1
    assert result.candidates[0].ip == "91.107.179.68"
    assert result.candidates[0].protocol == ProxyProtocol.SOCKS5
    assert result.candidates[0].country == "DE"
    assert result.candidates[0].advertised_anonymity == "elite"
    assert len(result.warnings) == 1
    assert session.response.closed is True


def test_proxifly_rejects_invalid_root():
    session = FakeSession(b"not-a-list")
    source = ProxiflySource(session=session)

    with pytest.raises(Exception):
        source.fetch()


def test_proxifly_country_is_normalized():
    source = ProxiflySource(country="de", session=FakeSession(b"[]"))

    assert "/DE/data.yaml" in source.url


def test_proxy_scraper_parses_json_records():
    payload = {
        "snapshot": "2026-12-05T16:50:00Z",
        "generation": 29941490,
        "count": 1,
        "proxies": [
            {
                "ip": "91.107.162.214",
                "port": 1081,
                "protocol": "socks5",
                "country": "DE",
                "latency_ms": 1461,
                "last_checked": "2026-12-05T16:48:08Z",
                "uptime_24h": 3.5,
                "uptime_7d": 2.9,
                "asn": 24940,
                "asn_name": "Hetzner Online GmbH",
                "network_type": "hosting",
            },
            {
                "ip": "invalid-ip",
                "port": 1080,
                "protocol": "socks5",
            },
        ],
    }

    session = FakeSession(json.dumps(payload).encode())
    source = ProxyScraperSource(session=session)

    result = source.fetch()

    assert result.source_name == "proxy-scraper"
    assert len(result.candidates) == 1

    candidate = result.candidates[0]
    assert candidate.ip == "91.107.162.214"
    assert candidate.port == 1081
    assert candidate.protocol == ProxyProtocol.SOCKS5
    assert candidate.country == "DE"
    assert candidate.advertised_latency_ms == 1461
    assert candidate.advertised_uptime == 3.5
    assert candidate.metadata["asn"] == 24940
    assert len(result.warnings) == 1


def test_proxy_scraper_rejects_invalid_root():
    session = FakeSession(b"[]")
    source = ProxyScraperSource(session=session)

    with pytest.raises(Exception):
        source.fetch()


def test_http_response_size_limit():
    session = FakeSession(b"x" * 20)

    with pytest.raises(SourceUnavailable):
        fetch_text(
            session,
            "https://example.com/data",
            max_bytes=10,
        )

    assert session.response.closed is True


def test_http_request_uses_timeout_and_streaming():
    session = FakeSession(b"hello")

    result = fetch_text(
        session,
        "https://example.com/data",
        timeout=(2, 7),
    )

    assert result == "hello"
    _, kwargs = session.calls[0]
    assert kwargs["timeout"] == (2, 7)
    assert kwargs["stream"] is True


@pytest.mark.parametrize(
    "ip",
    [
        "127.0.0.1",
        "10.0.0.1",
        "192.168.1.10",
        "169.254.1.1",
        "224.0.0.1",
        "192.0.2.1",
    ],
)
def test_proxifly_rejects_non_global_ip(ip):
    record = {
        "ip": ip,
        "port": 1080,
        "protocol": "socks5",
    }

    with pytest.raises(ValueError):
        ProxiflySource._candidate(record)


@pytest.mark.parametrize(
    "latency",
    [-1, float("nan"), float("inf")],
)
def test_proxifly_rejects_invalid_latency(latency):
    record = {
        "ip": "91.107.179.68",
        "port": 10809,
        "protocol": "socks5",
        "latency_ms": latency,
    }

    with pytest.raises(ValueError):
        ProxiflySource._candidate(record)


@pytest.mark.parametrize(
    "uptime",
    [-1, 100.1, float("nan"), float("inf")],
)
def test_proxy_scraper_rejects_invalid_uptime(uptime):
    source = ProxyScraperSource()

    record = {
        "ip": "91.107.162.214",
        "port": 1081,
        "protocol": "socks5",
        "uptime_24h": uptime,
    }

    with pytest.raises(ValueError):
        source._candidate(record)


def test_proxy_scraper_rejects_protocol_mismatch():
    source = ProxyScraperSource(protocol="socks5")

    record = {
        "ip": "91.107.162.214",
        "port": 8080,
        "protocol": "http",
    }

    with pytest.raises(ValueError, match="does not match"):
        source._candidate(record)


@pytest.mark.parametrize(
    "timestamp",
    [
        "not-a-date",
        float("nan"),
        float("inf"),
        True,
    ],
)
def test_proxy_scraper_rejects_invalid_timestamp(timestamp):
    source = ProxyScraperSource()

    record = {
        "ip": "91.107.162.214",
        "port": 1081,
        "protocol": "socks5",
        "last_checked": timestamp,
    }

    with pytest.raises(ValueError):
        source._candidate(record)


def test_proxy_scraper_normalizes_timestamp():
    source = ProxyScraperSource()

    record = {
        "ip": "91.107.162.214",
        "port": 1081,
        "protocol": "socks5",
        "last_checked": "2026-12-05T16:48:08Z",
    }

    candidate = source._candidate(record)

    assert candidate.source_checked_at == "2026-12-05T16:48:08+00:00"


def test_proxy_scraper_rejects_private_exit_ip():
    source = ProxyScraperSource()

    record = {
        "ip": "91.107.162.214",
        "port": 1081,
        "protocol": "socks5",
        "exit_ip": "192.168.1.10",
    }

    with pytest.raises(ValueError):
        source._candidate(record)


def test_http_rejects_invalid_size_limit():
    session = FakeSession(b"hello")

    with pytest.raises(ValueError):
        fetch_text(session, "https://example.com/data", max_bytes=0)

    assert session.calls == []
