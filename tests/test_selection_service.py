from datetime import datetime, timezone

import pytest

from proxy_manager.scoring.scorer import ProxyScorer, ScoringConfig
from proxy_manager.selector.service import SelectionService
from proxy_manager.storage.models import Proxy, ProxyTest


NOW = datetime(2026, 12, 6, 12, 0, tzinfo=timezone.utc)
TIMESTAMP = NOW.isoformat()


def make_proxy(proxy_id=1, **overrides):
    values = {
        "id": proxy_id,
        "ip": f"192.0.2.{proxy_id}",
        "port": 1080,
        "protocol": "socks5",
        "country_expected": "DE",
        "country_detected": "DE",
        "exit_ip": "1.1.1.1",
        "status": "healthy",
        "score": None,
        "first_seen_at": TIMESTAMP,
        "last_seen_at": TIMESTAMP,
        "last_tested_at": TIMESTAMP,
    }
    values.update(overrides)
    return Proxy(**values)


def make_history(proxy_id, latency=100):
    stages = (
        "connectivity",
        "protocol",
        "functionality",
        "exit_ip",
        "geolocation",
    )
    return [
        ProxyTest(
            id=proxy_id * 10 + index,
            proxy_id=proxy_id,
            test_type=stage,
            success=True,
            latency_ms=latency,
            error_code=None,
            error_message=None,
            tested_at=TIMESTAMP,
            status="passed",
        )
        for index, stage in enumerate(stages, start=1)
    ]


class FakeDatabase:
    def __init__(self, proxies, histories):
        self.proxies = proxies
        self.histories = histories
        self.proxy_calls = []
        self.test_calls = []

    def list_proxies(self, status=None):
        self.proxy_calls.append(status)
        if status is None:
            return list(self.proxies)
        return [
            proxy for proxy in self.proxies
            if not hasattr(proxy, "status") or proxy.status == status
        ]

    def list_tests(self, proxy_id):
        self.test_calls.append(proxy_id)
        return list(self.histories.get(proxy_id, []))


def test_service_loads_history_and_returns_ranked_candidates():
    database = FakeDatabase(
        [make_proxy(1), make_proxy(2)],
        {1: make_history(1, 900), 2: make_history(2, 100)},
    )

    result = SelectionService(database=database).select(now=NOW)

    assert [item.proxy.id for item in result] == [2, 1]
    assert database.proxy_calls == ["healthy"]
    assert database.test_calls == [1, 2]


def test_service_passes_limit_and_protocol_filters():
    database = FakeDatabase(
        [
            make_proxy(1),
            make_proxy(2, protocol="http"),
            make_proxy(3),
        ],
        {1: make_history(1), 2: make_history(2), 3: make_history(3)},
    )

    result = SelectionService(database=database).select(
        limit=1,
        protocol="socks5",
        now=NOW,
    )

    assert len(result) == 1
    assert result[0].proxy.id == 1
    assert database.test_calls == [1, 2, 3]


def test_service_excludes_proxy_without_complete_history():
    incomplete = make_history(1)[:-1]
    database = FakeDatabase([make_proxy(1)], {1: incomplete})

    result = SelectionService(database=database).select(now=NOW)

    assert result == ()


def test_service_returns_empty_when_database_has_no_healthy_proxies():
    database = FakeDatabase(
        [make_proxy(1, status="degraded")],
        {1: make_history(1)},
    )

    result = SelectionService(database=database).select(now=NOW)

    assert result == ()
    assert database.test_calls == []


def test_service_does_not_modify_database_records():
    proxy = make_proxy()
    history = make_history(1)
    database = FakeDatabase([proxy], {1: history})

    SelectionService(database=database).select(now=NOW)

    assert database.proxies == [proxy]
    assert database.histories[1] == history
    assert proxy.score is None


def test_service_rejects_country_different_from_scorer_configuration():
    database = FakeDatabase([], {})

    with pytest.raises(ValueError, match="expected_country"):
        SelectionService(database=database).select(
            country="US",
            now=NOW,
        )


def test_service_accepts_matching_country_case_insensitively():
    database = FakeDatabase([make_proxy()], {1: make_history(1)})

    result = SelectionService(database=database).select(
        country="de",
        now=NOW,
    )

    assert [item.proxy.id for item in result] == [1]


@pytest.mark.parametrize(
    ("database", "message"),
    [
        (object(), "list_proxies"),
        (
            type("BadDatabase", (), {"list_proxies": lambda self, status=None: []})(),
            "list_tests",
        ),
    ],
)
def test_service_validates_database_interface(database, message):
    with pytest.raises(TypeError, match=message):
        SelectionService(database=database)


def test_service_rejects_invalid_proxy_from_database():
    database = FakeDatabase(["not-a-proxy"], {})

    with pytest.raises(TypeError, match="invalid proxy"):
        SelectionService(database=database).select(now=NOW)


def test_service_rejects_invalid_history_from_database():
    database = FakeDatabase([make_proxy()], {1: ["not-a-test"]})

    with pytest.raises(TypeError, match="invalid test history"):
        SelectionService(database=database).select(now=NOW)


def test_service_rejects_duplicate_proxy_ids_from_database():
    database = FakeDatabase([make_proxy(1), make_proxy(1)], {})

    with pytest.raises(ValueError, match="duplicate proxy id"):
        SelectionService(database=database).select(now=NOW)


def test_service_uses_injected_selector():
    from proxy_manager.selector.selector import ProxySelector

    database = FakeDatabase([make_proxy()], {1: make_history(1)})
    selector = ProxySelector(
        ProxyScorer(ScoringConfig(expected_country="DE"))
    )

    result = SelectionService(
        database=database,
        selector=selector,
    ).select(now=NOW)

    assert [item.proxy.id for item in result] == [1]
