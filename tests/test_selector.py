from datetime import datetime, timezone

import pytest

from proxy_manager.scoring.scorer import ProxyScorer, ScoringConfig
from proxy_manager.selector.selector import ProxySelector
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


def test_select_returns_only_eligible_proxies_ranked_by_score():
    proxies = [make_proxy(1), make_proxy(2), make_proxy(3)]
    histories = {
        1: make_history(1, latency=1000),
        2: make_history(2, latency=100),
        3: make_history(3, latency=500),
    }

    result = ProxySelector().select(proxies, histories, now=NOW)

    assert [item.proxy.id for item in result] == [2, 3, 1]
    assert all(item.score.eligible for item in result)


def test_ineligible_proxy_is_excluded():
    proxy = make_proxy()
    history = make_history(1)
    history.pop()

    result = ProxySelector().select(
        [proxy], {1: history}, now=NOW
    )

    assert result == ()


@pytest.mark.parametrize(
    ("overrides", "filters"),
    [
        ({"status": "degraded"}, {}),
        ({"country_detected": "US"}, {}),
        ({"country_expected": "US", "country_detected": "US"}, {}),
        ({"protocol": "http"}, {"protocol": "socks5"}),
    ],
)
def test_filters_exclude_nonmatching_proxies(overrides, filters):
    proxy = make_proxy(**overrides)

    result = ProxySelector().select(
        [proxy],
        {1: make_history(1)},
        now=NOW,
        **filters,
    )

    assert result == ()


def test_protocol_filter_is_case_insensitive():
    proxies = [
        make_proxy(1, protocol="socks5"),
        make_proxy(2, protocol="http"),
    ]
    histories = {1: make_history(1), 2: make_history(2)}

    result = ProxySelector().select(
        proxies,
        histories,
        protocol="SOCKS5",
        now=NOW,
    )

    assert [item.proxy.id for item in result] == [1]


def test_country_filter_can_select_another_target_country():
    proxy = make_proxy(
        country_expected="US",
        country_detected="US",
    )
    scorer = ProxyScorer(ScoringConfig(expected_country="US"))

    result = ProxySelector(scorer).select(
        [proxy],
        {1: make_history(1)},
        country="us",
        now=NOW,
    )

    assert [item.proxy.id for item in result] == [1]


def test_limit_returns_top_candidates_only():
    proxies = [make_proxy(i) for i in (1, 2, 3)]
    histories = {i: make_history(i, latency=i * 100) for i in (1, 2, 3)}

    result = ProxySelector().select(
        proxies,
        histories,
        limit=2,
        now=NOW,
    )

    assert len(result) == 2
    assert [item.proxy.id for item in result] == [1, 2]


def test_equal_scores_use_proxy_id_as_deterministic_tiebreaker():
    proxies = [make_proxy(3), make_proxy(1), make_proxy(2)]
    histories = {i: make_history(i) for i in (1, 2, 3)}

    result = ProxySelector().select(proxies, histories, now=NOW)

    assert [item.proxy.id for item in result] == [1, 2, 3]


@pytest.mark.parametrize("limit", [0, -1, True, 1.5])
def test_invalid_limit_is_rejected(limit):
    with pytest.raises(ValueError, match="limit"):
        ProxySelector().select([], {}, limit=limit, now=NOW)


def test_invalid_country_is_rejected():
    with pytest.raises(ValueError, match="country"):
        ProxySelector().select([], {}, country="DEU", now=NOW)


def test_duplicate_proxy_ids_are_rejected():
    with pytest.raises(ValueError, match="duplicate"):
        ProxySelector().select(
            [make_proxy(1), make_proxy(1)],
            {},
            now=NOW,
        )


def test_wrong_history_proxy_id_is_rejected_by_scorer():
    with pytest.raises(ValueError, match="another proxy_id"):
        ProxySelector().select(
            [make_proxy(1)],
            {1: make_history(2)},
            now=NOW,
        )


def test_missing_history_is_not_selected():
    result = ProxySelector().select(
        [make_proxy(1)],
        {},
        now=NOW,
    )

    assert result == ()
