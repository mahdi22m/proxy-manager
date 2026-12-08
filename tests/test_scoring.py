from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest

from proxy_manager.scoring.scorer import (
    ProxyScorer,
    ScoringConfig,
)
from proxy_manager.storage.models import Proxy, ProxyTest


NOW = datetime(2026, 12, 6, 12, 0, tzinfo=timezone.utc)
TIMESTAMP = NOW.isoformat()


def make_proxy(**overrides):
    values = {
        "id": 1,
        "ip": "192.0.2.10",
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


def make_tests(proxy_id=1, *, latency=100, status="passed", count=1):
    stages = (
        "connectivity",
        "protocol",
        "functionality",
        "exit_ip",
        "geolocation",
    )
    result = []
    test_id = 1
    for _ in range(count):
        for stage in stages:
            result.append(
                ProxyTest(
                    id=test_id,
                    proxy_id=proxy_id,
                    test_type=stage,
                    success=status == "passed",
                    latency_ms=latency,
                    error_code=None,
                    error_message=None,
                    tested_at=TIMESTAMP,
                    status=status,
                )
            )
            test_id += 1
    return result


def test_all_recent_verified_stages_can_reach_full_score():
    proxy = make_proxy()
    result = ProxyScorer().score(
        proxy,
        make_tests(latency=0),
        now=NOW,
    )

    assert result.eligible is True
    assert result.score == 100
    assert result.reliability_score == 100
    assert result.latency_score == 100
    assert result.freshness_score == 100
    assert result.sample_count == 5
    assert result.reasons == ()


def test_missing_stage_history_caps_score():
    proxy = make_proxy()
    tests = [
        item for item in make_tests()
        if item.test_type != "geolocation"
    ]

    result = ProxyScorer().score(proxy, tests, now=NOW)

    assert result.eligible is False
    assert result.score <= 49
    assert "missing_geolocation_history" in result.reasons


def test_latest_failed_stage_caps_score_even_with_old_successes():
    proxy = make_proxy()
    tests = make_tests(count=2)
    tests.append(
        ProxyTest(
            id=100,
            proxy_id=1,
            test_type="connectivity",
            success=False,
            latency_ms=None,
            error_code="TIMEOUT",
            error_message="timeout",
            tested_at=TIMESTAMP,
            status="failed",
        )
    )

    result = ProxyScorer().score(proxy, tests, now=NOW)

    assert result.eligible is False
    assert result.score <= 49
    assert "latest_connectivity_not_passed" in result.reasons


@pytest.mark.parametrize(
    ("overrides", "reason"),
    [
        ({"country_detected": "US"}, "exit_country_not_verified"),
        ({"country_detected": None}, "exit_country_not_verified"),
        ({"exit_ip": "127.0.0.1"}, "public_exit_ip_not_verified"),
        ({"exit_ip": "not-an-ip"}, "public_exit_ip_not_verified"),
        ({"status": "geo_unverified"}, "proxy_status_not_healthy"),
    ],
)
def test_unverified_exit_or_status_caps_score(overrides, reason):
    proxy = make_proxy(**overrides)
    result = ProxyScorer().score(proxy, make_tests(), now=NOW)

    assert result.eligible is False
    assert result.score <= 49
    assert reason in result.reasons


def test_latency_reduces_score():
    scorer = ProxyScorer()
    fast = scorer.score(make_proxy(), make_tests(latency=100), now=NOW)
    slow = scorer.score(make_proxy(), make_tests(latency=1200), now=NOW)

    assert fast.latency_score > slow.latency_score
    assert fast.score > slow.score


def test_latency_uses_time_weighted_history():
    old_timestamp = (NOW - timedelta(hours=3)).isoformat()
    old_tests = [
        replace(item, tested_at=old_timestamp)
        for item in make_tests(latency=1400)
    ]
    recent_tests = [
        replace(item, id=item.id + 5, tested_at=TIMESTAMP)
        for item in make_tests(latency=100)
    ]

    result = ProxyScorer().score(
        make_proxy(),
        old_tests + recent_tests,
        now=NOW,
    )

    # A three-hour-old sample has half the weight of a current sample.
    assert result.average_latency_ms == pytest.approx(533.33, abs=0.01)
    assert result.latency_score == pytest.approx(64.44, abs=0.01)
    assert result.eligible is True


def test_latency_ignores_successful_samples_with_invalid_timestamps():
    invalid_timestamp_test = replace(
        make_tests(latency=1400)[0],
        tested_at="not-a-timestamp",
    )
    valid_tests = [
        replace(item, id=item.id + 5)
        for item in make_tests(latency=100)
    ]

    result = ProxyScorer().score(
        make_proxy(),
        [invalid_timestamp_test] + valid_tests,
        now=NOW,
    )

    assert result.average_latency_ms == 100


def test_latency_handles_underflowed_time_weights():
    very_old_timestamp = (NOW - timedelta(days=100000)).isoformat()
    old_tests = [
        replace(item, tested_at=very_old_timestamp)
        for item in make_tests(latency=1400)
    ]

    result = ProxyScorer().score(
        make_proxy(),
        old_tests,
        now=NOW,
    )

    assert result.average_latency_ms is None
    assert result.latency_score == 0.0


def test_stale_history_reduces_freshness_and_score():
    stale_time = (NOW - timedelta(hours=24)).isoformat()
    proxy = make_proxy(last_tested_at=stale_time)

    result = ProxyScorer().score(proxy, make_tests(), now=NOW)

    assert result.freshness_score < 10
    assert result.score < ProxyScorer().score(
        make_proxy(),
        make_tests(),
        now=NOW,
    ).score


def test_history_window_uses_most_recent_records_per_stage():
    config = ScoringConfig(max_history_per_stage=2)
    scorer = ProxyScorer(config)
    tests = make_tests(count=3)

    result = scorer.score(make_proxy(), tests, now=NOW)

    assert result.sample_count == 10
    assert result.eligible is True


def test_history_from_another_proxy_is_rejected():
    with pytest.raises(ValueError, match="another proxy_id"):
        ProxyScorer().score(
            make_proxy(),
            make_tests(proxy_id=2),
            now=NOW,
        )


@pytest.mark.parametrize(
    "kwargs",
    [
        {"max_history_per_stage": 0},
        {"max_latency_ms": 0},
        {"freshness_half_life_seconds": 0},
        {"latency_half_life_seconds": 0},
        {"reliability_weight": 0.5},
        {"ineligible_score_cap": 101},
        {"expected_country": "DEU"},
    ],
)
def test_invalid_scoring_config_is_rejected(kwargs):
    with pytest.raises(ValueError):
        ScoringConfig(**kwargs)


def test_naive_now_is_rejected():
    with pytest.raises(ValueError, match="timezone-aware"):
        ProxyScorer().score(
            make_proxy(),
            make_tests(),
            now=datetime(2026, 12, 6),
        )


def test_empty_history_never_qualifies_as_healthy():
    result = ProxyScorer().score(make_proxy(), [], now=NOW)

    assert result.eligible is False
    assert result.score <= 49
    assert result.sample_count == 0


def test_latest_run_cannot_borrow_successful_stages_from_older_runs():
    old_tests = make_tests()
    newer_timestamp = (NOW + timedelta(minutes=1)).isoformat()

    # A newer, partial run contains only connectivity. Older successful
    # stages must not be combined with it to qualify the proxy.
    newer_connectivity = ProxyTest(
        id=100,
        proxy_id=1,
        test_type="connectivity",
        success=True,
        latency_ms=80,
        error_code=None,
        error_message=None,
        tested_at=newer_timestamp,
        status="passed",
    )

    proxy = make_proxy(last_tested_at=newer_timestamp)
    result = ProxyScorer().score(
        proxy,
        old_tests + [newer_connectivity],
        now=NOW + timedelta(minutes=1),
    )

    assert result.eligible is False
    assert result.score <= 49
    assert "missing_protocol_history" in result.reasons
    assert "missing_functionality_history" in result.reasons
    assert "missing_exit_ip_history" in result.reasons
    assert "missing_geolocation_history" in result.reasons
