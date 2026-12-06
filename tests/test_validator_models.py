import pytest

from proxy_manager.validator.config import ValidationConfig
from proxy_manager.validator.models import (
    CheckResult,
    CheckStatus,
    ValidationOutcome,
    ValidationReport,
)


def test_default_validation_config():
    config = ValidationConfig()

    assert config.expected_country == "DE"
    assert config.attempts == 3
    assert config.require_exit_ip is True
    assert config.require_country_match is True


@pytest.mark.parametrize(
    "kwargs",
    [
        {"connect_timeout_seconds": 0},
        {"connect_timeout_seconds": float("inf")},
        {"read_timeout_seconds": -1},
        {"attempts": 0},
        {"attempts": True},
        {"attempt_interval_seconds": -1},
        {"expected_country": "Germany"},
        {"expected_country": ""},
        {"require_exit_ip": 1},
        {"min_success_rate": 0},
        {"min_success_rate": 1.1},
        {"max_latency_ms": float("nan")},
    ],
)
def test_invalid_validation_config(kwargs):
    with pytest.raises(ValueError):
        ValidationConfig(**kwargs)


def test_country_code_is_normalized():
    config = ValidationConfig(expected_country="de")

    assert config.expected_country == "DE"


def test_check_result():
    result = CheckResult(
        stage="connectivity",
        status=CheckStatus.PASSED,
        latency_ms=125.5,
    )

    assert result.stage == "connectivity"
    assert result.status == CheckStatus.PASSED
    assert result.latency_ms == 125.5


@pytest.mark.parametrize(
    "latency",
    [-1, float("inf"), float("nan"), True],
)
def test_check_result_rejects_invalid_latency(latency):
    with pytest.raises(ValueError):
        CheckResult(
            stage="connectivity",
            status=CheckStatus.PASSED,
            latency_ms=latency,
        )


def test_validation_report_statistics():
    report = ValidationReport(
        proxy_id=1,
        started_at="2026-12-05T10:00:00+00:00",
        finished_at="2026-12-05T10:00:02+00:00",
        checks=(
            CheckResult("connectivity", CheckStatus.PASSED),
            CheckResult("protocol", CheckStatus.PASSED),
            CheckResult("exit_ip", CheckStatus.FAILED),
            CheckResult("geolocation", CheckStatus.SKIPPED),
        ),
        outcome=ValidationOutcome.INCONCLUSIVE,
    )

    assert report.successful_checks == 2
    assert report.failed_checks == 1
    assert report.completed_checks == 3


def test_validation_report_rejects_duplicate_stages():
    with pytest.raises(ValueError):
        ValidationReport(
            proxy_id=1,
            started_at="start",
            finished_at="finish",
            checks=(
                CheckResult("connectivity", CheckStatus.PASSED),
                CheckResult("connectivity", CheckStatus.FAILED),
            ),
            outcome=ValidationOutcome.INCONCLUSIVE,
        )


def test_validation_report_rejects_invalid_proxy_id():
    with pytest.raises(ValueError):
        ValidationReport(
            proxy_id=True,
            started_at="start",
            finished_at="finish",
            checks=(),
            outcome=ValidationOutcome.INCONCLUSIVE,
        )
