from types import SimpleNamespace

import pytest

from proxy_manager.validator.models import (
    CheckResult,
    CheckStatus,
    ValidationOutcome,
)
from proxy_manager.validator.orchestrator import ValidationOrchestrator


class FakeChecker:
    def __init__(self, stage, status=CheckStatus.PASSED, details=None):
        self.stage = stage
        self.status = status
        self.details = details
        self.calls = []

    def check(self, *args, **kwargs):
        self.calls.append((args, kwargs))

        status = self.status
        details = dict(self.details or {})

        # Use valid default metadata only when no details were configured.
        if (
            self.stage == "geolocation"
            and args
            and args[0] is not None
            and self.details is None
            and status == CheckStatus.PASSED
        ):
            details = {
                "exit_ip": args[0],
                "country_detected": "DE",
                "country_expected": "DE",
                "country_matches": True,
            }

        # The real geolocation checker skips when no exit IP is available.
        if self.stage == "geolocation" and args and args[0] is None:
            status = CheckStatus.SKIPPED
            details = {}

        return CheckResult(
            stage=self.stage,
            status=status,
            details=details,
        )


def make_orchestrator(
    *,
    connectivity=CheckStatus.PASSED,
    protocol=CheckStatus.PASSED,
    functionality=CheckStatus.PASSED,
    exit_ip=CheckStatus.PASSED,
    geolocation=CheckStatus.PASSED,
    exit_ip_details=None,
):
    checkers = {
        "connectivity": FakeChecker("connectivity", connectivity),
        "protocol": FakeChecker("protocol", protocol),
        "functionality": FakeChecker("functionality", functionality),
        "exit_ip": FakeChecker(
            "exit_ip",
            exit_ip,
            exit_ip_details or {"exit_ip": "8.8.8.8"},
        ),
        "geolocation": FakeChecker("geolocation", geolocation),
    }
    return ValidationOrchestrator(
        connectivity_checker=checkers["connectivity"],
        protocol_checker=checkers["protocol"],
        functionality_checker=checkers["functionality"],
        exit_ip_checker=checkers["exit_ip"],
        geolocation_checker=checkers["geolocation"],
    ), checkers


def run(orchestrator):
    return orchestrator.run(
        SimpleNamespace(id=1),
        target_host="127.0.0.1",
        target_port=8080,
    )


def test_all_required_checks_pass_returns_healthy():
    orchestrator, checkers = make_orchestrator()

    report = run(orchestrator)

    assert report.outcome == ValidationOutcome.HEALTHY
    assert [item.stage for item in report.checks] == [
        "connectivity",
        "protocol",
        "functionality",
        "exit_ip",
        "geolocation",
    ]
    assert checkers["geolocation"].calls[0][0] == ("8.8.8.8",)


@pytest.mark.parametrize(
    ("failed_stage", "kwargs"),
    [
        ("connectivity", {"connectivity": CheckStatus.FAILED}),
        ("protocol", {"protocol": CheckStatus.FAILED}),
        ("functionality", {"functionality": CheckStatus.FAILED}),
        ("exit_ip", {"exit_ip": CheckStatus.FAILED}),
        ("geolocation", {"geolocation": CheckStatus.FAILED}),
    ],
)
def test_failed_required_stage_rejects_proxy(failed_stage, kwargs):
    orchestrator, checkers = make_orchestrator(**kwargs)

    report = run(orchestrator)

    assert report.outcome == ValidationOutcome.REJECTED
    failed = next(item for item in report.checks if item.stage == failed_stage)
    assert failed.status == CheckStatus.FAILED


@pytest.mark.parametrize(
    ("stage", "kwargs", "expected_calls"),
    [
        ("connectivity", {"connectivity": CheckStatus.FAILED}, {
            "connectivity": 1, "protocol": 0, "functionality": 0,
            "exit_ip": 0, "geolocation": 0,
        }),
        ("protocol", {"protocol": CheckStatus.FAILED}, {
            "connectivity": 1, "protocol": 1, "functionality": 0,
            "exit_ip": 0, "geolocation": 0,
        }),
        ("functionality", {"functionality": CheckStatus.FAILED}, {
            "connectivity": 1, "protocol": 1, "functionality": 1,
            "exit_ip": 0, "geolocation": 0,
        }),
    ],
)
def test_failed_core_stage_stops_dependent_checks(stage, kwargs, expected_calls):
    orchestrator, checkers = make_orchestrator(**kwargs)

    run(orchestrator)

    assert {name: len(checker.calls) for name, checker in checkers.items()} == expected_calls


def test_skipped_exit_ip_never_returns_healthy():
    orchestrator, _ = make_orchestrator(exit_ip=CheckStatus.SKIPPED)

    report = run(orchestrator)

    assert report.outcome == ValidationOutcome.GEO_UNVERIFIED
    assert report.checks[-1].stage == "geolocation"
    assert report.checks[-1].status == CheckStatus.SKIPPED


def test_skipped_geolocation_returns_geo_unverified():
    orchestrator, _ = make_orchestrator(geolocation=CheckStatus.SKIPPED)

    report = run(orchestrator)

    assert report.outcome == ValidationOutcome.GEO_UNVERIFIED


def test_geolocation_is_not_called_when_exit_ip_is_skipped():
    orchestrator, checkers = make_orchestrator(exit_ip=CheckStatus.SKIPPED)

    report = run(orchestrator)

    assert report.outcome == ValidationOutcome.GEO_UNVERIFIED
    assert checkers["geolocation"].calls == []
    assert report.checks[-1].stage == "geolocation"
    assert report.checks[-1].status == CheckStatus.SKIPPED


@pytest.mark.parametrize(
    "invalid_ip",
    ["127.0.0.1", "10.0.0.1", "192.168.1.1", "not-an-ip"],
)
def test_invalid_exit_ip_result_cannot_be_healthy(invalid_ip):
    orchestrator, checkers = make_orchestrator(
        exit_ip_details={"exit_ip": invalid_ip}
    )

    report = run(orchestrator)

    assert report.outcome == ValidationOutcome.REJECTED
    assert report.checks[-1].stage == "geolocation"
    assert report.checks[-1].status == CheckStatus.FAILED
    assert checkers["geolocation"].calls == []


@pytest.mark.parametrize(
    "details",
    [
        {
            "exit_ip": "8.8.8.8",
            "country_detected": "US",
            "country_expected": "DE",
            "country_matches": False,
        },
        {
            "exit_ip": "8.8.8.8",
            "country_detected": "DE",
            "country_expected": "US",
            "country_matches": True,
        },
        {
            "exit_ip": "8.8.8.8",
            "country_detected": "DE",
            "country_expected": "DE",
            "country_matches": False,
        },
        {},
    ],
)
def test_inconsistent_geolocation_result_cannot_be_healthy(details):
    orchestrator, checkers = make_orchestrator()
    checkers["geolocation"].details = details

    report = run(orchestrator)

    assert report.outcome == ValidationOutcome.REJECTED
    assert report.checks[-1].status == CheckStatus.FAILED
    assert report.checks[-1].error_code == "INVALID_GEOLOCATION_RESULT"


def test_geolocation_must_match_the_validated_exit_ip():
    orchestrator, checkers = make_orchestrator()
    checkers["geolocation"].details = {
        "exit_ip": "1.1.1.1",
        "country_detected": "DE",
        "country_expected": "DE",
        "country_matches": True,
    }

    report = run(orchestrator)

    assert report.outcome == ValidationOutcome.REJECTED
    assert report.checks[-1].status == CheckStatus.FAILED
    assert report.checks[-1].error_code == "INVALID_GEOLOCATION_RESULT"


def test_orchestrator_uses_geolocation_checker_expected_country():
    orchestrator, checkers = make_orchestrator()
    checkers["geolocation"].config = SimpleNamespace(expected_country="US")
    checkers["geolocation"].details = {
        "exit_ip": "8.8.8.8",
        "country_detected": "US",
        "country_expected": "US",
        "country_matches": True,
    }

    report = run(orchestrator)

    assert report.outcome == ValidationOutcome.HEALTHY


def test_functionality_receives_configured_probe_arguments():
    orchestrator, checkers = make_orchestrator()

    orchestrator.run(
        SimpleNamespace(id=5),
        target_host="127.0.0.1",
        target_port=9000,
        payload=b"request",
        expected_response=b"response",
    )

    args, kwargs = checkers["functionality"].calls[0]
    assert args[0].id == 5
    assert kwargs == {
        "target_host": "127.0.0.1",
        "target_port": 9000,
        "payload": b"request",
        "expected_response": b"response",
    }


def test_checker_must_return_check_result():
    class InvalidChecker:
        def check(self, *args, **kwargs):
            return object()

    valid = FakeChecker("protocol")
    orchestrator = ValidationOrchestrator(
        connectivity_checker=InvalidChecker(),
        protocol_checker=valid,
        functionality_checker=FakeChecker("functionality"),
        exit_ip_checker=FakeChecker("exit_ip"),
        geolocation_checker=FakeChecker("geolocation"),
    )

    with pytest.raises(TypeError, match="CheckResult"):
        run(orchestrator)


def test_checker_stage_must_match_expected_stage():
    class WrongStageChecker:
        def check(self, *args, **kwargs):
            return CheckResult(stage="unexpected", status=CheckStatus.PASSED)

    orchestrator = ValidationOrchestrator(
        connectivity_checker=WrongStageChecker(),
        protocol_checker=FakeChecker("protocol"),
        functionality_checker=FakeChecker("functionality"),
        exit_ip_checker=FakeChecker("exit_ip"),
        geolocation_checker=FakeChecker("geolocation"),
    )

    with pytest.raises(ValueError, match="unexpected stage"):
        run(orchestrator)


def test_checker_without_check_method_is_rejected():
    with pytest.raises(TypeError, match="callable check"):
        ValidationOrchestrator(
            connectivity_checker=object(),
            protocol_checker=FakeChecker("protocol"),
            functionality_checker=FakeChecker("functionality"),
            exit_ip_checker=FakeChecker("exit_ip"),
            geolocation_checker=FakeChecker("geolocation"),
        )


def test_report_contains_proxy_id_and_timestamps():
    orchestrator, _ = make_orchestrator()

    report = run(orchestrator)

    assert report.proxy_id == 1
    assert report.started_at
    assert report.finished_at
    assert report.started_at <= report.finished_at
