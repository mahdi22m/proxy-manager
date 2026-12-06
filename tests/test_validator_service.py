import pytest

from proxy_manager.storage.database import Database
from proxy_manager.validator.models import (
    CheckResult,
    CheckStatus,
    ValidationOutcome,
    ValidationReport,
)
from proxy_manager.validator.service import ValidationService


class FakeOrchestrator:
    def __init__(self, report=None, error=None):
        self.report = report
        self.error = error
        self.calls = []

    def run(self, proxy, **kwargs):
        self.calls.append((proxy, kwargs))
        if self.error is not None:
            raise self.error
        return self.report


def make_report(proxy_id):
    now = "2026-12-06T12:00:00+00:00"
    return ValidationReport(
        proxy_id=proxy_id,
        started_at=now,
        finished_at=now,
        checks=(
            CheckResult("connectivity", CheckStatus.FAILED),
        ),
        outcome=ValidationOutcome.REJECTED,
    )


@pytest.fixture
def db():
    database = Database(":memory:")
    yield database
    database.close()


def test_service_runs_orchestrator_and_persists_report(db):
    proxy_id = db.add_proxy("1.1.1.1", 1080, "socks5", "DE")
    report = make_report(proxy_id)
    orchestrator = FakeOrchestrator(report=report)
    service = ValidationService(database=db, orchestrator=orchestrator)

    result = service.run(
        proxy_id,
        target_port=443,
        target_host="127.0.0.1",
        payload=b"hello",
        expected_response=b"world",
    )

    assert result is report
    assert len(orchestrator.calls) == 1

    proxy, kwargs = orchestrator.calls[0]
    assert proxy.id == proxy_id
    assert kwargs == {
        "target_port": 443,
        "target_host": "127.0.0.1",
        "payload": b"hello",
        "expected_response": b"world",
    }

    updated = db.get_proxy(proxy_id)
    assert updated.status == "rejected"
    tests = db.list_tests(proxy_id)
    assert len(tests) == 1
    assert tests[0].test_type == "connectivity"
    assert tests[0].status == "failed"


def test_service_rejects_unknown_proxy_without_running_orchestrator(db):
    orchestrator = FakeOrchestrator(report=make_report(999))
    service = ValidationService(database=db, orchestrator=orchestrator)

    with pytest.raises(ValueError, match="Proxy not found"):
        service.run(999, target_port=443)

    assert orchestrator.calls == []


@pytest.mark.parametrize("proxy_id", [0, -1, True, "1", None])
def test_service_rejects_invalid_proxy_id(db, proxy_id):
    orchestrator = FakeOrchestrator(report=make_report(1))
    service = ValidationService(database=db, orchestrator=orchestrator)

    with pytest.raises(ValueError, match="proxy_id"):
        service.run(proxy_id, target_port=443)

    assert orchestrator.calls == []


@pytest.mark.parametrize("target_port", [0, -1, 65536, True, "443"])
def test_service_rejects_invalid_target_port(db, target_port):
    proxy_id = db.add_proxy("8.8.8.8", 1080, "socks5", "DE")
    orchestrator = FakeOrchestrator(report=make_report(proxy_id))
    service = ValidationService(database=db, orchestrator=orchestrator)

    with pytest.raises(ValueError, match="target_port"):
        service.run(proxy_id, target_port=target_port)

    assert orchestrator.calls == []


def test_service_does_not_persist_when_orchestrator_raises(db):
    proxy_id = db.add_proxy("9.9.9.9", 1080, "socks5", "DE")
    orchestrator = FakeOrchestrator(error=RuntimeError("validation crashed"))
    service = ValidationService(database=db, orchestrator=orchestrator)

    with pytest.raises(RuntimeError, match="validation crashed"):
        service.run(proxy_id, target_port=443)

    assert db.get_proxy(proxy_id).status == "discovered"
    assert db.list_tests(proxy_id) == []


def test_service_rejects_report_for_another_proxy(db):
    proxy_id = db.add_proxy("1.0.0.1", 1080, "socks5", "DE")
    orchestrator = FakeOrchestrator(report=make_report(proxy_id + 100))
    service = ValidationService(database=db, orchestrator=orchestrator)

    with pytest.raises(ValueError, match="does not match"):
        service.run(proxy_id, target_port=443)

    assert db.get_proxy(proxy_id).status == "discovered"
    assert db.list_tests(proxy_id) == []


def test_service_rejects_non_report_result(db):
    proxy_id = db.add_proxy("1.0.0.2", 1080, "socks5", "DE")
    orchestrator = FakeOrchestrator(report={"proxy_id": proxy_id})
    service = ValidationService(database=db, orchestrator=orchestrator)

    with pytest.raises(TypeError, match="ValidationReport"):
        service.run(proxy_id, target_port=443)

    assert db.get_proxy(proxy_id).status == "discovered"
    assert db.list_tests(proxy_id) == []
