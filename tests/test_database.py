from datetime import datetime, timezone

import pytest

from proxy_manager.storage.database import Database
from proxy_manager.storage.models import ProxyStatus


@pytest.fixture
def db():
    database = Database(":memory:")
    yield database
    database.close()


def test_add_proxy(db):
    proxy_id = db.add_proxy(
        "91.107.179.68",
        10809,
        "socks5",
        "DE",
    )

    proxy = db.get_proxy(proxy_id)

    assert proxy is not None
    assert proxy.ip == "91.107.179.68"
    assert proxy.port == 10809
    assert proxy.protocol == "socks5"
    assert proxy.country_expected == "DE"
    assert proxy.status == "discovered"


def test_duplicate_proxy_is_not_created(db):
    first_id = db.add_proxy("8.8.8.8", 1080, "socks5", "DE")
    second_id = db.add_proxy("8.8.8.8", 1080, "socks5", "DE")

    assert first_id == second_id
    assert len(db.list_proxies()) == 1


def test_same_ip_different_port_is_allowed(db):
    first_id = db.add_proxy("8.8.8.8", 1080, "socks5")
    second_id = db.add_proxy("8.8.8.8", 1081, "socks5")

    assert first_id != second_id
    assert len(db.list_proxies()) == 2


def test_same_endpoint_different_protocol_is_allowed(db):
    first_id = db.add_proxy("8.8.8.8", 1080, "socks5")
    second_id = db.add_proxy("8.8.8.8", 1080, "http")

    assert first_id != second_id


@pytest.mark.parametrize(
    ("ip", "port", "protocol"),
    [
        ("not-an-ip", 1080, "socks5"),
        ("8.8.8.8", 0, "socks5"),
        ("8.8.8.8", 65536, "socks5"),
        ("8.8.8.8", 1080, "unknown"),
        ("8.8.8.8", True, "socks5"),
    ],
)
def test_invalid_proxy_is_rejected(db, ip, port, protocol):
    with pytest.raises(ValueError):
        db.add_proxy(ip, port, protocol)


def test_duplicate_from_another_source_preserves_proxy(db):
    source_a = db.add_source("source-a")
    source_b = db.add_source("source-b")

    first_id = db.add_proxy(
        "1.1.1.1", 1080, "socks5", "DE", source_a
    )
    second_id = db.add_proxy(
        "1.1.1.1", 1080, "socks5", "DE", source_b
    )

    assert first_id == second_id

    links = db.connection.execute(
        "SELECT COUNT(*) FROM proxy_source_links WHERE proxy_id = ?",
        (first_id,),
    ).fetchone()[0]

    assert links == 2


def test_source_is_not_duplicated(db):
    first_id = db.add_source("proxifly", "https://example.com/a")
    second_id = db.add_source("proxifly", "https://example.com/b")

    assert first_id == second_id

    row = db.connection.execute(
        "SELECT url FROM proxy_sources WHERE id = ?",
        (first_id,),
    ).fetchone()

    assert row["url"] == "https://example.com/b"


def test_update_proxy_status(db):
    proxy_id = db.add_proxy("1.1.1.1", 1080, "socks5")

    db.update_status(proxy_id, ProxyStatus.HEALTHY)

    assert db.get_proxy(proxy_id).status == "healthy"


def test_invalid_status_is_rejected_by_database(db):
    proxy_id = db.add_proxy("1.1.1.1", 1080, "socks5")

    with pytest.raises(Exception):
        db.update_status(proxy_id, "unknown-status")

    assert db.get_proxy(proxy_id).status == "discovered"


def test_record_test_history(db):
    proxy_id = db.add_proxy("1.1.1.1", 1080, "socks5")

    db.record_test(
        proxy_id=proxy_id,
        test_type="https",
        success=True,
        latency_ms=125.5,
    )

    db.record_test(
        proxy_id=proxy_id,
        test_type="https",
        success=False,
        error_code="timeout",
        error_message="Connection timed out",
    )

    tests = db.list_tests(proxy_id)

    assert len(tests) == 2
    assert tests[0].success is True
    assert tests[0].latency_ms == 125.5
    assert tests[1].success is False
    assert tests[1].error_code == "timeout"


def test_test_history_requires_existing_proxy(db):
    with pytest.raises(ValueError):
        db.record_test(
            proxy_id=999,
            test_type="https",
            success=False,
        )


def test_filter_proxies_by_status(db):
    first_id = db.add_proxy("1.1.1.1", 1080, "socks5")
    db.add_proxy("8.8.8.8", 1080, "socks5")

    db.update_status(first_id, ProxyStatus.HEALTHY)

    healthy = db.list_proxies(status="healthy")

    assert len(healthy) == 1
    assert healthy[0].id == first_id


def test_country_code_validation(db):
    with pytest.raises(ValueError):
        db.add_proxy(
            "1.1.1.1",
            1080,
            "socks5",
            "Germany",
        )


def test_status_update_does_not_change_last_tested_at(db):
    proxy_id = db.add_proxy("1.1.1.1", 1080, "socks5")
    db.update_status(proxy_id, ProxyStatus.HEALTHY)
    assert db.get_proxy(proxy_id).last_tested_at is None


def test_record_test_updates_last_tested_at(db):
    proxy_id = db.add_proxy("1.1.1.1", 1080, "socks5")
    db.record_test(proxy_id, "connectivity", True, latency_ms=120)
    assert db.get_proxy(proxy_id).last_tested_at is not None


@pytest.mark.parametrize("success", [1, 0, "yes", None])
def test_record_test_rejects_non_boolean_success(db, success):
    proxy_id = db.add_proxy("1.1.1.1", 1080, "socks5")
    with pytest.raises(ValueError):
        db.record_test(proxy_id, "connectivity", success)


@pytest.mark.parametrize("latency", [-1, float("inf"), float("nan"), True, "120"])
def test_record_test_rejects_invalid_latency(db, latency):
    proxy_id = db.add_proxy("1.1.1.1", 1080, "socks5")
    with pytest.raises(ValueError):
        db.record_test(proxy_id, "connectivity", True, latency_ms=latency)


def test_database_persistence_after_reopen(tmp_path):
    database_path = tmp_path / "persistent.sqlite3"

    with Database(database_path) as database:
        source_id = database.add_source("test-source", "https://example.com")
        proxy_id = database.add_proxy(
            "1.1.1.1", 1080, "socks5", "DE", source_id
        )
        database.record_test(proxy_id, "connectivity", True, latency_ms=100)

    with Database(database_path) as database:
        proxy = database.get_proxy(proxy_id)
        assert proxy is not None
        assert proxy.ip == "1.1.1.1"
        assert proxy.country_expected == "DE"
        assert proxy.last_tested_at is not None
        assert len(database.list_tests(proxy_id)) == 1


def test_deleting_proxy_cascades_dependent_records(db):
    source_id = db.add_source("test-source")
    proxy_id = db.add_proxy("1.1.1.1", 1080, "socks5", source_id=source_id)
    db.record_test(proxy_id, "connectivity", True)

    with db.transaction() as conn:
        conn.execute("DELETE FROM proxies WHERE id = ?", (proxy_id,))

    assert db.get_proxy(proxy_id) is None
    assert db.list_tests(proxy_id) == []
    link_count = db.connection.execute(
        "SELECT COUNT(*) FROM proxy_source_links WHERE proxy_id = ?",
        (proxy_id,),
    ).fetchone()[0]
    assert link_count == 0


def test_transaction_rolls_back_on_error(db):
    with pytest.raises(RuntimeError):
        with db.transaction() as conn:
            conn.execute(
                "INSERT INTO proxy_sources(name) VALUES ('temporary-source')"
            )
            raise RuntimeError("force rollback")

    row = db.connection.execute(
        "SELECT id FROM proxy_sources WHERE name = 'temporary-source'"
    ).fetchone()
    assert row is None


from proxy_manager.validator.models import (
    CheckResult,
    CheckStatus,
    ValidationOutcome,
    ValidationReport,
)


def make_validation_report(proxy_id, *, outcome=ValidationOutcome.HEALTHY):
    checks = [
        CheckResult("connectivity", CheckStatus.PASSED, latency_ms=20),
        CheckResult("protocol", CheckStatus.PASSED, latency_ms=15),
        CheckResult("functionality", CheckStatus.PASSED, latency_ms=80),
    ]

    if outcome == ValidationOutcome.HEALTHY:
        checks.extend([
            CheckResult(
                "exit_ip",
                CheckStatus.PASSED,
                latency_ms=100,
                details={"exit_ip": "1.1.1.1"},
            ),
            CheckResult(
                "geolocation",
                CheckStatus.PASSED,
                latency_ms=30,
                details={
                    "exit_ip": "1.1.1.1",
                    "country_detected": "DE",
                    "country_expected": "DE",
                    "country_matches": True,
                },
            ),
        ])
    else:
        checks.extend([
            CheckResult(
                "exit_ip",
                CheckStatus.SKIPPED,
                error_code="DEPENDENCY_NOT_PASSED",
            ),
            CheckResult(
                "geolocation",
                CheckStatus.SKIPPED,
                error_code="DEPENDENCY_NOT_PASSED",
            ),
        ])

    now = datetime.now(timezone.utc).isoformat()
    return ValidationReport(
        proxy_id=proxy_id,
        started_at=now,
        finished_at=now,
        checks=tuple(checks),
        outcome=outcome,
    )


def test_save_validation_report_persists_all_stages(db):
    proxy_id = db.add_proxy("1.1.1.1", 1080, "socks5", "DE")
    report = make_validation_report(proxy_id)

    db.save_validation_report(report)

    proxy = db.get_proxy(proxy_id)
    tests = db.list_tests(proxy_id)

    assert proxy.status == "healthy"
    assert proxy.exit_ip == "1.1.1.1"
    assert proxy.country_detected == "DE"
    assert proxy.last_tested_at == report.finished_at

    assert [item.test_type for item in tests] == [
        "connectivity",
        "protocol",
        "functionality",
        "exit_ip",
        "geolocation",
    ]
    assert all(item.status == "passed" for item in tests)
    assert all(item.success is True for item in tests)


def test_save_validation_report_preserves_skipped_status(db):
    proxy_id = db.add_proxy("8.8.8.8", 1080, "socks5", "DE")
    report = make_validation_report(
        proxy_id,
        outcome=ValidationOutcome.GEO_UNVERIFIED,
    )

    db.save_validation_report(report)

    proxy = db.get_proxy(proxy_id)
    tests = db.list_tests(proxy_id)

    assert proxy.status == "geo_unverified"
    assert tests[-2].status == "skipped"
    assert tests[-1].status == "skipped"
    assert tests[-2].success is False
    assert tests[-1].success is False


def test_save_validation_report_rolls_back_everything_on_failure(db):
    proxy_id = db.add_proxy("9.9.9.9", 1080, "socks5", "DE")
    report = make_validation_report(proxy_id)

    db.connection.execute(
        """
        CREATE TRIGGER reject_geolocation_test
        BEFORE INSERT ON proxy_tests
        WHEN NEW.test_type = 'geolocation'
        BEGIN
            SELECT RAISE(ABORT, 'simulated persistence failure');
        END
        """
    )
    db.connection.commit()

    with pytest.raises(Exception, match="simulated persistence failure"):
        db.save_validation_report(report)

    proxy = db.get_proxy(proxy_id)

    assert proxy.status == "discovered"
    assert proxy.exit_ip is None
    assert proxy.country_detected is None
    assert proxy.last_tested_at is None
    assert db.list_tests(proxy_id) == []


def test_save_validation_report_rejects_unknown_proxy(db):
    report = make_validation_report(999)

    with pytest.raises(ValueError, match="Proxy not found"):
        db.save_validation_report(report)

    assert db.connection.execute(
        "SELECT COUNT(*) FROM proxy_tests"
    ).fetchone()[0] == 0
