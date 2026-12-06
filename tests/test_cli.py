import json

import pytest

from proxy_manager.cli.main import build_parser, main
from proxy_manager.storage.database import Database


@pytest.fixture
def db_path(tmp_path):
    return tmp_path / "proxies.sqlite3"


def run_cli(db_path, *args, capsys):
    result = main(["--db", str(db_path), *args])
    output = capsys.readouterr()
    return result, output


def test_status_on_empty_database(db_path, capsys):
    result, output = run_cli(db_path, "status", capsys=capsys)

    assert result == 0
    assert "Total proxies: 0" in output.out
    assert "healthy" in output.out


def test_list_on_empty_database(db_path, capsys):
    result, output = run_cli(db_path, "list", capsys=capsys)

    assert result == 0
    assert "No proxies found." in output.out


def test_list_json_returns_valid_json(db_path, capsys):
    result, output = run_cli(
        db_path, "list", "--json", capsys=capsys
    )

    assert result == 0
    assert json.loads(output.out) == []


def test_select_empty_database(db_path, capsys):
    result, output = run_cli(
        db_path, "select", capsys=capsys
    )

    assert result == 0
    assert "No eligible healthy proxies found." in output.out


def test_select_json_returns_valid_json(db_path, capsys):
    result, output = run_cli(
        db_path, "select", "--json", capsys=capsys
    )

    assert result == 0
    assert json.loads(output.out) == []


def test_list_filters_by_status_and_protocol(db_path, capsys):
    database = Database(db_path)
    try:
        database.add_proxy("1.1.1.1", 1080, "socks5")
        database.add_proxy("8.8.8.8", 8080, "http")
    finally:
        database.close()

    result, output = run_cli(
        db_path,
        "list",
        "--status",
        "discovered",
        "--protocol",
        "http",
        capsys=capsys,
    )

    assert result == 0
    assert "8.8.8.8:8080" in output.out
    assert "1.1.1.1:1080" not in output.out


def test_list_limit(db_path, capsys):
    database = Database(db_path)
    try:
        database.add_proxy("1.1.1.1", 1080, "socks5")
        database.add_proxy("8.8.8.8", 8080, "http")
    finally:
        database.close()

    result, output = run_cli(
        db_path, "list", "--limit", "1", capsys=capsys
    )

    assert result == 0
    assert "Showing 1 proxy/proxies." in output.out


def test_database_is_created_for_status(db_path, capsys):
    assert not db_path.exists()

    result, _ = run_cli(db_path, "status", capsys=capsys)

    assert result == 0
    assert db_path.exists()


def test_parser_rejects_zero_limit():
    parser = build_parser()

    with pytest.raises(SystemExit):
        parser.parse_args(["list", "--limit", "0"])


def test_parser_requires_command():
    parser = build_parser()

    with pytest.raises(SystemExit):
        parser.parse_args([])


def _install_fake_sources(monkeypatch, *, fail_scraper=False):
    from datetime import datetime, timezone

    import importlib
    cli_main = importlib.import_module("proxy_manager.cli.main")
    from proxy_manager.sources.models import ProxyCandidate, SourceFetchResult
    from proxy_manager.storage.models import ProxyProtocol

    class FakeProxifly:
        name = "proxifly"

        def __init__(self, country="DE"):
            self.url = f"https://fake.example/{country}/proxifly"

        def fetch(self):
            return SourceFetchResult(
                source_name=self.name,
                source_url=self.url,
                fetched_at=datetime.now(timezone.utc).isoformat(),
                candidates=(
                    ProxyCandidate(
                        ip="91.107.179.68",
                        port=10809,
                        protocol=ProxyProtocol.SOCKS5,
                        country="DE",
                    ),
                ),
            )

    class FakeScraper:
        name = "proxy-scraper"

        def __init__(self, country="DE", protocol="socks5"):
            self.url = f"https://fake.example/{country}/{protocol}/scraper"

        def fetch(self):
            if fail_scraper:
                raise RuntimeError("simulated scraper failure")
            return SourceFetchResult(
                source_name=self.name,
                source_url=self.url,
                fetched_at=datetime.now(timezone.utc).isoformat(),
                candidates=(
                    ProxyCandidate(
                        ip="91.107.179.69",
                        port=10810,
                        protocol=ProxyProtocol.SOCKS5,
                        country="DE",
                    ),
                ),
            )

    monkeypatch.setattr(cli_main, "ProxiflySource", FakeProxifly)
    monkeypatch.setattr(cli_main, "ProxyScraperSource", FakeScraper)


def test_collect_fetches_both_sources_and_stores_candidates(
    db_path, capsys, monkeypatch
):
    _install_fake_sources(monkeypatch)

    result, output = run_cli(db_path, "collect", capsys=capsys)

    assert result == 0
    assert "2 succeeded, 0 failed" in output.out
    assert "Candidates: 2" in output.out
    assert "Stored: 2" in output.out

    database = Database(db_path)
    try:
        assert len(database.list_proxies()) == 2
    finally:
        database.close()


def test_collect_json_reports_source_results(db_path, capsys, monkeypatch):
    _install_fake_sources(monkeypatch)

    result, output = run_cli(
        db_path, "collect", "--json", capsys=capsys
    )

    payload = json.loads(output.out)
    assert result == 0
    assert payload["successful_sources"] == 2
    assert payload["failed_sources"] == 0
    assert payload["candidate_count"] == 2
    assert len(payload["sources"]) == 2


def test_collect_continues_when_one_source_fails(
    db_path, capsys, monkeypatch
):
    _install_fake_sources(monkeypatch, fail_scraper=True)

    result, output = run_cli(db_path, "collect", capsys=capsys)

    assert result == 1
    assert "1 succeeded, 1 failed" in output.out
    assert "simulated scraper failure" in output.out

    database = Database(db_path)
    try:
        proxies = database.list_proxies()
        assert len(proxies) == 1
        assert proxies[0].ip == "91.107.179.68"
    finally:
        database.close()


def test_collect_parser_rejects_zero_workers():
    parser = build_parser()

    with pytest.raises(SystemExit):
        parser.parse_args(["collect", "--workers", "0"])

def _install_fake_validation_orchestrator(monkeypatch, *, failing_ids=()):
    from datetime import datetime
    import importlib

    cli_main = importlib.import_module("proxy_manager.cli.main")

    from proxy_manager.validator.models import (
        CheckResult,
        CheckStatus,
        ValidationOutcome,
        ValidationReport,
    )

    class FakeOrchestrator:
        def __init__(self):
            self.calls = []

        def run(self, proxy, **kwargs):
            self.calls.append((proxy.id, kwargs))

            if proxy.id in failing_ids:
                raise RuntimeError("simulated validation failure")

            now = datetime.now().astimezone().isoformat()
            return ValidationReport(
                proxy_id=proxy.id,
                started_at=now,
                finished_at=now,
                checks=(
                    CheckResult("connectivity", CheckStatus.FAILED),
                    CheckResult(
                        "protocol",
                        CheckStatus.SKIPPED,
                        error_code="DEPENDENCY_NOT_PASSED",
                    ),
                    CheckResult(
                        "functionality",
                        CheckStatus.SKIPPED,
                        error_code="DEPENDENCY_NOT_PASSED",
                    ),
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
                ),
                outcome=ValidationOutcome.REJECTED,
            )

    fake = FakeOrchestrator()

    monkeypatch.setattr(
        cli_main,
        "ValidationOrchestrator",
        lambda **kwargs: fake,
    )

    return fake


def _add_discovered_proxies(db_path, count):
    database = Database(db_path)
    try:
        ids = []
        for index in range(count):
            ids.append(
                database.add_proxy(
                    f"91.107.179.{68 + index}",
                    10809 + index,
                    "socks5",
                    "DE",
                )
            )
        return ids
    finally:
        database.close()


def test_validate_limits_candidates_and_persists_reports(
    db_path, capsys, monkeypatch
):
    proxy_ids = _add_discovered_proxies(db_path, 3)
    fake = _install_fake_validation_orchestrator(monkeypatch)

    result, output = run_cli(
        db_path,
        "validate",
        "--limit",
        "2",
        "--country",
        "de",
        "--json",
        capsys=capsys,
    )

    payload = json.loads(output.out)

    assert result == 0
    assert payload["country_expected"] == "DE"
    assert payload["limit"] == 2
    assert payload["candidates_found"] == 2
    assert payload["validated"] == 2
    assert payload["runtime_errors"] == 0
    assert [item["proxy_id"] for item in payload["reports"]] == proxy_ids[:2]

    assert [call[0] for call in fake.calls] == proxy_ids[:2]
    assert all(
        call[1] == {
            "target_port": 443,
            "target_host": "127.0.0.1",
            "payload": b"proxy-manager-probe",
            "expected_response": b"proxy-manager-probe",
        }
        for call in fake.calls
    )

    database = Database(db_path)
    try:
        proxies = [database.get_proxy(proxy_id) for proxy_id in proxy_ids]

        assert [proxy.status for proxy in proxies] == [
            "rejected",
            "rejected",
            "discovered",
        ]

        for proxy_id in proxy_ids[:2]:
            tests = database.list_tests(proxy_id)
            assert [item.test_type for item in tests] == [
                "connectivity",
                "protocol",
                "functionality",
                "exit_ip",
                "geolocation",
            ]

        assert database.list_tests(proxy_ids[2]) == []
    finally:
        database.close()


def test_validate_continues_after_runtime_error_without_partial_persistence(
    db_path, capsys, monkeypatch
):
    proxy_ids = _add_discovered_proxies(db_path, 2)
    _install_fake_validation_orchestrator(
        monkeypatch,
        failing_ids={proxy_ids[0]},
    )

    result, output = run_cli(
        db_path,
        "validate",
        "--limit",
        "2",
        "--json",
        capsys=capsys,
    )

    payload = json.loads(output.out)

    assert result == 1
    assert payload["candidates_found"] == 2
    assert payload["validated"] == 1
    assert payload["runtime_errors"] == 1

    failed, succeeded = payload["reports"]

    assert failed["proxy_id"] == proxy_ids[0]
    assert failed["error"] == "RuntimeError"
    assert failed["persisted"] is False

    assert succeeded["proxy_id"] == proxy_ids[1]
    assert succeeded["outcome"] == "rejected"

    database = Database(db_path)
    try:
        failed_proxy = database.get_proxy(proxy_ids[0])
        succeeded_proxy = database.get_proxy(proxy_ids[1])

        assert failed_proxy.status == "discovered"
        assert database.list_tests(proxy_ids[0]) == []

        assert succeeded_proxy.status == "rejected"
        assert len(database.list_tests(proxy_ids[1])) == 5
    finally:
        database.close()


def test_validate_parser_rejects_limit_above_five():
    parser = build_parser()

    with pytest.raises(SystemExit):
        parser.parse_args(["validate", "--limit", "6"])

