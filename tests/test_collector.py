from datetime import datetime, timezone
from threading import Barrier

import pytest

from proxy_manager.collector.collector import Collector
from proxy_manager.sources.models import (
    ProxyCandidate,
    SourceFetchResult,
)
from proxy_manager.storage.database import Database
from proxy_manager.storage.models import ProxyProtocol


def make_candidate(
    ip="91.107.179.68",
    port=10809,
):
    return ProxyCandidate(
        ip=ip,
        port=port,
        protocol=ProxyProtocol.SOCKS5,
        country="DE",
        advertised_anonymity="elite",
        advertised_latency_ms=250,
        advertised_uptime=95,
        metadata={"network_type": "hosting"},
    )


class FakeSource:
    def __init__(
        self,
        name,
        candidates=(),
        warnings=(),
        error=None,
        barrier=None,
    ):
        self.name = name
        self.url = f"https://example.com/{name}"
        self.candidates = tuple(candidates)
        self.warnings = tuple(warnings)
        self.error = error
        self.barrier = barrier

    def fetch(self):
        if self.barrier is not None:
            self.barrier.wait(timeout=5)

        if self.error is not None:
            raise self.error

        return SourceFetchResult(
            source_name=self.name,
            source_url=self.url,
            fetched_at=datetime.now(timezone.utc).isoformat(),
            candidates=self.candidates,
            warnings=self.warnings,
        )


@pytest.fixture
def db(tmp_path):
    database = Database(tmp_path / "collector-test.sqlite3")
    yield database
    database.close()


def test_collector_stores_candidates_and_source_links(db):
    source = FakeSource(
        "source-a",
        candidates=[make_candidate()],
        warnings=["One invalid record was skipped"],
    )

    report = Collector(db, [source]).collect()

    assert report.successful_sources == 1
    assert report.failed_sources == 0
    assert report.candidate_count == 1
    assert report.stored_count == 1
    assert report.warning_count == 1

    proxies = db.list_proxies()

    assert len(proxies) == 1
    assert proxies[0].ip == "91.107.179.68"
    assert proxies[0].country_expected == "DE"
    assert proxies[0].status == "discovered"

    link = db.connection.execute(
        """
        SELECT ps.name
        FROM proxy_source_links AS psl
        JOIN proxy_sources AS ps ON ps.id = psl.source_id
        WHERE psl.proxy_id = ?
        """,
        (proxies[0].id,),
    ).fetchone()

    assert link["name"] == "source-a"


def test_collector_deduplicates_candidates_across_sources(db):
    source_a = FakeSource(
        "source-a",
        candidates=[make_candidate()],
    )
    source_b = FakeSource(
        "source-b",
        candidates=[make_candidate()],
    )

    report = Collector(db, [source_a, source_b]).collect()

    assert report.successful_sources == 2
    assert report.candidate_count == 2
    assert report.stored_count == 2

    # One proxy record, linked to both sources.
    assert len(db.list_proxies()) == 1

    links = db.connection.execute(
        "SELECT COUNT(*) FROM proxy_source_links"
    ).fetchone()[0]

    assert links == 2


def test_failed_source_does_not_block_other_sources(db):
    broken = FakeSource(
        "broken-source",
        error=RuntimeError("simulated source failure"),
    )
    working = FakeSource(
        "working-source",
        candidates=[make_candidate()],
    )

    report = Collector(db, [broken, working]).collect()

    assert report.successful_sources == 1
    assert report.failed_sources == 1
    assert report.stored_count == 1

    failed = report.sources[0]
    assert failed.source_name == "broken-source"
    assert failed.success is False
    assert "simulated source failure" in failed.error

    source_row = db.connection.execute(
        """
        SELECT last_fetch_at, last_success_at, last_error
        FROM proxy_sources
        WHERE name = ?
        """,
        ("broken-source",),
    ).fetchone()

    assert source_row["last_fetch_at"] is not None
    assert source_row["last_success_at"] is None
    assert "simulated source failure" in source_row["last_error"]

    assert len(db.list_proxies()) == 1


def test_collector_continues_after_invalid_candidate(db):
    invalid = ProxyCandidate(
        ip="127.0.0.1",
        port=1080,
        protocol=ProxyProtocol.SOCKS5,
        country="DE",
    )

    source = FakeSource(
        "source-a",
        candidates=[
            invalid,
            make_candidate(),
        ],
    )

    report = Collector(db, [source]).collect()

    assert report.successful_sources == 1
    assert report.candidate_count == 2
    assert report.stored_count == 1
    assert len(report.sources[0].warnings) == 1
    assert len(db.list_proxies()) == 1


def test_sources_are_fetched_concurrently(db):
    barrier = Barrier(2)

    source_a = FakeSource(
        "source-a",
        candidates=[make_candidate()],
        barrier=barrier,
    )
    source_b = FakeSource(
        "source-b",
        candidates=[
            make_candidate(ip="91.107.179.69", port=10810)
        ],
        barrier=barrier,
    )

    report = Collector(
        db,
        [source_a, source_b],
        max_workers=2,
    ).collect()

    assert report.successful_sources == 2
    assert report.stored_count == 2
    assert len(db.list_proxies()) == 2


def test_collector_rejects_duplicate_source_names(db):
    source_a = FakeSource("same-source")
    source_b = FakeSource("same-source")

    with pytest.raises(ValueError, match="unique"):
        Collector(db, [source_a, source_b])


def test_collector_rejects_invalid_worker_count(db):
    source = FakeSource("source-a")

    with pytest.raises(ValueError, match="max_workers"):
        Collector(db, [source], max_workers=0)


def test_database_operational_error_is_not_swallowed(tmp_path):
    import sqlite3

    import pytest

    from proxy_manager.storage.database import Database

    database = Database(tmp_path / "collector-db-error.sqlite3")
    database.initialize()

    try:
        candidate = make_candidate()
        source = FakeSource(
            "source-db-error",
            candidates=[candidate],
        )

        def fail_add_proxy(**kwargs):
            raise sqlite3.OperationalError(
                "database is unavailable"
            )

        database.add_proxy = fail_add_proxy

        with pytest.raises(sqlite3.OperationalError):
            Collector(database, [source]).collect()
    finally:
        database.close()
