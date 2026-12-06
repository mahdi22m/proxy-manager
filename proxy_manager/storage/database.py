import ipaddress
import sqlite3
from contextlib import contextmanager
from pathlib import Path

from proxy_manager.storage.models import Proxy, ProxyStatus, ProxyTest


SCHEMA = """
CREATE TABLE IF NOT EXISTS proxies (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip TEXT NOT NULL,
    port INTEGER NOT NULL CHECK(port BETWEEN 1 AND 65535),
    protocol TEXT NOT NULL CHECK(protocol IN ('socks5', 'socks4', 'http', 'https')),
    country_expected TEXT,
    country_detected TEXT,
    exit_ip TEXT,
    status TEXT NOT NULL DEFAULT 'discovered'
        CHECK(status IN (
            'discovered', 'pending', 'reachable', 'protocol_valid',
            'degraded', 'geo_unverified', 'healthy', 'quarantined',
            'rejected', 'expired'
        )),
    score REAL CHECK(score IS NULL OR (score >= 0 AND score <= 100)),
    first_seen_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_seen_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_tested_at TEXT,
    UNIQUE(ip, port, protocol)
);

CREATE TABLE IF NOT EXISTS proxy_sources (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    url TEXT,
    enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0, 1)),
    last_fetch_at TEXT,
    last_success_at TEXT,
    last_error TEXT
);

CREATE TABLE IF NOT EXISTS proxy_source_links (
    proxy_id INTEGER NOT NULL REFERENCES proxies(id) ON DELETE CASCADE,
    source_id INTEGER NOT NULL REFERENCES proxy_sources(id) ON DELETE CASCADE,
    first_seen_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_seen_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY(proxy_id, source_id)
);

CREATE TABLE IF NOT EXISTS proxy_tests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    proxy_id INTEGER NOT NULL REFERENCES proxies(id) ON DELETE CASCADE,
    test_type TEXT NOT NULL,
    success INTEGER NOT NULL CHECK(success IN (0, 1)),
    status TEXT NOT NULL DEFAULT 'failed'
        CHECK(status IN ('not_run', 'passed', 'failed', 'skipped')),
    latency_ms REAL,
    error_code TEXT,
    error_message TEXT,
    tested_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_proxies_status
    ON proxies(status);

CREATE INDEX IF NOT EXISTS idx_proxy_tests_proxy_date
    ON proxy_tests(proxy_id, tested_at);

CREATE INDEX IF NOT EXISTS idx_proxy_sources_source
    ON proxy_source_links(source_id);
"""


class Database:
    def __init__(self, path: str | Path = "data/proxies.sqlite3"):
        self.path = str(path)

        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)

        self.connection = sqlite3.connect(
            self.path,
            timeout=10,
        )
        self.connection.row_factory = sqlite3.Row
        self.connection.execute("PRAGMA foreign_keys = ON")
        self.connection.execute("PRAGMA busy_timeout = 10000")

        if self.path != ":memory:":
            self.connection.execute("PRAGMA journal_mode = WAL")

        self.initialize()

    def initialize(self):
        self.connection.executescript(SCHEMA)

        # Additive migration for databases created before test status existed.
        columns = {
            row["name"]
            for row in self.connection.execute(
                "PRAGMA table_info(proxy_tests)"
            ).fetchall()
        }

        if "status" not in columns:
            self.connection.execute(
                """
                ALTER TABLE proxy_tests
                ADD COLUMN status TEXT NOT NULL DEFAULT 'failed'
                CHECK(status IN ('not_run', 'passed', 'failed', 'skipped'))
                """
            )
            self.connection.execute(
                """
                UPDATE proxy_tests
                SET status = CASE WHEN success = 1 THEN 'passed' ELSE 'failed' END
                """
            )

        self.connection.commit()

    @contextmanager
    def transaction(self):
        try:
            self.connection.execute("BEGIN")
            yield self.connection
            self.connection.commit()
        except Exception:
            self.connection.rollback()
            raise

    @staticmethod
    def validate_proxy(ip: str, port: int, protocol: str):
        try:
            address = ipaddress.ip_address(ip)
        except ValueError as exc:
            raise ValueError(f"Invalid IP address: {ip}") from exc

        if not isinstance(port, int) or isinstance(port, bool):
            raise ValueError("Port must be an integer")

        if not 1 <= port <= 65535:
            raise ValueError("Port must be between 1 and 65535")

        allowed = {"socks5", "socks4", "http", "https"}
        if protocol not in allowed:
            raise ValueError(f"Unsupported protocol: {protocol}")

        return str(address)

    def add_source(self, name: str, url: str | None = None) -> int:
        if not name or not name.strip():
            raise ValueError("Source name cannot be empty")

        with self.transaction() as conn:
            conn.execute(
                """
                INSERT INTO proxy_sources(name, url)
                VALUES (?, ?)
                ON CONFLICT(name) DO UPDATE SET
                    url = COALESCE(excluded.url, proxy_sources.url)
                """,
                (name.strip(), url),
            )
            row = conn.execute(
                "SELECT id FROM proxy_sources WHERE name = ?",
                (name.strip(),),
            ).fetchone()

        return row["id"]

    def update_source_fetch(
        self,
        source_id: int,
        fetched_at: str,
        success: bool,
        error: str | None = None,
    ):
        if isinstance(source_id, bool) or not isinstance(source_id, int) or source_id <= 0:
            raise ValueError("source_id must be a positive integer")

        if not isinstance(fetched_at, str) or not fetched_at.strip():
            raise ValueError("fetched_at cannot be empty")

        if not isinstance(success, bool):
            raise ValueError("success must be a boolean")

        if error is not None and not isinstance(error, str):
            raise ValueError("error must be a string or None")

        if success:
            error = None
        elif error is None:
            error = "Source fetch failed"

        if error is not None:
            error = error[:500]

        with self.transaction() as conn:
            cursor = conn.execute(
                """
                UPDATE proxy_sources
                SET
                    last_fetch_at = ?,
                    last_success_at = CASE
                        WHEN ? = 1 THEN ?
                        ELSE last_success_at
                    END,
                    last_error = ?
                WHERE id = ?
                """,
                (fetched_at, int(success), fetched_at, error, source_id),
            )

            if cursor.rowcount != 1:
                raise ValueError(f"Unknown source ID: {source_id}")

    def add_proxy(
        self,
        ip: str,
        port: int,
        protocol: str,
        country_expected: str | None = None,
        source_id: int | None = None,
    ) -> int:
        ip = self.validate_proxy(ip, port, protocol)

        if country_expected is not None:
            country_expected = country_expected.strip().upper()
            if len(country_expected) != 2 or not country_expected.isalpha():
                raise ValueError("Country must be a two-letter ISO code")

        with self.transaction() as conn:
            conn.execute(
                """
                INSERT INTO proxies(ip, port, protocol, country_expected)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(ip, port, protocol) DO UPDATE SET
                    last_seen_at = CURRENT_TIMESTAMP,
                    country_expected = COALESCE(
                        excluded.country_expected,
                        proxies.country_expected
                    )
                """,
                (ip, port, protocol, country_expected),
            )

            row = conn.execute(
                """
                SELECT id FROM proxies
                WHERE ip = ? AND port = ? AND protocol = ?
                """,
                (ip, port, protocol),
            ).fetchone()

            proxy_id = row["id"]

            if source_id is not None:
                conn.execute(
                    """
                    INSERT INTO proxy_source_links(proxy_id, source_id)
                    VALUES (?, ?)
                    ON CONFLICT(proxy_id, source_id) DO UPDATE SET
                        last_seen_at = CURRENT_TIMESTAMP
                    """,
                    (proxy_id, source_id),
                )

        return proxy_id

    def get_proxy(self, proxy_id: int) -> Proxy | None:
        row = self.connection.execute(
            "SELECT * FROM proxies WHERE id = ?",
            (proxy_id,),
        ).fetchone()

        return Proxy(**dict(row)) if row else None

    def list_proxies(self, status: str | None = None) -> list[Proxy]:
        if status is None:
            rows = self.connection.execute(
                "SELECT * FROM proxies ORDER BY id"
            ).fetchall()
        else:
            rows = self.connection.execute(
                "SELECT * FROM proxies WHERE status = ? ORDER BY id",
                (status,),
            ).fetchall()

        return [Proxy(**dict(row)) for row in rows]

    def update_status(self, proxy_id: int, status: ProxyStatus | str):
        status = str(status)

        with self.transaction() as conn:
            cursor = conn.execute(
                """
                UPDATE proxies
                SET status = ?
                WHERE id = ?
                """,
                (status, proxy_id),
            )

            if cursor.rowcount == 0:
                raise ValueError(f"Proxy not found: {proxy_id}")

    def record_test(
        self,
        proxy_id: int,
        test_type: str,
        success: bool,
        latency_ms: float | None = None,
        error_code: str | None = None,
        error_message: str | None = None,
        status: str | None = None,
        tested_at: str | None = None,
    ) -> int:
        if not isinstance(test_type, str) or not test_type.strip():
            raise ValueError("Test type must be a non-empty string")

        if not isinstance(success, bool):
            raise ValueError("Success must be a boolean")

        if status is None:
            status = "passed" if success else "failed"

        if status not in {"not_run", "passed", "failed", "skipped"}:
            raise ValueError("Invalid test status")

        if success != (status == "passed"):
            raise ValueError("success must be true exactly when status is passed")

        if tested_at is not None:
            if not isinstance(tested_at, str) or not tested_at.strip():
                raise ValueError("tested_at must be a non-empty string or None")

        if latency_ms is not None:
            import math

            if (
                isinstance(latency_ms, bool)
                or not isinstance(latency_ms, (int, float))
                or not math.isfinite(latency_ms)
                or latency_ms < 0
            ):
                raise ValueError("Latency must be a finite non-negative number")

        with self.transaction() as conn:
            exists = conn.execute(
                "SELECT 1 FROM proxies WHERE id = ?",
                (proxy_id,),
            ).fetchone()

            if exists is None:
                raise ValueError(f"Proxy not found: {proxy_id}")

            cursor = conn.execute(
                """
                INSERT INTO proxy_tests(
                    proxy_id, test_type, success, status, latency_ms,
                    error_code, error_message, tested_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, COALESCE(?, CURRENT_TIMESTAMP))
                """,
                (
                    proxy_id,
                    test_type.strip(),
                    int(success),
                    status,
                    latency_ms,
                    error_code,
                    error_message,
                    tested_at,
                ),
            )

            conn.execute(
                """
                UPDATE proxies
                SET last_tested_at = CURRENT_TIMESTAMP
                WHERE id = ?
                """,
                (proxy_id,),
            )

            return cursor.lastrowid

    def save_validation_report(self, report) -> None:
        """Persist a complete validation report and proxy state atomically."""
        from proxy_manager.validator.models import (
            CheckStatus,
            ValidationOutcome,
            ValidationReport,
        )

        if not isinstance(report, ValidationReport):
            raise TypeError("report must be a ValidationReport")

        status_by_outcome = {
            ValidationOutcome.HEALTHY: ProxyStatus.HEALTHY,
            ValidationOutcome.DEGRADED: ProxyStatus.DEGRADED,
            ValidationOutcome.GEO_UNVERIFIED: ProxyStatus.GEO_UNVERIFIED,
            ValidationOutcome.REJECTED: ProxyStatus.REJECTED,
            ValidationOutcome.INCONCLUSIVE: ProxyStatus.DEGRADED,
        }
        proxy_status = status_by_outcome[report.outcome]

        exit_ip = None
        country_detected = None

        for check in report.checks:
            if check.stage == "exit_ip" and check.status == CheckStatus.PASSED:
                candidate_ip = check.details.get("exit_ip")
                if isinstance(candidate_ip, str):
                    try:
                        address = ipaddress.ip_address(candidate_ip.strip())
                        if address.is_global and not address.is_reserved:
                            exit_ip = str(address)
                    except ValueError:
                        pass

            if check.stage == "geolocation":
                candidate_country = check.details.get("country_detected")
                if (
                    isinstance(candidate_country, str)
                    and len(candidate_country.strip()) == 2
                    and candidate_country.strip().isascii()
                    and candidate_country.strip().isalpha()
                ):
                    country_detected = candidate_country.strip().upper()

        with self.transaction() as conn:
            exists = conn.execute(
                "SELECT 1 FROM proxies WHERE id = ?",
                (report.proxy_id,),
            ).fetchone()

            if exists is None:
                raise ValueError(f"Proxy not found: {report.proxy_id}")

            for check in report.checks:
                check_status = str(check.status)
                success = check.status == CheckStatus.PASSED

                conn.execute(
                    """
                    INSERT INTO proxy_tests(
                        proxy_id, test_type, success, status, latency_ms,
                        error_code, error_message, tested_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        report.proxy_id,
                        check.stage,
                        int(success),
                        check_status,
                        check.latency_ms,
                        check.error_code,
                        check.error_message,
                        report.finished_at,
                    ),
                )

            conn.execute(
                """
                UPDATE proxies
                SET status = ?,
                    exit_ip = ?,
                    country_detected = ?,
                    last_tested_at = ?
                WHERE id = ?
                """,
                (
                    str(proxy_status),
                    exit_ip,
                    country_detected,
                    report.finished_at,
                    report.proxy_id,
                ),
            )

    def list_tests(self, proxy_id: int) -> list[ProxyTest]:
        rows = self.connection.execute(
            """
            SELECT * FROM proxy_tests
            WHERE proxy_id = ?
            ORDER BY id
            """,
            (proxy_id,),
        ).fetchall()

        return [
            ProxyTest(
                id=row["id"],
                proxy_id=row["proxy_id"],
                test_type=row["test_type"],
                success=bool(row["success"]),
                latency_ms=row["latency_ms"],
                error_code=row["error_code"],
                error_message=row["error_message"],
                tested_at=row["tested_at"],
                status=row["status"],
            )
            for row in rows
        ]

    def close(self):
        self.connection.close()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self.close()
