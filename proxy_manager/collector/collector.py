from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Iterable

from proxy_manager.sources.models import ProxySource, SourceFetchResult
from proxy_manager.sources.validation import parse_public_ip
from proxy_manager.storage.database import Database


@dataclass(frozen=True)
class SourceCollectionResult:
    source_name: str
    source_url: str
    success: bool
    fetched_at: str
    candidate_count: int
    stored_count: int
    warnings: tuple[str, ...] = ()
    error: str | None = None


@dataclass(frozen=True)
class CollectionReport:
    started_at: str
    finished_at: str
    sources: tuple[SourceCollectionResult, ...]

    @property
    def successful_sources(self) -> int:
        return sum(item.success for item in self.sources)

    @property
    def failed_sources(self) -> int:
        return sum(not item.success for item in self.sources)

    @property
    def candidate_count(self) -> int:
        return sum(item.candidate_count for item in self.sources)

    @property
    def stored_count(self) -> int:
        return sum(item.stored_count for item in self.sources)

    @property
    def warning_count(self) -> int:
        return sum(len(item.warnings) for item in self.sources)


class Collector:
    def __init__(
        self,
        database: Database,
        sources: Iterable[ProxySource],
        max_workers: int = 4,
    ):
        if (
            isinstance(max_workers, bool)
            or not isinstance(max_workers, int)
            or max_workers < 1
        ):
            raise ValueError("max_workers must be a positive integer")

        self.database = database
        self.sources = tuple(sources)
        self.max_workers = max_workers

        if not self.sources:
            raise ValueError("At least one source is required")

        names = [source.name for source in self.sources]

        if len(names) != len(set(names)):
            raise ValueError(
                "Source names must be unique within a collection run"
            )

        for source in self.sources:
            if not isinstance(source.name, str) or not source.name.strip():
                raise ValueError("Every source must have a valid name")

            if not isinstance(source.url, str) or not source.url.strip():
                raise ValueError("Every source must have a valid URL")

            if not callable(getattr(source, "fetch", None)):
                raise ValueError("Every source must implement fetch()")

    @staticmethod
    def _now() -> str:
        return datetime.now(timezone.utc).isoformat()

    def _fetch_sources(self) -> dict[str, SourceFetchResult | Exception]:
        results = {}

        with ThreadPoolExecutor(
            max_workers=min(self.max_workers, len(self.sources))
        ) as executor:
            futures = {
                executor.submit(source.fetch): source
                for source in self.sources
            }

            for future in as_completed(futures):
                source = futures[future]

                try:
                    result = future.result()

                    if result.source_name != source.name:
                        raise ValueError(
                            "Fetched source name does not match adapter name"
                        )

                    if result.source_url != source.url:
                        raise ValueError(
                            "Fetched source URL does not match adapter URL"
                        )

                    results[source.name] = result

                except Exception as exc:
                    results[source.name] = exc

        return results

    def collect(self) -> CollectionReport:
        started_at = self._now()

        # Database access remains in this thread.
        source_ids = {
            source.name: self.database.add_source(source.name, source.url)
            for source in self.sources
        }

        fetched = self._fetch_sources()
        reports = []

        # Preserve the configured source order in the report.
        for source in self.sources:
            source_id = source_ids[source.name]
            outcome = fetched[source.name]

            if isinstance(outcome, Exception):
                fetched_at = self._now()
                error = f"{type(outcome).__name__}: {outcome}"[:500]

                self.database.update_source_fetch(
                    source_id,
                    fetched_at,
                    success=False,
                    error=error,
                )

                reports.append(
                    SourceCollectionResult(
                        source_name=source.name,
                        source_url=source.url,
                        success=False,
                        fetched_at=fetched_at,
                        candidate_count=0,
                        stored_count=0,
                        error=error,
                    )
                )
                continue

            warnings = list(outcome.warnings)
            stored_count = 0

            self.database.update_source_fetch(
                source_id,
                outcome.fetched_at,
                success=True,
            )

            for index, candidate in enumerate(outcome.candidates):
                try:
                    public_ip = parse_public_ip(candidate.ip)

                    self.database.add_proxy(
                        ip=public_ip,
                        port=candidate.port,
                        protocol=candidate.protocol.value,
                        country_expected=candidate.country,
                        source_id=source_id,
                    )
                    stored_count += 1

                except (ValueError, TypeError, AttributeError) as exc:
                    warnings.append(
                        f"Candidate {index}: "
                        f"{type(exc).__name__}: {exc}"
                    )

            reports.append(
                SourceCollectionResult(
                    source_name=source.name,
                    source_url=source.url,
                    success=True,
                    fetched_at=outcome.fetched_at,
                    candidate_count=len(outcome.candidates),
                    stored_count=stored_count,
                    warnings=tuple(warnings),
                )
            )

        return CollectionReport(
            started_at=started_at,
            finished_at=self._now(),
            sources=tuple(reports),
        )
