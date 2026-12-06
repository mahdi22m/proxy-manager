from dataclasses import dataclass, field
from enum import StrEnum
import math
from typing import Mapping


class CheckStatus(StrEnum):
    NOT_RUN = "not_run"
    PASSED = "passed"
    FAILED = "failed"
    SKIPPED = "skipped"


class ValidationOutcome(StrEnum):
    HEALTHY = "healthy"
    DEGRADED = "degraded"
    GEO_UNVERIFIED = "geo_unverified"
    REJECTED = "rejected"
    INCONCLUSIVE = "inconclusive"


@dataclass(frozen=True)
class CheckResult:
    stage: str
    status: CheckStatus
    latency_ms: float | None = None
    error_code: str | None = None
    error_message: str | None = None
    details: Mapping[str, object] = field(default_factory=dict)

    def __post_init__(self):
        if not isinstance(self.stage, str) or not self.stage.strip():
            raise ValueError("Stage must be a non-empty string")

        if not isinstance(self.status, CheckStatus):
            raise ValueError("Invalid check status")

        if self.latency_ms is not None:
            if (
                isinstance(self.latency_ms, bool)
                or not isinstance(self.latency_ms, (int, float))
                or not math.isfinite(self.latency_ms)
                or self.latency_ms < 0
            ):
                raise ValueError("Latency must be finite and non-negative")

        for name, value in (
            ("error_code", self.error_code),
            ("error_message", self.error_message),
        ):
            if value is not None and not isinstance(value, str):
                raise ValueError(f"{name} must be a string or None")

        if not isinstance(self.details, Mapping):
            raise ValueError("Details must be a mapping")


@dataclass(frozen=True)
class ValidationReport:
    proxy_id: int
    started_at: str
    finished_at: str
    checks: tuple[CheckResult, ...]
    outcome: ValidationOutcome

    def __post_init__(self):
        if (
            isinstance(self.proxy_id, bool)
            or not isinstance(self.proxy_id, int)
            or self.proxy_id <= 0
        ):
            raise ValueError("proxy_id must be a positive integer")

        for name, value in (
            ("started_at", self.started_at),
            ("finished_at", self.finished_at),
        ):
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{name} must be a non-empty string")

        if not isinstance(self.checks, tuple):
            raise ValueError("checks must be a tuple")

        if not all(isinstance(item, CheckResult) for item in self.checks):
            raise ValueError("Every check must be a CheckResult")

        stages = [item.stage for item in self.checks]
        if len(stages) != len(set(stages)):
            raise ValueError("Duplicate validation stage")

        if not isinstance(self.outcome, ValidationOutcome):
            raise ValueError("Invalid validation outcome")

    @property
    def successful_checks(self) -> int:
        return sum(
            item.status == CheckStatus.PASSED
            for item in self.checks
        )

    @property
    def failed_checks(self) -> int:
        return sum(
            item.status == CheckStatus.FAILED
            for item in self.checks
        )

    @property
    def completed_checks(self) -> int:
        return sum(
            item.status in (CheckStatus.PASSED, CheckStatus.FAILED)
            for item in self.checks
        )
