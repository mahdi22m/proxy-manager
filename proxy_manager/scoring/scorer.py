"""Evidence-based proxy scoring using persisted validation history."""

import ipaddress
import math
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Sequence

from proxy_manager.storage.models import Proxy, ProxyTest


@dataclass(frozen=True)
class ScoringConfig:
    max_history_per_stage: int = 20
    max_latency_ms: float = 1500.0
    freshness_half_life_seconds: int = 21600
    latency_half_life_seconds: int = 10800
    reliability_weight: float = 0.70
    latency_weight: float = 0.20
    freshness_weight: float = 0.10
    ineligible_score_cap: float = 49.0
    expected_country: str = "DE"

    def __post_init__(self):
        if (
            isinstance(self.max_history_per_stage, bool)
            or not isinstance(self.max_history_per_stage, int)
            or self.max_history_per_stage < 1
        ):
            raise ValueError("max_history_per_stage must be a positive integer")

        if (
            isinstance(self.max_latency_ms, bool)
            or not isinstance(self.max_latency_ms, (int, float))
            or not math.isfinite(self.max_latency_ms)
            or self.max_latency_ms <= 0
        ):
            raise ValueError("max_latency_ms must be finite and positive")

        if (
            isinstance(self.freshness_half_life_seconds, bool)
            or not isinstance(self.freshness_half_life_seconds, int)
            or self.freshness_half_life_seconds <= 0
        ):
            raise ValueError("freshness_half_life_seconds must be positive")

        if (
            isinstance(self.latency_half_life_seconds, bool)
            or not isinstance(self.latency_half_life_seconds, int)
            or self.latency_half_life_seconds <= 0
        ):
            raise ValueError("latency_half_life_seconds must be positive")

        weights = (
            self.reliability_weight,
            self.latency_weight,
            self.freshness_weight,
        )
        if any(
            isinstance(value, bool)
            or not isinstance(value, (int, float))
            or not math.isfinite(value)
            or value < 0
            for value in weights
        ):
            raise ValueError("Scoring weights must be finite and non-negative")

        if not math.isclose(sum(weights), 1.0, abs_tol=1e-9):
            raise ValueError("Scoring weights must sum to 1")

        if (
            isinstance(self.ineligible_score_cap, bool)
            or not isinstance(self.ineligible_score_cap, (int, float))
            or not math.isfinite(self.ineligible_score_cap)
            or not 0 <= self.ineligible_score_cap <= 100
        ):
            raise ValueError("ineligible_score_cap must be between 0 and 100")

        if (
            not isinstance(self.expected_country, str)
            or len(self.expected_country.strip()) != 2
            or not self.expected_country.strip().isascii()
            or not self.expected_country.strip().isalpha()
        ):
            raise ValueError("expected_country must be a two-letter country code")


@dataclass(frozen=True)
class ScoreResult:
    proxy_id: int
    score: float
    reliability_score: float
    latency_score: float
    freshness_score: float
    stage_success_rates: dict[str, float]
    sample_count: int
    average_latency_ms: float | None
    latest_tested_at: str | None
    eligible: bool
    reasons: tuple[str, ...]


class ProxyScorer:
    """Calculate a bounded 0-100 score from actual validation history."""

    STAGE_WEIGHTS = {
        "connectivity": 0.20,
        "protocol": 0.15,
        "functionality": 0.25,
        "exit_ip": 0.20,
        "geolocation": 0.20,
    }

    def __init__(self, config: ScoringConfig | None = None) -> None:
        self.config = config or ScoringConfig()

    @staticmethod
    def _parse_timestamp(value: str | None) -> datetime | None:
        if not isinstance(value, str) or not value.strip():
            return None
        try:
            parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
        except ValueError:
            return None

        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)

    @staticmethod
    def _is_public_ip(value: str | None) -> bool:
        if not isinstance(value, str) or not value.strip():
            return False
        try:
            address = ipaddress.ip_address(value.strip())
        except ValueError:
            return False
        return (
            address.is_global
            and not address.is_private
            and not address.is_loopback
            and not address.is_link_local
            and not address.is_multicast
            and not address.is_unspecified
            and not address.is_reserved
        )

    def score(
        self,
        proxy: Proxy,
        tests: Sequence[ProxyTest],
        *,
        now: datetime | None = None,
    ) -> ScoreResult:
        if not isinstance(proxy, Proxy):
            raise TypeError("proxy must be a Proxy")
        if not isinstance(tests, (list, tuple)):
            raise TypeError("tests must be a list or tuple")
        if not all(isinstance(item, ProxyTest) for item in tests):
            raise TypeError("every history item must be a ProxyTest")
        if any(item.proxy_id != proxy.id for item in tests):
            raise ValueError("test history contains another proxy_id")

        current_time = now or datetime.now(timezone.utc)
        if not isinstance(current_time, datetime):
            raise TypeError("now must be a datetime")
        if current_time.tzinfo is None:
            raise ValueError("now must be timezone-aware")
        current_time = current_time.astimezone(timezone.utc)

        grouped = {stage: [] for stage in self.STAGE_WEIGHTS}
        for item in tests:
            if item.test_type in grouped:
                grouped[item.test_type].append(item)

        rates: dict[str, float] = {}
        sample_count = 0

        # Sort each stage chronologically before calculating historical rates.
        for stage, history in grouped.items():
            history.sort(
                key=lambda item: (
                    self._parse_timestamp(item.tested_at)
                    or datetime.min.replace(tzinfo=timezone.utc),
                    item.id,
                )
            )
            history = history[-self.config.max_history_per_stage:]
            grouped[stage] = history
            sample_count += len(history)

            if history:
                rates[stage] = (
                    sum(item.status == "passed" and item.success for item in history)
                    / len(history)
                )
            else:
                rates[stage] = 0.0

        # A validation report stores the same tested_at timestamp for all
        # stages in that run. Only the newest timestamp batch may qualify.
        timestamped_tests = [
            (self._parse_timestamp(item.tested_at), item)
            for item in tests
            if item.test_type in self.STAGE_WEIGHTS
        ]
        valid_timestamps = [
            timestamp for timestamp, _ in timestamped_tests
            if timestamp is not None
        ]
        latest_run_timestamp = max(valid_timestamps) if valid_timestamps else None

        latest_run = (
            [
                item for timestamp, item in timestamped_tests
                if timestamp == latest_run_timestamp
            ]
            if latest_run_timestamp is not None
            else []
        )

        latest_by_stage = {stage: None for stage in self.STAGE_WEIGHTS}
        for item in sorted(latest_run, key=lambda entry: entry.id):
            latest_by_stage[item.test_type] = item

        reliability = sum(
            rates[stage] * weight
            for stage, weight in self.STAGE_WEIGHTS.items()
        ) * 100.0

        weighted_latencies = []
        for history in grouped.values():
            for item in history:
                if (
                    item.status != "passed"
                    or not item.success
                    or item.latency_ms is None
                ):
                    continue

                tested_timestamp = self._parse_timestamp(item.tested_at)
                if tested_timestamp is None:
                    continue

                age_seconds = max(
                    0.0,
                    (current_time - tested_timestamp).total_seconds(),
                )
                weight = 0.5 ** (
                    age_seconds / self.config.latency_half_life_seconds
                )
                if weight > 0.0:
                    weighted_latencies.append((item.latency_ms, weight))

        if weighted_latencies:
            total_weight = sum(weight for _, weight in weighted_latencies)
            average_latency = sum(
                latency * weight for latency, weight in weighted_latencies
            ) / total_weight
            latency_score = max(
                0.0,
                100.0 * (1.0 - average_latency / self.config.max_latency_ms),
            )
        else:
            average_latency = None
            latency_score = 0.0

        latest_tested_at = proxy.last_tested_at
        latest_timestamp = self._parse_timestamp(latest_tested_at)

        if latest_timestamp is None:
            freshness = 0.0
        else:
            age_seconds = max(0.0, (current_time - latest_timestamp).total_seconds())
            freshness = 100.0 * (
                0.5 ** (age_seconds / self.config.freshness_half_life_seconds)
            )

        raw_score = (
            reliability * self.config.reliability_weight
            + latency_score * self.config.latency_weight
            + freshness * self.config.freshness_weight
        )

        reasons = []
        for stage, latest in latest_by_stage.items():
            if latest is None:
                reasons.append(f"missing_{stage}_history")
            elif latest.status != "passed" or not latest.success:
                reasons.append(f"latest_{stage}_not_passed")

        expected_country = (
            proxy.country_expected.strip().upper()
            if isinstance(proxy.country_expected, str)
            else self.config.expected_country.strip().upper()
        )
        detected_country = (
            proxy.country_detected.strip().upper()
            if isinstance(proxy.country_detected, str)
            else ""
        )

        if detected_country != expected_country:
            reasons.append("exit_country_not_verified")

        if not self._is_public_ip(proxy.exit_ip):
            reasons.append("public_exit_ip_not_verified")

        if proxy.status != "healthy":
            reasons.append("proxy_status_not_healthy")

        eligible = not reasons
        final_score = min(100.0, max(0.0, raw_score))
        if not eligible:
            final_score = min(final_score, self.config.ineligible_score_cap)

        return ScoreResult(
            proxy_id=proxy.id,
            score=round(final_score, 2),
            reliability_score=round(reliability, 2),
            latency_score=round(latency_score, 2),
            freshness_score=round(freshness, 2),
            stage_success_rates={
                stage: round(rate, 4)
                for stage, rate in rates.items()
            },
            sample_count=sample_count,
            average_latency_ms=(
                round(average_latency, 2)
                if average_latency is not None
                else None
            ),
            latest_tested_at=latest_tested_at,
            eligible=eligible,
            reasons=tuple(reasons),
        )
