"""Rank eligible proxies using their persisted validation history."""

from dataclasses import dataclass
from datetime import datetime
from typing import Mapping, Sequence

from proxy_manager.scoring.scorer import (
    ProxyScorer,
    ScoreResult,
)
from proxy_manager.storage.models import Proxy, ProxyTest


@dataclass(frozen=True)
class SelectionCandidate:
    proxy: Proxy
    score: ScoreResult


class ProxySelector:
    """Pure proxy selector. Does not access storage or perform network calls."""

    def __init__(self, scorer: ProxyScorer | None = None) -> None:
        self.scorer = scorer or ProxyScorer()

    @staticmethod
    def _validate_limit(limit: int | None) -> None:
        if limit is not None and (
            isinstance(limit, bool)
            or not isinstance(limit, int)
            or limit < 1
        ):
            raise ValueError("limit must be a positive integer or None")

    def select(
        self,
        proxies: Sequence[Proxy],
        tests_by_proxy: Mapping[int, Sequence[ProxyTest]],
        *,
        limit: int | None = None,
        protocol: str | None = None,
        country: str | None = None,
        now: datetime | None = None,
    ) -> tuple[SelectionCandidate, ...]:
        if not isinstance(proxies, (list, tuple)):
            raise TypeError("proxies must be a list or tuple")
        if not isinstance(tests_by_proxy, Mapping):
            raise TypeError("tests_by_proxy must be a mapping")
        self._validate_limit(limit)

        target_country = (
            country.strip().upper()
            if isinstance(country, str) and country.strip()
            else self.scorer.config.expected_country.strip().upper()
        )
        if len(target_country) != 2 or not target_country.isascii() or not target_country.isalpha():
            raise ValueError("country must be a two-letter country code")

        target_protocol = None
        if protocol is not None:
            if not isinstance(protocol, str) or not protocol.strip():
                raise ValueError("protocol must be a non-empty string")
            target_protocol = protocol.strip().lower()

        seen_ids = set()
        candidates = []

        for proxy in proxies:
            if not isinstance(proxy, Proxy):
                raise TypeError("every proxy must be a Proxy")
            if proxy.id in seen_ids:
                raise ValueError(f"duplicate proxy id: {proxy.id}")
            seen_ids.add(proxy.id)

            if proxy.status != "healthy":
                continue

            if target_protocol is not None and proxy.protocol.lower() != target_protocol:
                continue

            expected = (
                proxy.country_expected.strip().upper()
                if isinstance(proxy.country_expected, str)
                else ""
            )
            detected = (
                proxy.country_detected.strip().upper()
                if isinstance(proxy.country_detected, str)
                else ""
            )
            if expected != target_country or detected != target_country:
                continue

            history = tests_by_proxy.get(proxy.id, ())
            if not isinstance(history, (list, tuple)):
                raise TypeError(
                    f"history for proxy {proxy.id} must be a list or tuple"
                )

            result = self.scorer.score(proxy, history, now=now)
            if result.eligible:
                candidates.append(SelectionCandidate(proxy=proxy, score=result))

        candidates.sort(
            key=lambda item: (
                -item.score.score,
                -item.score.freshness_score,
                item.proxy.id,
            )
        )

        if limit is not None:
            candidates = candidates[:limit]

        return tuple(candidates)
