"""Database-backed orchestration for proxy selection."""

from datetime import datetime
from typing import Mapping

from proxy_manager.scoring.scorer import ProxyScorer
from proxy_manager.selector.selector import (
    ProxySelector,
    SelectionCandidate,
)
from proxy_manager.storage.models import Proxy, ProxyTest


class SelectionService:
    """Load proxy history and return ranked eligible candidates."""

    def __init__(
        self,
        *,
        database,
        selector: ProxySelector | None = None,
    ) -> None:
        if not callable(getattr(database, "list_proxies", None)):
            raise TypeError("database must provide callable list_proxies")
        if not callable(getattr(database, "list_tests", None)):
            raise TypeError("database must provide callable list_tests")

        self.database = database
        self.selector = selector or ProxySelector()

    def select(
        self,
        *,
        limit: int | None = None,
        protocol: str | None = None,
        country: str | None = None,
        now: datetime | None = None,
    ) -> tuple[SelectionCandidate, ...]:
        configured_country = (
            self.selector.scorer.config.expected_country.strip().upper()
        )
        if country is not None:
            if not isinstance(country, str) or not country.strip():
                raise ValueError("country must be a non-empty country code")
            if country.strip().upper() != configured_country:
                raise ValueError(
                    "country must match the scorer configured expected_country"
                )

        proxies = self.database.list_proxies(status="healthy")
        if not isinstance(proxies, (list, tuple)):
            raise TypeError("database.list_proxies must return a list or tuple")

        tests_by_proxy: dict[int, list[ProxyTest]] = {}
        seen_ids = set()

        for proxy in proxies:
            if not isinstance(proxy, Proxy):
                raise TypeError("database returned an invalid proxy")
            if proxy.id in seen_ids:
                raise ValueError(f"database returned duplicate proxy id: {proxy.id}")
            seen_ids.add(proxy.id)

            history = self.database.list_tests(proxy.id)
            if not isinstance(history, (list, tuple)):
                raise TypeError(
                    f"database.list_tests({proxy.id}) must return a list or tuple"
                )
            if any(not isinstance(item, ProxyTest) for item in history):
                raise TypeError(
                    f"database returned invalid test history for proxy {proxy.id}"
                )
            tests_by_proxy[proxy.id] = list(history)

        return self.selector.select(
            list(proxies),
            tests_by_proxy,
            limit=limit,
            protocol=protocol,
            country=country,
            now=now,
        )
