from datetime import datetime, timezone
import json

import requests

from proxy_manager.sources.http import fetch_text
from proxy_manager.sources.models import (
    ProxyCandidate,
    SourceFetchResult,
    SourceFormatError,
)
from proxy_manager.sources.validation import (
    parse_country,
    parse_optional_number,
    parse_port,
    parse_public_ip,
    parse_timestamp,
)
from proxy_manager.storage.models import ProxyProtocol


class ProxyScraperSource:
    name = "proxy-scraper"

    def __init__(
        self,
        country: str = "DE",
        protocol: str = "socks5",
        session: requests.Session | None = None,
    ):
        normalized_country = parse_country(country)

        if normalized_country is None:
            raise ValueError("Country must be a two-letter ISO code")

        try:
            self.protocol = ProxyProtocol(protocol.strip().lower())
        except (ValueError, AttributeError) as exc:
            raise ValueError("Unsupported protocol") from exc

        self.country = normalized_country
        self.url = (
            f"https://api.proxyscraper.com/v1/"
            f"{self.protocol.value}/{self.country.lower()}.json"
        )
        self.session = session or requests.Session()

    def _candidate(self, record: dict) -> ProxyCandidate:
        try:
            ip = parse_public_ip(record["ip"])
            port = parse_port(record["port"])

            protocol = ProxyProtocol(
                str(record.get("protocol", self.protocol.value)).lower()
            )

            if protocol != self.protocol:
                raise ValueError(
                    "Returned protocol does not match requested protocol"
                )

            country = parse_country(
                record.get("country", self.country)
            )

            latency = parse_optional_number(
                record.get("latency_ms"),
                field="Latency",
            )

            uptime = parse_optional_number(
                record.get("uptime_24h"),
                field="Uptime",
                maximum=100,
            )

            metadata = {
                key: record[key]
                for key in ("asn", "asn_name", "network_type", "exit_ip")
                if key in record
            }

            if metadata.get("exit_ip") is not None:
                metadata["exit_ip"] = parse_public_ip(
                    metadata["exit_ip"]
                )

            return ProxyCandidate(
                ip=ip,
                port=port,
                protocol=protocol,
                country=country,
                advertised_anonymity=record.get("anonymity"),
                advertised_latency_ms=latency,
                advertised_uptime=uptime,
                source_checked_at=parse_timestamp(
                    record.get("last_checked")
                ),
                metadata=metadata,
            )

        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError(f"Invalid ProxyScraper record: {exc}") from exc

    def fetch(self) -> SourceFetchResult:
        fetched_at = datetime.now(timezone.utc).isoformat()
        body = fetch_text(self.session, self.url)

        try:
            payload = json.loads(body)
        except ValueError as exc:
            raise SourceFormatError(
                f"Invalid ProxyScraper JSON: {exc}"
            ) from exc

        if not isinstance(payload, dict):
            raise SourceFormatError(
                "ProxyScraper response must be a JSON object"
            )

        records = payload.get("proxies")

        if not isinstance(records, list):
            raise SourceFormatError(
                "ProxyScraper response has no valid proxies list"
            )

        candidates = []
        warnings = []

        for index, record in enumerate(records):
            if not isinstance(record, dict):
                warnings.append(f"Record {index}: expected an object")
                continue

            try:
                candidates.append(self._candidate(record))
            except (TypeError, ValueError) as exc:
                warnings.append(f"Record {index}: {exc}")

        return SourceFetchResult(
            source_name=self.name,
            source_url=self.url,
            fetched_at=fetched_at,
            candidates=tuple(candidates),
            warnings=tuple(warnings),
        )
