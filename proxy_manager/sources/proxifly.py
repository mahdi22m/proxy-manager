from datetime import datetime, timezone

import requests
import yaml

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
)
from proxy_manager.storage.models import ProxyProtocol


class ProxiflySource:
    name = "proxifly"

    def __init__(
        self,
        country: str = "DE",
        session: requests.Session | None = None,
    ):
        normalized_country = parse_country(country)

        if normalized_country is None:
            raise ValueError("Country must be a two-letter ISO code")

        self.country = normalized_country
        self.url = (
            "https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list"
            f"@main/proxies/countries/{self.country}/data.yaml"
        )
        self.session = session or requests.Session()

    @staticmethod
    def _candidate(record: dict) -> ProxyCandidate:
        try:
            ip = parse_public_ip(record["ip"])
            port = parse_port(record["port"])
            protocol = ProxyProtocol(str(record["protocol"]).lower())

            geolocation = record.get("geolocation") or {}
            if not isinstance(geolocation, dict):
                geolocation = {}

            country = parse_country(
                geolocation.get("country")
                or record.get("country_code")
                or record.get("country")
            )

            latency = parse_optional_number(
                record.get("latency_ms"),
                field="Latency",
            )

            metadata = {
                key: record[key]
                for key in ("https", "score", "city")
                if key in record
            }

            if "city" not in metadata and geolocation.get("city"):
                metadata["city"] = geolocation["city"]

            return ProxyCandidate(
                ip=ip,
                port=port,
                protocol=protocol,
                country=country,
                advertised_anonymity=record.get("anonymity"),
                advertised_latency_ms=latency,
                metadata=metadata,
            )

        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError(f"Invalid Proxifly record: {exc}") from exc

    def fetch(self) -> SourceFetchResult:
        fetched_at = datetime.now(timezone.utc).isoformat()
        body = fetch_text(self.session, self.url)

        try:
            records = yaml.safe_load(body)
        except yaml.YAMLError as exc:
            raise SourceFormatError(
                f"Invalid Proxifly YAML: {exc}"
            ) from exc

        if not isinstance(records, list):
            raise SourceFormatError(
                "Proxifly response must be a YAML list"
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
