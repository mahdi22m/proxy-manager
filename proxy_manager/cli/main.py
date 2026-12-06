"""Command-line interface for Ubuntu Proxy Manager."""

import argparse
import json
import sys
from collections import Counter
from pathlib import Path
from urllib.request import Request, urlopen

from proxy_manager.collector.collector import Collector
from proxy_manager.scoring.scorer import ProxyScorer, ScoringConfig
from proxy_manager.selector.service import SelectionService
from proxy_manager.sources.proxifly import ProxiflySource
from proxy_manager.sources.proxy_scraper import ProxyScraperSource
from proxy_manager.storage.database import Database
from proxy_manager.storage.models import ProxyStatus
from proxy_manager.validator.config import ValidationConfig
from proxy_manager.validator.connectivity import ConnectivityChecker
from proxy_manager.validator.exit_ip import ExitIPChecker
from proxy_manager.validator.exit_ip_probe import ExitIPProbe
from proxy_manager.validator.functionality import ProxyFunctionalityChecker
from proxy_manager.validator.geolocation import GeolocationChecker
from proxy_manager.validator.orchestrator import ValidationOrchestrator
from proxy_manager.validator.protocol import ProtocolChecker
from proxy_manager.validator.service import ValidationService
from proxy_manager.validator.transport import ProxyTransport


STATUSES = tuple(item.value for item in ProxyStatus)
PROTOCOLS = ("socks5", "socks4", "http", "https")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="proxy-manager",
        description="Discover, inspect and select validated proxies.",
    )
    parser.add_argument(
        "--db",
        default="data/proxies.sqlite3",
        help="SQLite database path (default: data/proxies.sqlite3)",
    )

    commands = parser.add_subparsers(dest="command", required=True)

    commands.add_parser(
        "status",
        help="Show proxy counts grouped by status.",
    )

    list_parser = commands.add_parser(
        "list",
        help="List stored proxies.",
    )
    list_parser.add_argument("--status", choices=STATUSES)
    list_parser.add_argument("--protocol", choices=PROTOCOLS)
    list_parser.add_argument("--limit", type=_positive_int)
    list_parser.add_argument("--json", action="store_true")

    select_parser = commands.add_parser(
        "select",
        help="Rank healthy and eligible proxies.",
    )
    select_parser.add_argument("--limit", type=_positive_int, default=10)
    select_parser.add_argument("--protocol", choices=PROTOCOLS)
    select_parser.add_argument("--country", default="DE")
    select_parser.add_argument("--json", action="store_true")

    collect_parser = commands.add_parser(
        "collect",
        help="Fetch configured public sources and store proxy candidates.",
    )
    collect_parser.add_argument("--country", default="DE")
    collect_parser.add_argument(
        "--source",
        choices=("all", "proxifly", "proxy-scraper"),
        default="all",
    )
    collect_parser.add_argument(
        "--protocol",
        choices=PROTOCOLS,
        default="socks5",
        help="Protocol requested from ProxyScraper (default: socks5).",
    )
    collect_parser.add_argument("--workers", type=_positive_int, default=4)
    collect_parser.add_argument("--json", action="store_true")

    validate_parser = commands.add_parser(
        "validate",
        help="Validate up to five discovered public proxies.",
    )
    validate_parser.add_argument(
        "--limit",
        type=_validation_limit,
        default=5,
        help="Maximum number of discovered proxies to validate (1-5, default: 5).",
    )
    validate_parser.add_argument("--country", default="DE")
    validate_parser.add_argument("--json", action="store_true")

    return parser


def _positive_int(value: str) -> int:
    try:
        number = int(value)
    except (TypeError, ValueError) as exc:
        raise argparse.ArgumentTypeError("must be an integer") from exc
    if number < 1:
        raise argparse.ArgumentTypeError("must be greater than zero")
    return number


def _validation_limit(value: str) -> int:
    number = _positive_int(value)
    if number > 5:
        raise argparse.ArgumentTypeError("validation limit cannot exceed 5")
    return number


def _proxy_dict(proxy) -> dict:
    return {
        "id": proxy.id,
        "ip": proxy.ip,
        "port": proxy.port,
        "protocol": proxy.protocol,
        "country_expected": proxy.country_expected,
        "country_detected": proxy.country_detected,
        "exit_ip": proxy.exit_ip,
        "status": proxy.status,
        "score": proxy.score,
        "last_tested_at": proxy.last_tested_at,
    }


def _print_json(value) -> None:
    print(json.dumps(value, ensure_ascii=False, indent=2))




def _ipwho_country_lookup(timeout: float):
    def lookup(exit_ip: str) -> str:
        request = Request(
            f"https://ipwho.is/{exit_ip}",
            headers={
                "Accept": "application/json",
                "User-Agent": "ubuntu-proxy-manager/1.0",
            },
        )

        with urlopen(request, timeout=timeout) as response:
            if response.status != 200:
                raise OSError("Geolocation provider returned a non-200 response")
            raw = response.read(65537)

        if len(raw) > 65536:
            raise ValueError("Geolocation response is too large")

        payload = json.loads(raw.decode("utf-8"))

        if not isinstance(payload, dict) or payload.get("success") is not True:
            raise ValueError("Geolocation provider could not locate the IP")

        country = payload.get("country_code")
        if not isinstance(country, str):
            raise ValueError("Geolocation provider returned no country code")

        return country

    return lookup


def command_validate(database, args) -> int:
    country = args.country.strip().upper()
    if not country.isascii() or not country.isalpha() or len(country) != 2:
        raise ValueError("Country must be a two-letter ISO code")

    config = ValidationConfig(expected_country=country)
    exit_probe = ExitIPProbe(ProxyTransport(config))

    # Share a successful HTTPS probe result between functionality and
    # exit-IP stages, avoiding a duplicate request for the same proxy.
    probe_cache = {}

    def cached_probe(proxy):
        key = (proxy.id, proxy.ip, proxy.port, proxy.protocol)
        if key not in probe_cache:
            probe_cache[key] = exit_probe(proxy)
        return probe_cache[key]

    orchestrator = ValidationOrchestrator(
        connectivity_checker=ConnectivityChecker(
            config,
            allow_public_targets=True,
        ),
        protocol_checker=ProtocolChecker(
            config,
            allow_public_targets=True,
        ),
        functionality_checker=ProxyFunctionalityChecker(
            config,
            allow_public_targets=True,
            allow_public_destinations=True,
            https_probe=cached_probe,
        ),
        exit_ip_checker=ExitIPChecker(
            config,
            probe=cached_probe,
            allow_public_destinations=True,
        ),
        geolocation_checker=GeolocationChecker(
            config,
            lookup=_ipwho_country_lookup(config.read_timeout_seconds),
        ),
    )

    service = ValidationService(
        database=database,
        orchestrator=orchestrator,
    )

    candidates = database.list_proxies(status=ProxyStatus.DISCOVERED)
    candidates = candidates[:args.limit]

    results = []
    runtime_errors = 0

    for proxy in candidates:
        try:
            report = service.run(
                proxy.id,
                target_host="127.0.0.1",
                target_port=443,
            )

            results.append({
                "proxy_id": proxy.id,
                "proxy": f"{proxy.ip}:{proxy.port}",
                "outcome": str(report.outcome),
                "started_at": report.started_at,
                "finished_at": report.finished_at,
                "checks": [
                    {
                        "stage": check.stage,
                        "status": str(check.status),
                        "latency_ms": check.latency_ms,
                        "error_code": check.error_code,
                        "error_message": check.error_message,
                        "details": check.details,
                    }
                    for check in report.checks
                ],
            })

        except Exception as exc:
            runtime_errors += 1
            results.append({
                "proxy_id": proxy.id,
                "proxy": f"{proxy.ip}:{proxy.port}",
                "error": type(exc).__name__,
                "persisted": False,
            })

    summary = {
        "country_expected": country,
        "limit": args.limit,
        "candidates_found": len(candidates),
        "validated": sum("outcome" in item for item in results),
        "runtime_errors": runtime_errors,
        "reports": results,
    }

    if args.json:
        _print_json(summary)
    else:
        print(
            f"Candidates: {summary['candidates_found']} | "
            f"Completed: {summary['validated']} | "
            f"Runtime errors: {runtime_errors}"
        )
        for item in results:
            if "outcome" in item:
                print(
                    f"  #{item['proxy_id']} {item['proxy']} "
                    f"-> {item['outcome']}"
                )
            else:
                print(
                    f"  #{item['proxy_id']} {item['proxy']} "
                    f"-> ERROR ({item['error']}); not persisted"
                )

    return 1 if runtime_errors else 0


def command_status(database) -> int:
    proxies = database.list_proxies()
    counts = Counter(proxy.status for proxy in proxies)

    print(f"Total proxies: {len(proxies)}")
    for status in STATUSES:
        print(f"{status:16} {counts.get(status, 0)}")

    unknown = sorted(set(counts) - set(STATUSES))
    for status in unknown:
        print(f"{status:16} {counts[status]}")

    return 0


def command_list(database, args) -> int:
    proxies = database.list_proxies(status=args.status)

    if args.protocol:
        proxies = [
            proxy for proxy in proxies
            if proxy.protocol.lower() == args.protocol.lower()
        ]

    if args.limit is not None:
        proxies = proxies[:args.limit]

    if args.json:
        _print_json([_proxy_dict(proxy) for proxy in proxies])
        return 0

    if not proxies:
        print("No proxies found.")
        return 0

    print(
        f"{'ID':>5}  {'ADDRESS':<23} {'PROTOCOL':<8} "
        f"{'STATUS':<15} {'COUNTRY':<8} {'SCORE':>7}"
    )
    for proxy in proxies:
        address = f"{proxy.ip}:{proxy.port}"
        country = proxy.country_detected or "-"
        score = "-" if proxy.score is None else f"{proxy.score:.2f}"
        print(
            f"{proxy.id:>5}  {address:<23} {proxy.protocol:<8} "
            f"{proxy.status:<15} {country:<8} {score:>7}"
        )

    print(f"Showing {len(proxies)} proxy/proxies.")
    return 0


def command_select(database, args) -> int:
    scorer = ProxyScorer(
        ScoringConfig(expected_country=args.country.upper())
    )
    service = SelectionService(
        database=database,
        selector=None,
    )
    # Use the same country policy for scoring and filtering.
    service.selector.scorer = scorer

    candidates = service.select(
        limit=args.limit,
        protocol=args.protocol,
        country=args.country.upper(),
    )

    if args.json:
        _print_json([
            {
                **_proxy_dict(item.proxy),
                "score": item.score.score,
                "reliability_score": item.score.reliability_score,
                "latency_score": item.score.latency_score,
                "freshness_score": item.score.freshness_score,
                "eligible": item.score.eligible,
                "latest_tested_at": item.score.latest_tested_at,
            }
            for item in candidates
        ])
        return 0

    if not candidates:
        print("No eligible healthy proxies found.")
        return 0

    print(
        f"{'RANK':>4}  {'ID':>5}  {'ADDRESS':<23} "
        f"{'PROTOCOL':<8} {'COUNTRY':<8} {'SCORE':>7} {'LATENCY':>10}"
    )
    for rank, item in enumerate(candidates, start=1):
        proxy = item.proxy
        latency = item.score.average_latency_ms
        latency_text = "-" if latency is None else f"{latency:.1f} ms"
        print(
            f"{rank:>4}  {proxy.id:>5}  "
            f"{f'{proxy.ip}:{proxy.port}':<23} "
            f"{proxy.protocol:<8} "
            f"{(proxy.country_detected or '-'): <8} "
            f"{item.score.score:>7.2f} {latency_text:>10}"
        )

    return 0



def command_collect(database, args) -> int:
    country = args.country.strip().upper()
    if not country.isascii() or not country.isalpha() or len(country) != 2:
        raise ValueError("Country must be a two-letter ISO code")

    sources = []
    if args.source in ("all", "proxifly"):
        sources.append(ProxiflySource(country=country))
    if args.source in ("all", "proxy-scraper"):
        sources.append(
            ProxyScraperSource(country=country, protocol=args.protocol)
        )

    report = Collector(
        database=database,
        sources=sources,
        max_workers=args.workers,
    ).collect()

    if args.json:
        _print_json({
            "started_at": report.started_at,
            "finished_at": report.finished_at,
            "successful_sources": report.successful_sources,
            "failed_sources": report.failed_sources,
            "candidate_count": report.candidate_count,
            "stored_count": report.stored_count,
            "warning_count": report.warning_count,
            "sources": [
                {
                    "name": item.source_name,
                    "url": item.source_url,
                    "success": item.success,
                    "fetched_at": item.fetched_at,
                    "candidate_count": item.candidate_count,
                    "stored_count": item.stored_count,
                    "warnings": list(item.warnings),
                    "error": item.error,
                }
                for item in report.sources
            ],
        })
    else:
        print(
            f"Sources: {report.successful_sources} succeeded, "
            f"{report.failed_sources} failed"
        )
        print(f"Candidates: {report.candidate_count}")
        print(f"Stored: {report.stored_count}")
        print(f"Warnings: {report.warning_count}")

        for item in report.sources:
            state = "OK" if item.success else "FAILED"
            print(
                f"\\n[{state}] {item.source_name}: "
                f"{item.candidate_count} candidates, "
                f"{item.stored_count} stored"
            )
            if item.error:
                print(f"  Error: {item.error}")
            for warning in item.warnings:
                print(f"  Warning: {warning}")

    return 1 if report.failed_sources else 0


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    db_path = Path(args.db).expanduser()
    database = None

    try:
        database = Database(db_path)
        if args.command == "status":
            return command_status(database)
        if args.command == "list":
            return command_list(database, args)
        if args.command == "select":
            return command_select(database, args)
        if args.command == "collect":
            return command_collect(database, args)
        if args.command == "validate":
            return command_validate(database, args)

        parser.error("unsupported command")
    except (OSError, ValueError, TypeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    finally:
        if database is not None:
            database.close()


if __name__ == "__main__":
    raise SystemExit(main())
