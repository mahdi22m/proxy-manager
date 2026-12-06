import ipaddress
import time
from collections.abc import Callable

from proxy_manager.validator.config import ValidationConfig
from proxy_manager.validator.models import CheckResult, CheckStatus


class GeolocationChecker:
    """
    Determine the country of a previously validated public exit IP.

    The lookup function is injected by the caller. This class performs
    no network requests and does not interact with proxy transports.
    """

    def __init__(
        self,
        config: ValidationConfig | None = None,
        *,
        lookup: Callable[[str], str] | None = None,
    ):
        self.config = config or ValidationConfig()

        if lookup is not None and not callable(lookup):
            raise ValueError("lookup must be callable or None")

        self.lookup = lookup

    def check(self, exit_ip: str | None) -> CheckResult:
        if self.lookup is None:
            return self._skipped(
                "GEOLOCATION_UNAVAILABLE",
                "No geolocation lookup is configured",
            )

        if exit_ip is None:
            return self._skipped(
                "EXIT_IP_UNAVAILABLE",
                "A validated exit IP is required for geolocation",
            )

        if not isinstance(exit_ip, str):
            return self._failure(
                "INVALID_EXIT_IP",
                "Exit IP must be a string",
            )

        try:
            address = ipaddress.ip_address(exit_ip.strip())
        except ValueError:
            return self._failure(
                "INVALID_EXIT_IP",
                "Exit IP is invalid",
            )

        if not self._is_public_unicast(address):
            return self._failure(
                "NON_PUBLIC_EXIT_IP",
                "Geolocation requires a globally routable exit IP",
            )

        normalized_ip = str(address)
        started = time.perf_counter()

        try:
            raw_country = self.lookup(normalized_ip)
        except (TimeoutError, OSError):
            return self._skipped(
                "GEOLOCATION_LOOKUP_UNAVAILABLE",
                "Geolocation provider is temporarily unavailable",
            )
        except (ValueError, TypeError, AttributeError):
            return self._failure(
                "GEOLOCATION_LOOKUP_ERROR",
                "Geolocation lookup failed",
            )

        if not isinstance(raw_country, str):
            return self._failure(
                "INVALID_GEOLOCATION_RESPONSE",
                "Geolocation provider returned an invalid country",
            )

        country = raw_country.strip().upper()

        if (
            len(country) != 2
            or not country.isascii()
            or not country.isalpha()
        ):
            return self._failure(
                "INVALID_GEOLOCATION_RESPONSE",
                "Geolocation provider returned an invalid country code",
            )

        expected = self.config.expected_country
        matches = country == expected
        latency_ms = (time.perf_counter() - started) * 1000

        details = {
            "exit_ip": normalized_ip,
            "country_detected": country,
            "country_expected": expected,
            "country_matches": matches,
        }

        if not matches and self.config.require_country_match:
            return CheckResult(
                stage="geolocation",
                status=CheckStatus.FAILED,
                latency_ms=latency_ms,
                error_code="COUNTRY_MISMATCH",
                error_message="Exit IP country does not match expected country",
                details=details,
            )

        return CheckResult(
            stage="geolocation",
            status=CheckStatus.PASSED,
            latency_ms=latency_ms,
            details=details,
        )

    @staticmethod
    def _is_public_unicast(address) -> bool:
        return (
            address.is_global
            and not address.is_private
            and not address.is_loopback
            and not address.is_link_local
            and not address.is_multicast
            and not address.is_unspecified
            and not address.is_reserved
        )

    @staticmethod
    def _skipped(code: str, message: str) -> CheckResult:
        return CheckResult(
            stage="geolocation",
            status=CheckStatus.SKIPPED,
            error_code=code,
            error_message=message,
        )

    @staticmethod
    def _failure(code: str, message: str) -> CheckResult:
        return CheckResult(
            stage="geolocation",
            status=CheckStatus.FAILED,
            error_code=code,
            error_message=message,
        )
