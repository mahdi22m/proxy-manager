import ipaddress
import time
from collections.abc import Callable

from proxy_manager.validator.config import ValidationConfig
from proxy_manager.validator.models import CheckResult, CheckStatus


class ExitIPChecker:
    """
    Validate the public exit IP returned by an injected proxy probe.

    This class does not perform network requests itself. A transport
    implementation must be injected explicitly.
    """

    def __init__(
        self,
        config: ValidationConfig | None = None,
        *,
        probe: Callable[[object], str] | None = None,
        allow_public_destinations: bool = False,
    ):
        self.config = config or ValidationConfig()

        if not isinstance(allow_public_destinations, bool):
            raise ValueError("allow_public_destinations must be a boolean")

        if probe is not None and not callable(probe):
            raise ValueError("probe must be callable or None")

        self.probe = probe
        self.allow_public_destinations = allow_public_destinations

    def check(self, proxy) -> CheckResult:
        if not self.allow_public_destinations:
            return CheckResult(
                stage="exit_ip",
                status=CheckStatus.SKIPPED,
                error_code="PUBLIC_DESTINATIONS_DISABLED",
                error_message="Exit IP checks require explicit opt-in",
            )

        if self.probe is None:
            return CheckResult(
                stage="exit_ip",
                status=CheckStatus.SKIPPED,
                error_code="EXIT_IP_TRANSPORT_UNAVAILABLE",
                error_message="No proxy transport probe is configured",
            )

        started = time.perf_counter()

        try:
            raw_ip = self.probe(proxy)

            if not isinstance(raw_ip, str):
                return self._failure(
                    "INVALID_EXIT_IP_RESPONSE",
                    "Probe did not return an IP string",
                )

            try:
                exit_address = ipaddress.ip_address(raw_ip.strip())
            except ValueError:
                return self._failure(
                    "INVALID_EXIT_IP",
                    "Probe returned an invalid IP address",
                )

            if (
                not exit_address.is_global
                or exit_address.is_private
                or exit_address.is_loopback
                or exit_address.is_link_local
                or exit_address.is_multicast
                or exit_address.is_unspecified
                or exit_address.is_reserved
            ):
                return self._failure(
                    "NON_PUBLIC_EXIT_IP",
                    "Detected exit IP is not globally routable",
                )

            latency_ms = (time.perf_counter() - started) * 1000

            proxy_ip = None
            try:
                proxy_ip = str(ipaddress.ip_address(proxy.ip))
            except (ValueError, TypeError, AttributeError):
                pass

            normalized_exit_ip = str(exit_address)

            return CheckResult(
                stage="exit_ip",
                status=CheckStatus.PASSED,
                latency_ms=latency_ms,
                details={
                    "exit_ip": normalized_exit_ip,
                    "proxy_ip": proxy_ip,
                    "matches_proxy_ip": (
                        proxy_ip == normalized_exit_ip
                        if proxy_ip is not None
                        else None
                    ),
                },
            )

        except TimeoutError:
            return self._failure(
                "EXIT_IP_TIMEOUT",
                "Exit IP probe timed out",
            )
        except OSError as exc:
            return self._failure(
                "EXIT_IP_IO_ERROR",
                type(exc).__name__,
            )
        except (ValueError, TypeError, AttributeError):
            return self._failure(
                "EXIT_IP_PROBE_ERROR",
                "Exit IP probe returned an invalid result",
            )

    @staticmethod
    def _failure(code: str, message: str) -> CheckResult:
        return CheckResult(
            stage="exit_ip",
            status=CheckStatus.FAILED,
            error_code=code,
            error_message=message,
        )
