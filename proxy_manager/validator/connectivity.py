import ipaddress
import socket
import time

from proxy_manager.validator.config import ValidationConfig
from proxy_manager.validator.models import CheckResult, CheckStatus


class ConnectivityChecker:
    """
    TCP connectivity checker.

    Public targets require explicit opt-in.
    Loopback targets require separate explicit opt-in.
    Private, reserved and other non-global addresses are always rejected.
    """

    def __init__(
        self,
        config: ValidationConfig | None = None,
        *,
        allow_public_targets: bool = False,
        allow_loopback_targets: bool = False,
    ):
        self.config = config or ValidationConfig()

        if not isinstance(allow_public_targets, bool):
            raise ValueError("allow_public_targets must be a boolean")

        if not isinstance(allow_loopback_targets, bool):
            raise ValueError("allow_loopback_targets must be a boolean")

        self.allow_public_targets = allow_public_targets
        self.allow_loopback_targets = allow_loopback_targets

    def check(self, proxy) -> CheckResult:
        try:
            address = ipaddress.ip_address(proxy.ip)
        except (ValueError, TypeError, AttributeError):
            return CheckResult(
                stage="connectivity",
                status=CheckStatus.FAILED,
                error_code="INVALID_TARGET",
                error_message="Proxy IP address is invalid",
            )

        if address.is_loopback:
            if not self.allow_loopback_targets:
                return CheckResult(
                    stage="connectivity",
                    status=CheckStatus.SKIPPED,
                    error_code="LOOPBACK_NOT_ALLOWED",
                    error_message="Loopback targets are disabled",
                )
        elif (
            address.is_multicast
            or address.is_unspecified
            or address.is_reserved
            or address.is_link_local
            or address.is_private
            or not address.is_global
        ):
            return CheckResult(
                stage="connectivity",
                status=CheckStatus.FAILED,
                error_code="NON_PUBLIC_TARGET",
                error_message="Target IP is not globally routable",
            )
        elif not self.allow_public_targets:
            return CheckResult(
                stage="connectivity",
                status=CheckStatus.SKIPPED,
                error_code="PUBLIC_TARGETS_DISABLED",
                error_message="Public target checks require explicit opt-in",
            )

        try:
            port = proxy.port
        except AttributeError:
            return CheckResult(
                stage="connectivity",
                status=CheckStatus.FAILED,
                error_code="INVALID_PORT",
                error_message="Proxy port is missing",
            )

        if (
            isinstance(port, bool)
            or not isinstance(port, int)
            or not 1 <= port <= 65535
        ):
            return CheckResult(
                stage="connectivity",
                status=CheckStatus.FAILED,
                error_code="INVALID_PORT",
                error_message="Proxy port is invalid",
            )

        started = time.perf_counter()

        try:
            connection = socket.create_connection(
                (str(address), port),
                timeout=self.config.connect_timeout_seconds,
            )
            with connection:
                pass

            latency_ms = (time.perf_counter() - started) * 1000

            return CheckResult(
                stage="connectivity",
                status=CheckStatus.PASSED,
                latency_ms=latency_ms,
            )

        except socket.timeout:
            return CheckResult(
                stage="connectivity",
                status=CheckStatus.FAILED,
                error_code="CONNECT_TIMEOUT",
                error_message="TCP connection timed out",
            )

        except ConnectionRefusedError:
            return CheckResult(
                stage="connectivity",
                status=CheckStatus.FAILED,
                error_code="CONNECTION_REFUSED",
                error_message="TCP connection was refused",
            )

        except OSError as exc:
            return CheckResult(
                stage="connectivity",
                status=CheckStatus.FAILED,
                error_code="CONNECTION_ERROR",
                error_message=type(exc).__name__,
            )
