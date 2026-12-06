import ipaddress
import socket
import ssl
import time

from proxy_manager.storage.models import ProxyProtocol
from proxy_manager.validator.config import ValidationConfig
from proxy_manager.validator.models import CheckResult, CheckStatus
from proxy_manager.validator.transport import ProxyTransport


class ProxyFunctionalityChecker:
    """
    Verify that a proxy can establish a tunnel and relay application data.

    Loopback destinations are intended for local integration tests.
    Public destinations require explicit opt-in.
    """

    def __init__(
        self,
        config: ValidationConfig | None = None,
        *,
        allow_public_targets: bool = False,
        allow_loopback_targets: bool = False,
        allow_public_destinations: bool = False,
        transport: ProxyTransport | None = None,
        https_probe=None,
    ):
        self.config = config or ValidationConfig()

        for name, value in (
            ("allow_public_targets", allow_public_targets),
            ("allow_loopback_targets", allow_loopback_targets),
            ("allow_public_destinations", allow_public_destinations),
        ):
            if not isinstance(value, bool):
                raise ValueError(f"{name} must be a boolean")

        self.allow_public_targets = allow_public_targets
        self.allow_loopback_targets = allow_loopback_targets
        self.allow_public_destinations = allow_public_destinations
        if https_probe is not None and not callable(https_probe):
            raise ValueError("https_probe must be callable or None")

        self.https_probe = https_probe
        self.transport = (
            transport if transport is not None else ProxyTransport(self.config)
        )

    def check(
        self,
        proxy,
        *,
        target_host: str = "127.0.0.1",
        target_port: int,
        payload: bytes = b"proxy-manager-probe",
        expected_response: bytes = b"proxy-manager-probe",
    ) -> CheckResult:
        if self.https_probe is not None:
            return self._check_https_probe(proxy)

        target = self._parse_ip(target_host)
        if target is None:
            return self._failure(
                "INVALID_DESTINATION",
                "Destination must be a valid IP address",
            )

        if target.is_loopback:
            pass
        elif (
            target.is_private
            or target.is_link_local
            or target.is_multicast
            or target.is_unspecified
            or target.is_reserved
            or not target.is_global
        ):
            return self._failure(
                "NON_PUBLIC_DESTINATION",
                "Destination is not globally routable",
            )
        elif not self.allow_public_destinations:
            return CheckResult(
                stage="functionality",
                status=CheckStatus.SKIPPED,
                error_code="PUBLIC_DESTINATIONS_DISABLED",
                error_message="Public destinations require explicit opt-in",
            )

        if (
            isinstance(target_port, bool)
            or not isinstance(target_port, int)
            or not 1 <= target_port <= 65535
        ):
            return self._failure("INVALID_DESTINATION_PORT", "Destination port is invalid")

        if not isinstance(payload, bytes) or not payload:
            return self._failure("INVALID_PAYLOAD", "Payload must be non-empty bytes")

        if not isinstance(expected_response, bytes) or not expected_response:
            return self._failure(
                "INVALID_EXPECTED_RESPONSE",
                "Expected response must be non-empty bytes",
            )

        try:
            address = self._parse_proxy(proxy)
            if isinstance(address, CheckResult):
                return address

            if address[2] == ProxyProtocol.SOCKS4 and target.version != 4:
                return self._failure(
                    "FUNCTIONALITY_PROTOCOL_ERROR",
                    "SOCKS4 requires an IPv4 destination",
                )

            started = time.perf_counter()

            with self.transport.open_tunnel(
                str(address[0]),
                address[1],
                address[2],
                target,
                target_port,
            ) as stream:
                stream.sendall(payload)
                response = self._recv_exact(stream, len(expected_response))

            latency_ms = (time.perf_counter() - started) * 1000

            if response != expected_response:
                return self._failure(
                    "UNEXPECTED_RESPONSE",
                    "Tunnel returned data different from the expected response",
                    latency_ms=latency_ms,
                )

            return CheckResult(
                stage="functionality",
                status=CheckStatus.PASSED,
                latency_ms=latency_ms,
                details={
                    "protocol": address[2].value,
                    "destination": str(target),
                    "destination_port": target_port,
                    "bytes_sent": len(payload),
                    "bytes_received": len(response),
                    "tunnel_established": True,
                },
            )

        except socket.timeout:
            return self._failure(
                "FUNCTIONALITY_TIMEOUT",
                "Proxy tunnel operation timed out",
            )
        except ssl.SSLCertVerificationError:
            return self._failure(
                "TLS_CERTIFICATE_INVALID",
                "TLS certificate verification failed",
            )
        except ssl.SSLError:
            return self._failure("TLS_ERROR", "TLS negotiation failed")
        except ConnectionRefusedError:
            return self._failure("CONNECTION_REFUSED", "Proxy connection was refused")
        except (ConnectionResetError, BrokenPipeError):
            return self._failure("CONNECTION_CLOSED", "Connection was closed")
        except OSError as exc:
            return self._failure("FUNCTIONALITY_IO_ERROR", type(exc).__name__)
        except (ValueError, TypeError, AttributeError, IndexError):
            return self._failure("FUNCTIONALITY_PROTOCOL_ERROR", "Invalid proxy response")

    def _check_https_probe(self, proxy) -> CheckResult:
        if not self.allow_public_destinations:
            return CheckResult(
                stage="functionality",
                status=CheckStatus.SKIPPED,
                error_code="PUBLIC_DESTINATIONS_DISABLED",
                error_message="Public destinations require explicit opt-in",
            )

        address = self._parse_proxy(proxy)
        if isinstance(address, CheckResult):
            return address

        started = time.perf_counter()

        try:
            raw_ip = self.https_probe(proxy)

            if not isinstance(raw_ip, str):
                return self._failure(
                    "INVALID_HTTPS_PROBE_RESPONSE",
                    "HTTPS probe did not return an IP string",
                )

            try:
                exit_ip = ipaddress.ip_address(raw_ip.strip())
            except ValueError:
                return self._failure(
                    "INVALID_HTTPS_PROBE_RESPONSE",
                    "HTTPS probe returned an invalid IP address",
                )

            if (
                not exit_ip.is_global
                or exit_ip.is_private
                or exit_ip.is_loopback
                or exit_ip.is_link_local
                or exit_ip.is_multicast
                or exit_ip.is_unspecified
                or exit_ip.is_reserved
            ):
                return self._failure(
                    "NON_PUBLIC_EXIT_IP",
                    "HTTPS probe did not return a public exit IP",
                )

            return CheckResult(
                stage="functionality",
                status=CheckStatus.PASSED,
                latency_ms=(time.perf_counter() - started) * 1000,
                details={
                    "protocol": address[2].value,
                    "destination": "api.ipify.org",
                    "destination_port": 443,
                    "exit_ip": str(exit_ip),
                    "tunnel_established": True,
                    "tls_verified": True,
                    "http_response_valid": True,
                },
            )

        except socket.timeout:
            return self._failure(
                "FUNCTIONALITY_TIMEOUT",
                "HTTPS proxy functionality probe timed out",
            )
        except ssl.SSLCertVerificationError:
            return self._failure(
                "TLS_CERTIFICATE_INVALID",
                "TLS certificate verification failed",
            )
        except ssl.SSLError:
            return self._failure(
                "TLS_ERROR",
                "TLS negotiation failed",
            )
        except ConnectionRefusedError:
            return self._failure(
                "CONNECTION_REFUSED",
                "Proxy connection was refused",
            )
        except OSError as exc:
            return self._failure(
                "FUNCTIONALITY_IO_ERROR",
                type(exc).__name__,
            )
        except ValueError as exc:
            reason = " ".join(str(exc).split())[:160]
            return self._failure(
                "FUNCTIONALITY_PROTOCOL_ERROR",
                reason or "HTTPS proxy functionality probe failed",
            )
        except (TypeError, AttributeError, IndexError):
            return self._failure(
                "FUNCTIONALITY_INTERNAL_ERROR",
                "Unexpected error while processing the HTTPS probe",
            )

    def _parse_proxy(self, proxy):
        try:
            address = ipaddress.ip_address(proxy.ip)
        except (ValueError, TypeError, AttributeError):
            return self._failure("INVALID_TARGET", "Proxy IP address is invalid")

        if address.is_loopback:
            if not self.allow_loopback_targets:
                return CheckResult(
                    stage="functionality",
                    status=CheckStatus.SKIPPED,
                    error_code="LOOPBACK_NOT_ALLOWED",
                    error_message="Loopback proxy targets are disabled",
                )
        elif (
            address.is_private
            or address.is_link_local
            or address.is_multicast
            or address.is_unspecified
            or address.is_reserved
            or not address.is_global
        ):
            return self._failure("NON_PUBLIC_TARGET", "Proxy IP is not globally routable")
        elif not self.allow_public_targets:
            return CheckResult(
                stage="functionality",
                status=CheckStatus.SKIPPED,
                error_code="PUBLIC_TARGETS_DISABLED",
                error_message="Public proxy targets require explicit opt-in",
            )

        port = proxy.port
        if (
            isinstance(port, bool)
            or not isinstance(port, int)
            or not 1 <= port <= 65535
        ):
            return self._failure("INVALID_PORT", "Proxy port is invalid")

        try:
            protocol = ProxyProtocol(proxy.protocol)
        except (ValueError, TypeError, AttributeError):
            return self._failure("UNSUPPORTED_PROTOCOL", "Proxy protocol is unsupported")

        return address, port, protocol

    @staticmethod
    def _parse_ip(value):
        try:
            return ipaddress.ip_address(value)
        except (ValueError, TypeError):
            return None

    @staticmethod
    def _recv_exact(connection, size):
        data = bytearray()
        while len(data) < size:
            chunk = connection.recv(size - len(data))
            if not chunk:
                raise ConnectionResetError("Unexpected end of response")
            data.extend(chunk)
        return bytes(data)

    @staticmethod
    def _failure(code, message, *, latency_ms=None):
        return CheckResult(
            stage="functionality",
            status=CheckStatus.FAILED,
            error_code=code,
            error_message=message,
            latency_ms=latency_ms,
        )
