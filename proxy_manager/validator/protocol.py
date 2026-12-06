import ipaddress
import socket
import ssl
import time

from proxy_manager.storage.models import ProxyProtocol
from proxy_manager.validator.config import ValidationConfig
from proxy_manager.validator.models import CheckResult, CheckStatus


class ProtocolChecker:
    """
    Validate proxy protocol negotiation without using public destinations.

    Public proxy targets and loopback proxy targets require separate opt-ins.
    Protocol probes use only loopback destination addresses.
    """

    MAX_STATUS_LINE = 8192
    MAX_SOCKS_REPLY = 8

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
            return self._failure("INVALID_TARGET", "Proxy IP address is invalid")

        if address.is_loopback:
            if not self.allow_loopback_targets:
                return CheckResult(
                    stage="protocol",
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
            return self._failure(
                "NON_PUBLIC_TARGET",
                "Target IP is not globally routable",
            )
        elif not self.allow_public_targets:
            return CheckResult(
                stage="protocol",
                status=CheckStatus.SKIPPED,
                error_code="PUBLIC_TARGETS_DISABLED",
                error_message="Public target checks require explicit opt-in",
            )

        try:
            port = proxy.port
        except AttributeError:
            return self._failure("INVALID_PORT", "Proxy port is missing")

        if (
            isinstance(port, bool)
            or not isinstance(port, int)
            or not 1 <= port <= 65535
        ):
            return self._failure("INVALID_PORT", "Proxy port is invalid")

        try:
            protocol = ProxyProtocol(proxy.protocol)
        except (ValueError, TypeError, AttributeError):
            return self._failure(
                "UNSUPPORTED_PROTOCOL",
                "Proxy protocol is unsupported",
            )

        started = time.perf_counter()

        try:
            connection = socket.create_connection(
                (str(address), port),
                timeout=self.config.connect_timeout_seconds,
            )

            with connection:
                connection.settimeout(self.config.read_timeout_seconds)

                if protocol == ProxyProtocol.HTTPS:
                    context = ssl.create_default_context()
                    with context.wrap_socket(
                        connection,
                        server_hostname=str(address),
                    ) as tls_connection:
                        details = self._negotiate(protocol, tls_connection)
                else:
                    details = self._negotiate(protocol, connection)

            latency_ms = (time.perf_counter() - started) * 1000

            return CheckResult(
                stage="protocol",
                status=CheckStatus.PASSED,
                latency_ms=latency_ms,
                details=details,
            )

        except socket.timeout:
            return self._failure("PROTOCOL_TIMEOUT", "Protocol negotiation timed out")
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
            return self._failure("CONNECTION_CLOSED", "Proxy closed the connection")
        except OSError as exc:
            return self._failure("PROTOCOL_IO_ERROR", type(exc).__name__)
        except (ValueError, TypeError, AttributeError):
            return self._failure("PROTOCOL_ERROR", "Invalid protocol response")

    def _negotiate(self, protocol: ProxyProtocol, connection) -> dict:
        if protocol == ProxyProtocol.SOCKS5:
            return self._check_socks5(connection)
        if protocol == ProxyProtocol.SOCKS4:
            return self._check_socks4(connection)
        if protocol == ProxyProtocol.HTTP:
            return self._check_http(connection)
        if protocol == ProxyProtocol.HTTPS:
            return self._check_http(connection)
        raise ValueError("Unsupported protocol")

    def _check_socks5(self, connection) -> dict:
        # Only no-auth is supported by ProxyTransport; do not advertise
        # username/password until credentials are modeled and implemented.
        connection.sendall(b"\x05\x01\x00")
        response = self._recv_exact(connection, 2)

        if response[0] != 0x05:
            raise ValueError("Invalid SOCKS5 version")

        if response[1] != 0x00:
            raise ValueError(
                "Server selected an unsupported SOCKS5 authentication method"
            )

        return {
            "protocol": "socks5",
            "authentication_method": response[1],
            "authentication_required": False,
        }

    def _check_socks4(self, connection) -> dict:
        # SOCKS4 requires a CONNECT request. The destination is loopback only.
        # A refusal response is sufficient to confirm SOCKS4 protocol support.
        request = (
            b"\x04\x01"
            + (1).to_bytes(2, "big")
            + b"\x7f\x00\x00\x01"
            + b"\x00"
        )
        connection.sendall(request)
        response = self._recv_exact(connection, 8)

        if response[0] not in (0x00, 0x04):
            raise ValueError("Invalid SOCKS4 reply format")

        if response[1] not in (0x5A, 0x5B, 0x5C, 0x5D):
            raise ValueError("Invalid SOCKS4 reply code")

        return {
            "protocol": "socks4",
            "reply_code": response[1],
            "connection_established": response[1] == 0x5A,
        }

    def _check_http(self, connection) -> dict:
        # CONNECT target is explicitly loopback, never an Internet destination.
        request = (
            b"CONNECT 127.0.0.1:1 HTTP/1.1\r\n"
            b"Host: 127.0.0.1:1\r\n"
            b"Proxy-Connection: close\r\n"
            b"\r\n"
        )
        connection.sendall(request)

        status_line = self._recv_line(connection, self.MAX_STATUS_LINE)
        try:
            version, status_code, _reason = status_line.decode(
                "iso-8859-1"
            ).rstrip("\r\n").split(" ", 2)
        except ValueError as exc:
            raise ValueError("Malformed HTTP status line") from exc

        if version not in ("HTTP/1.0", "HTTP/1.1"):
            raise ValueError("Unsupported HTTP version")

        if len(status_code) != 3 or not status_code.isdigit():
            raise ValueError("Invalid HTTP status code")

        code = int(status_code)
        if not 100 <= code <= 599:
            raise ValueError("HTTP status code out of range")

        return {
            "protocol": "https" if isinstance(connection, ssl.SSLSocket) else "http",
            "http_status": code,
            "connect_accepted": 200 <= code < 300,
            "proxy_auth_required": code == 407,
        }

    @staticmethod
    def _recv_exact(connection, size: int) -> bytes:
        chunks = []
        remaining = size

        while remaining:
            chunk = connection.recv(remaining)
            if not chunk:
                raise ConnectionResetError("Unexpected end of response")
            chunks.append(chunk)
            remaining -= len(chunk)

        return b"".join(chunks)

    @staticmethod
    def _recv_line(connection, limit: int) -> bytes:
        data = bytearray()

        while len(data) < limit:
            char = connection.recv(1)
            if not char:
                raise ConnectionResetError("Unexpected end of HTTP response")
            data.extend(char)
            if data.endswith(b"\r\n"):
                return bytes(data)

        raise ValueError("HTTP status line is too long")

    @staticmethod
    def _failure(code: str, message: str) -> CheckResult:
        return CheckResult(
            stage="protocol",
            status=CheckStatus.FAILED,
            error_code=code,
            error_message=message,
        )
