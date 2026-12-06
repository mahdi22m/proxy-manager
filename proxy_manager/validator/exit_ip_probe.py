import ipaddress
import socket
import ssl

from proxy_manager.validator.transport import ProxyTransport


class _BufferedReader:
    """Read response data in blocks while retaining read-ahead bytes."""

    def __init__(self, stream):
        self.stream = stream
        self.buffer = bytearray()

    def read_line(self, limit):
        while True:
            end = self.buffer.find(b"\r\n")

            if end >= 0:
                line_size = end + 2
                if line_size > limit:
                    raise ValueError("HTTP response line is too long")

                line = bytes(self.buffer[:line_size])
                del self.buffer[:line_size]
                return line

            if len(self.buffer) >= limit:
                raise ValueError("HTTP response line is too long")

            chunk = self.stream.recv(min(4096, limit - len(self.buffer)))
            if not chunk:
                raise ConnectionResetError("Unexpected end of HTTP response")

            self.buffer.extend(chunk)

    def read_exact(self, size):
        while len(self.buffer) < size:
            chunk = self.stream.recv(min(4096, size - len(self.buffer)))
            if not chunk:
                raise ConnectionResetError("Incomplete HTTP response body")

            self.buffer.extend(chunk)

        result = bytes(self.buffer[:size])
        del self.buffer[:size]
        return result


class ExitIPProbe:
    """
    Retrieve the public exit IP through an explicitly supplied proxy.

    DNS resolution is local. The HTTP request itself is sent through
    the proxy tunnel and protected by destination TLS.
    """

    HOST = "api.ipify.org"
    PORT = 443
    PATH = "/"
    MAX_HEADER_SIZE = 8192
    MAX_BODY_SIZE = 128

    def __init__(
        self,
        transport: ProxyTransport | None = None,
        *,
        resolver=None,
        tls_context_factory=None,
    ):
        self.transport = transport or ProxyTransport()
        self.resolver = resolver or socket.getaddrinfo
        self.tls_context_factory = (
            tls_context_factory or ssl.create_default_context
        )

    def __call__(self, proxy) -> str:
        proxy_ip = self._validate_proxy_ip(proxy)
        proxy_port = self._validate_port(proxy)

        target_ip = self._resolve_target()

        with self.transport.open_tunnel(
            proxy_ip,
            proxy_port,
            proxy.protocol,
            target_ip,
            self.PORT,
        ) as tunnel:
            context = self.tls_context_factory()

            with context.wrap_socket(
                tunnel,
                server_hostname=self.HOST,
            ) as secure_stream:
                secure_stream.sendall(
                    (
                        f"GET {self.PATH} HTTP/1.1\r\n"
                        f"Host: {self.HOST}\r\n"
                        "Accept: text/plain\r\n"
                        "Connection: close\r\n"
                        "User-Agent: ubuntu-proxy-manager/1.0\r\n"
                        "\r\n"
                    ).encode("ascii")
                )

                reader = _BufferedReader(secure_stream)
                content_length = self._read_response(reader)
                body = reader.read_exact(content_length)

                try:
                    return body.decode("ascii").strip()
                except UnicodeDecodeError as exc:
                    raise ValueError(
                        "Exit IP response is not ASCII"
                    ) from exc

    @staticmethod
    def _validate_proxy_ip(proxy) -> str:
        try:
            address = ipaddress.ip_address(proxy.ip)
        except (ValueError, TypeError, AttributeError) as exc:
            raise ValueError("Invalid proxy IP") from exc

        if not ExitIPProbe._is_public_unicast(address):
            raise ValueError("Proxy IP must be globally routable")

        return str(address)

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
    def _validate_port(proxy) -> int:
        port = proxy.port

        if (
            isinstance(port, bool)
            or not isinstance(port, int)
            or not 1 <= port <= 65535
        ):
            raise ValueError("Invalid proxy port")

        return port

    def _resolve_target(self):
        results = self.resolver(
            self.HOST,
            self.PORT,
            type=socket.SOCK_STREAM,
        )

        for result in results:
            try:
                address = ipaddress.ip_address(result[4][0])
            except (ValueError, TypeError, IndexError):
                continue

            if self._is_public_unicast(address):
                return address

        raise OSError("No globally routable endpoint address found")

    def _read_response(self, reader):
        status_line = reader.read_line(self.MAX_HEADER_SIZE)

        parts = status_line.decode("iso-8859-1").rstrip(
            "\r\n"
        ).split(" ", 2)

        if (
            len(parts) < 2
            or parts[0] not in ("HTTP/1.0", "HTTP/1.1")
            or parts[1] != "200"
        ):
            raise ValueError("Exit IP endpoint returned an invalid status")

        total_size = len(status_line)
        headers = {}

        while True:
            line = reader.read_line(self.MAX_HEADER_SIZE)
            total_size += len(line)

            if total_size > self.MAX_HEADER_SIZE:
                raise ValueError("HTTP response headers are too large")

            if line == b"\r\n":
                break

            if b":" not in line:
                raise ValueError("Malformed HTTP response header")

            name, value = line.split(b":", 1)

            try:
                key = name.decode("ascii").strip().lower()
                header_value = value.decode("iso-8859-1").strip()
            except UnicodeDecodeError as exc:
                raise ValueError("Invalid HTTP response header") from exc

            if not key or key in headers:
                raise ValueError("Invalid or duplicate HTTP header")

            headers[key] = header_value

        if "transfer-encoding" in headers:
            raise ValueError(
                "HTTP Transfer-Encoding (including Chunked) is not supported"
            )

        content_length = headers.get("content-length")

        if content_length is None:
            raise ValueError("Missing HTTP Content-Length")

        if not content_length.isascii() or not content_length.isdigit():
            raise ValueError("Invalid HTTP Content-Length")

        content_length = int(content_length)

        if content_length > self.MAX_BODY_SIZE:
            raise ValueError("Exit IP response body is too large")

        return content_length

