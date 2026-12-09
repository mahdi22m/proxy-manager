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

    def read_to_eof(self, limit):
        result = bytearray(self.buffer)
        self.buffer.clear()

        if len(result) > limit:
            raise ValueError("HTTP response body is too large")

        while True:
            remaining = limit + 1 - len(result)
            chunk = self.stream.recv(min(4096, remaining))

            if not chunk:
                return bytes(result)

            result.extend(chunk)

            if len(result) > limit:
                raise ValueError("HTTP response body is too large")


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
                body = self._read_response(reader)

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

            name, value = line[:-2].split(b":", 1)

            if not name or any(
                byte not in
                b"!#$%&'*+-.^_`|~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
                for byte in name
            ):
                raise ValueError("Invalid HTTP response header name")

            if any(
                (byte < 32 and byte != 9) or byte == 127
                for byte in value
            ):
                raise ValueError(
                    "Invalid control character in HTTP response header"
                )

            try:
                key = name.decode("ascii").lower()
                header_value = value.decode("iso-8859-1").strip()
            except UnicodeDecodeError as exc:
                raise ValueError("Invalid HTTP response header") from exc

            if key in headers:
                raise ValueError("Invalid or duplicate HTTP header")

            headers[key] = header_value

        transfer_encoding = headers.get("transfer-encoding")
        content_length = headers.get("content-length")

        if transfer_encoding is not None and content_length is not None:
            raise ValueError(
                "HTTP Transfer-Encoding conflicts with Content-Length"
            )

        if transfer_encoding is not None:
            if transfer_encoding.lower() != "chunked":
                raise ValueError("Unsupported HTTP Transfer-Encoding")

            return self._read_chunked_body(reader)

        if content_length is None:
            return reader.read_to_eof(self.MAX_BODY_SIZE)

        if not content_length.isascii() or not content_length.isdigit():
            raise ValueError("Invalid HTTP Content-Length")

        content_length = int(content_length)

        if content_length > self.MAX_BODY_SIZE:
            raise ValueError("Exit IP response body is too large")

        body = reader.read_exact(content_length)

        if reader.buffer:
            raise ValueError("Unexpected trailing HTTP response data")

        return body

    def _read_chunked_body(self, reader):
        try:
            return self._read_chunked_body_inner(reader)
        except ConnectionResetError as exc:
            raise ValueError(
                "Incomplete Chunked HTTP response"
            ) from exc

    @staticmethod
    def _validate_chunk_extensions(extensions):
        if not extensions:
            return

        token_chars = (
            b"!#$%&'*+-.^_`|~"
            b"0123456789"
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZ"
            b"abcdefghijklmnopqrstuvwxyz"
        )

        index = 0
        length = len(extensions)

        def skip_ows():
            nonlocal index
            while index < length and extensions[index] in (32, 9):
                index += 1

        while index < length:
            skip_ows()

            if index >= length:
                return

            if extensions[index] != 59:
                raise ValueError("Invalid HTTP chunk extension")

            index += 1
            skip_ows()

            name_start = index
            while index < length and extensions[index] in token_chars:
                index += 1

            if index == name_start:
                raise ValueError("Invalid HTTP chunk extension name")

            skip_ows()

            if index < length and extensions[index] == 61:
                index += 1
                skip_ows()

                if index >= length:
                    raise ValueError("Missing HTTP chunk extension value")

                if extensions[index] == 34:
                    index += 1
                    closed = False

                    while index < length:
                        byte = extensions[index]
                        index += 1

                        if byte == 34:
                            closed = True
                            break

                        if byte == 92:
                            if index >= length:
                                raise ValueError(
                                    "Invalid HTTP chunk extension quoted pair"
                                )

                            escaped = extensions[index]
                            index += 1

                            if not (
                                escaped == 9
                                or escaped == 32
                                or 33 <= escaped <= 126
                                or escaped >= 128
                            ):
                                raise ValueError(
                                    "Invalid HTTP chunk extension quoted pair"
                                )

                        elif not (
                            byte == 9
                            or byte == 32
                            or byte == 33
                            or 35 <= byte <= 91
                            or 93 <= byte <= 126
                            or byte >= 128
                        ):
                            raise ValueError(
                                "Invalid HTTP chunk extension quoted string"
                            )

                    if not closed:
                        raise ValueError(
                            "Unterminated HTTP chunk extension quoted string"
                        )
                else:
                    value_start = index

                    while (
                        index < length
                        and extensions[index] in token_chars
                    ):
                        index += 1

                    if index == value_start:
                        raise ValueError("Invalid HTTP chunk extension value")

            skip_ows()

            if index < length and extensions[index] != 59:
                raise ValueError("Malformed HTTP chunk extension")

    def _read_chunked_body_inner(self, reader):
        body = bytearray()
        framing_size = 0

        while True:
            line = reader.read_line(self.MAX_HEADER_SIZE)
            framing_size += len(line)

            if framing_size > self.MAX_HEADER_SIZE:
                raise ValueError("HTTP chunk framing is too large")

            if not line.endswith(b"\r\n"):
                raise ValueError("Malformed HTTP chunk size")

            chunk_line = line[:-2]
            size_token = chunk_line.split(b";", 1)[0]
            extensions = chunk_line[len(size_token):]

            if not size_token or any(
                byte not in b"0123456789abcdefABCDEF"
                for byte in size_token
            ):
                raise ValueError("Invalid HTTP chunk size")

            self._validate_chunk_extensions(extensions)

            chunk_size = int(size_token, 16)

            if chunk_size > self.MAX_BODY_SIZE - len(body):
                raise ValueError("Exit IP response body is too large")

            if chunk_size == 0:
                break

            body.extend(reader.read_exact(chunk_size))

            if reader.read_exact(2) != b"\r\n":
                raise ValueError("Malformed HTTP chunk terminator")

        while True:
            line = reader.read_line(self.MAX_HEADER_SIZE)
            framing_size += len(line)

            if framing_size > self.MAX_HEADER_SIZE:
                raise ValueError("HTTP chunk trailers are too large")

            if line == b"\r\n":
                break

            if not line.endswith(b"\r\n") or b":" not in line:
                raise ValueError("Malformed HTTP chunk trailer")

            name, value = line[:-2].split(b":", 1)

            if any(
                (byte < 32 and byte != 9) or byte == 127
                for byte in value
            ):
                raise ValueError("Invalid control character in HTTP chunk trailer")

            try:
                trailer_name = name.decode("ascii")
            except UnicodeDecodeError as exc:
                raise ValueError("Invalid HTTP chunk trailer") from exc

            if not trailer_name or any(
                char not in
                "!#$%&'*+-.^_`|~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
                for char in trailer_name
            ):
                raise ValueError("Invalid HTTP chunk trailer")

            if trailer_name.lower() in ("content-length", "transfer-encoding"):
                raise ValueError("Forbidden HTTP chunk trailer")

        if reader.buffer:
            raise ValueError("Unexpected trailing HTTP response data")

        return bytes(body)

