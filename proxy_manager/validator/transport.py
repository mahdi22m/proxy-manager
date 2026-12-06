from contextlib import contextmanager
import ipaddress
import socket
import ssl

from proxy_manager.storage.models import ProxyProtocol
from proxy_manager.validator.config import ValidationConfig


class ProxyTransport:
    """
    Establish a proxy tunnel and expose its bidirectional byte stream.

    This class does not decide which proxy targets or destinations are safe.
    Callers must enforce those policies before opening a tunnel.
    """

    MAX_REPLY_SIZE = 4096

    def __init__(self, config: ValidationConfig | None = None):
        self.config = config or ValidationConfig()

    @contextmanager
    def open_tunnel(
        self,
        proxy_ip: str,
        proxy_port: int,
        protocol: ProxyProtocol,
        target: ipaddress.IPv4Address | ipaddress.IPv6Address,
        target_port: int,
    ):
        if not isinstance(protocol, ProxyProtocol):
            raise ValueError("Unsupported proxy protocol")

        if protocol == ProxyProtocol.SOCKS4 and target.version != 4:
            raise ValueError("SOCKS4 requires an IPv4 destination")

        connection = socket.create_connection(
            (proxy_ip, proxy_port),
            timeout=self.config.connect_timeout_seconds,
        )
        stream = connection

        try:
            connection.settimeout(self.config.read_timeout_seconds)

            if protocol == ProxyProtocol.HTTPS:
                context = ssl.create_default_context()
                stream = context.wrap_socket(
                    connection,
                    server_hostname=proxy_ip,
                )

            self._establish_tunnel(
                stream,
                protocol,
                target,
                target_port,
            )
            yield stream
        finally:
            try:
                if stream is not connection:
                    stream.close()
            finally:
                connection.close()

    def _establish_tunnel(self, connection, protocol, target, port):
        if protocol == ProxyProtocol.SOCKS5:
            self._socks5_tunnel(connection, target, port)
        elif protocol == ProxyProtocol.SOCKS4:
            self._socks4_tunnel(connection, target, port)
        elif protocol in (ProxyProtocol.HTTP, ProxyProtocol.HTTPS):
            self._http_tunnel(connection, target, port)
        else:
            raise ValueError("Unsupported protocol")

    def _socks5_tunnel(self, connection, target, port):
        connection.sendall(b"\x05\x01\x00")
        greeting = self._recv_exact(connection, 2)

        if greeting != b"\x05\x00":
            raise ValueError("SOCKS5 no-authentication method rejected")

        if target.version == 4:
            address = b"\x01" + target.packed
        else:
            address = b"\x04" + target.packed

        request = b"\x05\x01\x00" + address + port.to_bytes(2, "big")
        connection.sendall(request)

        header = self._recv_exact(connection, 4)
        if header[0] != 0x05 or header[1] != 0x00 or header[2] != 0x00:
            raise ValueError("SOCKS5 CONNECT request failed")

        atyp = header[3]
        if atyp == 0x01:
            self._recv_exact(connection, 4)
        elif atyp == 0x04:
            self._recv_exact(connection, 16)
        elif atyp == 0x03:
            length = self._recv_exact(connection, 1)[0]
            if length == 0:
                raise ValueError("Invalid SOCKS5 domain address")
            self._recv_exact(connection, length)
        else:
            raise ValueError("Invalid SOCKS5 address type")

        self._recv_exact(connection, 2)

    def _socks4_tunnel(self, connection, target, port):
        if target.version != 4:
            raise ValueError("SOCKS4 requires an IPv4 destination")

        request = (
            b"\x04\x01"
            + port.to_bytes(2, "big")
            + target.packed
            + b"\x00"
        )
        connection.sendall(request)

        response = self._recv_exact(connection, 8)
        if response[0] != 0x00 or response[1] != 0x5A:
            raise ValueError("SOCKS4 CONNECT request failed")

    def _http_tunnel(self, connection, target, port):
        authority = f"{target}:{port}"
        request = (
            f"CONNECT {authority} HTTP/1.1\r\n"
            f"Host: {authority}\r\n"
            "Proxy-Connection: Keep-Alive\r\n"
            "\r\n"
        ).encode("ascii")
        connection.sendall(request)

        status_line = self._recv_line(connection, self.MAX_REPLY_SIZE)
        parts = status_line.decode("iso-8859-1").rstrip("\r\n").split(" ", 2)

        if len(parts) < 2 or parts[0] not in ("HTTP/1.0", "HTTP/1.1"):
            raise ValueError("Invalid HTTP CONNECT response")

        code = parts[1]
        if len(code) != 3 or not code.isdigit() or int(code) != 200:
            raise ValueError("HTTP CONNECT was not accepted")

        total_header_size = len(status_line)

        while True:
            line = self._recv_line(connection, self.MAX_REPLY_SIZE)
            total_header_size += len(line)

            if total_header_size > self.MAX_REPLY_SIZE:
                raise ValueError("HTTP CONNECT headers are too large")

            if line == b"\r\n":
                break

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
    def _recv_line(connection, limit):
        data = bytearray()
        while len(data) < limit:
            chunk = connection.recv(1)
            if not chunk:
                raise ConnectionResetError("Unexpected end of response")
            data.extend(chunk)
            if data.endswith(b"\r\n"):
                return bytes(data)
        raise ValueError("Response line is too long")
