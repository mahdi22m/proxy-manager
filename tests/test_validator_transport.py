import ipaddress

import pytest

from proxy_manager.storage.models import ProxyProtocol
from proxy_manager.validator.transport import ProxyTransport


class FakeConnection:
    def __init__(self, response=b""):
        self.response = bytearray(response)
        self.sent = []
        self.closed = False
        self.timeout = None

    def settimeout(self, value):
        self.timeout = value

    def sendall(self, data):
        self.sent.append(data)

    def recv(self, size):
        if not self.response:
            return b""
        result = self.response[:size]
        del self.response[:size]
        return bytes(result)

    def close(self):
        self.closed = True


def make_transport(monkeypatch, response=b""):
    connection = FakeConnection(response)

    monkeypatch.setattr(
        "proxy_manager.validator.transport.socket.create_connection",
        lambda *args, **kwargs: connection,
    )

    return ProxyTransport(), connection


def target():
    return ipaddress.ip_address("127.0.0.1")


def test_socks5_establishes_tunnel_and_closes_connection(monkeypatch):
    response = (
        b"\x05\x00"
        + b"\x05\x00\x00\x01\x7f\x00\x00\x01\x23\x28"
    )
    transport, connection = make_transport(monkeypatch, response)

    with transport.open_tunnel(
        "127.0.0.1", 1080, ProxyProtocol.SOCKS5, target(), 9000
    ) as stream:
        assert stream is connection
        assert connection.closed is False

    assert connection.sent[0] == b"\x05\x01\x00"
    assert connection.sent[1].startswith(b"\x05\x01\x00\x01")
    assert connection.closed is True


def test_socks5_rejects_unoffered_auth_method(monkeypatch):
    transport, connection = make_transport(monkeypatch, b"\x05\x02")

    with pytest.raises(ValueError):
        with transport.open_tunnel(
            "127.0.0.1", 1080, ProxyProtocol.SOCKS5, target(), 9000
        ):
            pass

    assert connection.closed is True


def test_socks5_rejects_failed_connect(monkeypatch):
    response = (
        b"\x05\x00"
        + b"\x05\x05\x00\x01\x7f\x00\x00\x01\x00\x00"
    )
    transport, connection = make_transport(monkeypatch, response)

    with pytest.raises(ValueError):
        with transport.open_tunnel(
            "127.0.0.1", 1080, ProxyProtocol.SOCKS5, target(), 9000
        ):
            pass

    assert connection.closed is True


def test_socks5_rejects_invalid_address_type(monkeypatch):
    response = b"\x05\x00" + b"\x05\x00\x00\x09"
    transport, connection = make_transport(monkeypatch, response)

    with pytest.raises(ValueError):
        with transport.open_tunnel(
            "127.0.0.1", 1080, ProxyProtocol.SOCKS5, target(), 9000
        ):
            pass

    assert connection.closed is True


def test_socks4_establishes_tunnel(monkeypatch):
    response = b"\x00\x5a\x00\x01\x7f\x00\x00\x01"
    transport, connection = make_transport(monkeypatch, response)

    with transport.open_tunnel(
        "127.0.0.1",
        1080,
        ProxyProtocol.SOCKS4,
        target(),
        9000,
    ):
        pass

    assert connection.sent[0].startswith(b"\x04\x01")
    assert connection.closed is True


def test_socks4_rejects_ipv6_destination_before_connect(monkeypatch):
    def unexpected_connect(*args, **kwargs):
        raise AssertionError("Connection must not be opened")

    monkeypatch.setattr(
        "proxy_manager.validator.transport.socket.create_connection",
        unexpected_connect,
    )

    with pytest.raises(ValueError):
        with ProxyTransport().open_tunnel(
            "127.0.0.1",
            1080,
            ProxyProtocol.SOCKS4,
            ipaddress.ip_address("::1"),
            9000,
        ):
            pass


def test_http_connect_establishes_tunnel(monkeypatch):
    response = (
        b"HTTP/1.1 200 Connection Established\r\n"
        b"Proxy-Agent: local-test\r\n"
        b"\r\n"
    )
    transport, connection = make_transport(monkeypatch, response)

    with transport.open_tunnel(
        "127.0.0.1", 8080, ProxyProtocol.HTTP, target(), 9000
    ):
        pass

    assert b"CONNECT 127.0.0.1:9000 HTTP/1.1\r\n" in connection.sent[0]
    assert connection.closed is True


def test_http_connect_rejects_non_200_status(monkeypatch):
    response = b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n"
    transport, connection = make_transport(monkeypatch, response)

    with pytest.raises(ValueError):
        with transport.open_tunnel(
            "127.0.0.1", 8080, ProxyProtocol.HTTP, target(), 9000
        ):
            pass

    assert connection.closed is True


def test_http_connect_rejects_oversized_total_headers(monkeypatch):
    headers = b"X-Test: " + (b"a" * 100) + b"\r\n"
    response = (
        b"HTTP/1.1 200 Connection Established\r\n"
        + headers * 41
        + b"\r\n"
    )
    transport, connection = make_transport(monkeypatch, response)

    with pytest.raises(ValueError, match="too large"):
        with transport.open_tunnel(
            "127.0.0.1", 8080, ProxyProtocol.HTTP, target(), 9000
        ):
            pass

    assert connection.closed is True


def test_http_connect_rejects_oversized_status_line(monkeypatch):
    response = b"HTTP/1.1 200 " + (b"a" * 4100) + b"\r\n"
    transport, connection = make_transport(monkeypatch, response)

    with pytest.raises(ValueError, match="too long"):
        with transport.open_tunnel(
            "127.0.0.1", 8080, ProxyProtocol.HTTP, target(), 9000
        ):
            pass

    assert connection.closed is True


def test_incomplete_socks5_response_closes_connection(monkeypatch):
    transport, connection = make_transport(monkeypatch, b"\x05")

    with pytest.raises(ConnectionResetError):
        with transport.open_tunnel(
            "127.0.0.1", 1080, ProxyProtocol.SOCKS5, target(), 9000
        ):
            pass

    assert connection.closed is True


def test_connection_is_closed_when_context_body_raises(monkeypatch):
    response = (
        b"\x05\x00"
        + b"\x05\x00\x00\x01\x7f\x00\x00\x01\x23\x28"
    )
    transport, connection = make_transport(monkeypatch, response)

    with pytest.raises(RuntimeError):
        with transport.open_tunnel(
            "127.0.0.1", 1080, ProxyProtocol.SOCKS5, target(), 9000
        ):
            raise RuntimeError("test failure")

    assert connection.closed is True


def test_unsupported_protocol_is_rejected_before_connect(monkeypatch):
    def unexpected_connect(*args, **kwargs):
        raise AssertionError("Connection must not be opened")

    monkeypatch.setattr(
        "proxy_manager.validator.transport.socket.create_connection",
        unexpected_connect,
    )

    with pytest.raises(ValueError):
        with ProxyTransport().open_tunnel(
            "127.0.0.1",
            1080,
            "unsupported",
            target(),
            9000,
        ):
            pass


def test_https_stream_close_error_still_closes_underlying_connection(monkeypatch):
    class FakeTLSStream:
        def __init__(self, connection):
            self.connection = connection

        def sendall(self, data):
            self.connection.sendall(data)

        def recv(self, size):
            return self.connection.recv(size)

        def close(self):
            raise OSError("TLS close failed")

    class FakeTLSContext:
        def wrap_socket(self, connection, *, server_hostname):
            assert server_hostname == "127.0.0.1"
            return FakeTLSStream(connection)

    response = b"HTTP/1.1 200 Connection Established\r\n\r\n"
    transport, connection = make_transport(monkeypatch, response)

    monkeypatch.setattr(
        "proxy_manager.validator.transport.ssl.create_default_context",
        FakeTLSContext,
    )

    with pytest.raises(OSError, match="TLS close failed"):
        with transport.open_tunnel(
            "127.0.0.1", 8443, ProxyProtocol.HTTPS, target(), 9000
        ):
            pass

    assert connection.closed is True


def test_https_handshake_failure_closes_underlying_connection(monkeypatch):
    import ssl

    class FakeTLSContext:
        def wrap_socket(self, connection, *, server_hostname):
            assert server_hostname == "127.0.0.1"
            raise ssl.SSLError("TLS handshake failed")

    transport, connection = make_transport(monkeypatch)

    monkeypatch.setattr(
        "proxy_manager.validator.transport.ssl.create_default_context",
        FakeTLSContext,
    )

    with pytest.raises(ssl.SSLError):
        with transport.open_tunnel(
            "127.0.0.1", 8443, ProxyProtocol.HTTPS, target(), 9000
        ):
            pass

    assert connection.closed is True
