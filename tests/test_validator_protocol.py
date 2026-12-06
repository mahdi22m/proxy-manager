import socket
import ssl

import pytest

from proxy_manager.storage.models import ProxyProtocol
from proxy_manager.validator.models import CheckStatus
from proxy_manager.validator.protocol import ProtocolChecker


class FakeConnection:
    def __init__(self, response=b""):
        self.response = bytearray(response)
        self.sent = []
        self.timeout = None
        self.closed = False

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.closed = True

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


class FakeProxy:
    def __init__(self, protocol="socks5", ip="127.0.0.1", port=1080):
        self.protocol = protocol
        self.ip = ip
        self.port = port


def checker():
    return ProtocolChecker(
        allow_loopback_targets=True,
        allow_public_targets=True,
    )


def install_connection(monkeypatch, connection):
    monkeypatch.setattr(
        "proxy_manager.validator.protocol.socket.create_connection",
        lambda *args, **kwargs: connection,
    )


def test_public_targets_are_disabled_by_default(monkeypatch):
    def unexpected(*args, **kwargs):
        raise AssertionError("Network access must not happen")

    monkeypatch.setattr(
        "proxy_manager.validator.protocol.socket.create_connection",
        unexpected,
    )

    result = ProtocolChecker().check(FakeProxy(ip="8.8.8.8"))
    assert result.status == CheckStatus.SKIPPED
    assert result.error_code == "PUBLIC_TARGETS_DISABLED"


def test_loopback_targets_are_disabled_by_default(monkeypatch):
    def unexpected(*args, **kwargs):
        raise AssertionError("Network access must not happen")

    monkeypatch.setattr(
        "proxy_manager.validator.protocol.socket.create_connection",
        unexpected,
    )

    result = ProtocolChecker().check(FakeProxy())
    assert result.status == CheckStatus.SKIPPED
    assert result.error_code == "LOOPBACK_NOT_ALLOWED"


@pytest.mark.parametrize(
    "ip",
    ["10.0.0.1", "192.168.1.1", "169.254.1.1", "224.0.0.1", "192.0.2.1"],
)
def test_non_public_targets_are_rejected(ip, monkeypatch):
    def unexpected(*args, **kwargs):
        raise AssertionError("Network access must not happen")

    monkeypatch.setattr(
        "proxy_manager.validator.protocol.socket.create_connection",
        unexpected,
    )

    result = checker().check(FakeProxy(ip=ip))
    assert result.status == CheckStatus.FAILED
    assert result.error_code == "NON_PUBLIC_TARGET"


def test_invalid_ip_is_rejected():
    result = checker().check(FakeProxy(ip="not-an-ip"))
    assert result.status == CheckStatus.FAILED
    assert result.error_code == "INVALID_TARGET"


@pytest.mark.parametrize("port", [0, -1, 65536, True, "1080"])
def test_invalid_port_is_rejected_without_connection(port, monkeypatch):
    def unexpected(*args, **kwargs):
        raise AssertionError("Network access must not happen")

    monkeypatch.setattr(
        "proxy_manager.validator.protocol.socket.create_connection",
        unexpected,
    )

    result = checker().check(FakeProxy(port=port))
    assert result.status == CheckStatus.FAILED
    assert result.error_code == "INVALID_PORT"


def test_unsupported_protocol_is_rejected_without_connection(monkeypatch):
    def unexpected(*args, **kwargs):
        raise AssertionError("Network access must not happen")

    monkeypatch.setattr(
        "proxy_manager.validator.protocol.socket.create_connection",
        unexpected,
    )

    result = checker().check(FakeProxy(protocol="unknown"))
    assert result.status == CheckStatus.FAILED
    assert result.error_code == "UNSUPPORTED_PROTOCOL"


def test_socks5_no_authentication(monkeypatch):
    connection = FakeConnection(b"\x05\x00")
    install_connection(monkeypatch, connection)

    result = checker().check(FakeProxy("socks5"))

    assert result.status == CheckStatus.PASSED
    assert result.details["authentication_method"] == 0
    assert result.details["authentication_required"] is False
    assert connection.sent == [b"\x05\x01\x00"]


def test_socks5_username_password_is_not_supported(monkeypatch):
    connection = FakeConnection(b"\x05\x02")
    install_connection(monkeypatch, connection)

    result = checker().check(FakeProxy("socks5"))

    assert result.status == CheckStatus.FAILED
    assert result.error_code == "PROTOCOL_ERROR"
    assert connection.sent == [b"\x05\x01\x00"]


def test_socks5_rejects_invalid_version(monkeypatch):
    install_connection(monkeypatch, FakeConnection(b"\x04\x00"))

    result = checker().check(FakeProxy("socks5"))

    assert result.status == CheckStatus.FAILED
    assert result.error_code == "PROTOCOL_ERROR"


def test_socks5_rejects_no_acceptable_method(monkeypatch):
    install_connection(monkeypatch, FakeConnection(b"\x05\xff"))

    result = checker().check(FakeProxy("socks5"))

    assert result.status == CheckStatus.FAILED
    assert result.error_code == "PROTOCOL_ERROR"


@pytest.mark.parametrize("method", [0x01, 0x02, 0x03, 0x80])
def test_socks5_rejects_unoffered_authentication_methods(monkeypatch, method):
    install_connection(
        monkeypatch,
        FakeConnection(bytes([0x05, method])),
    )

    result = checker().check(FakeProxy("socks5"))

    assert result.status == CheckStatus.FAILED
    assert result.error_code == "PROTOCOL_ERROR"


@pytest.mark.parametrize("reply", [0x5A, 0x5B, 0x5C, 0x5D])
def test_socks4_valid_reply_codes(monkeypatch, reply):
    response = bytes([0x00, reply, 0, 1, 127, 0, 0, 1])
    connection = FakeConnection(response)
    install_connection(monkeypatch, connection)

    result = checker().check(FakeProxy("socks4"))

    assert result.status == CheckStatus.PASSED
    assert result.details["reply_code"] == reply
    assert connection.sent[0].startswith(b"\x04\x01")
    assert b"\x7f\x00\x00\x01" in connection.sent[0]


def test_socks4_rejects_invalid_reply(monkeypatch):
    install_connection(
        monkeypatch,
        FakeConnection(b"\x00\x00\x00\x01\x7f\x00\x00\x01"),
    )

    result = checker().check(FakeProxy("socks4"))

    assert result.status == CheckStatus.FAILED
    assert result.error_code == "PROTOCOL_ERROR"


@pytest.mark.parametrize(
    ("response", "expected"),
    [
        (b"HTTP/1.1 200 Connection Established\r\n", 200),
        (b"HTTP/1.1 407 Proxy Authentication Required\r\n", 407),
        (b"HTTP/1.0 502 Bad Gateway\r\n", 502),
    ],
)
def test_http_valid_status_lines(monkeypatch, response, expected):
    connection = FakeConnection(response)
    install_connection(monkeypatch, connection)

    result = checker().check(FakeProxy("http"))

    assert result.status == CheckStatus.PASSED
    assert result.details["http_status"] == expected
    assert b"CONNECT 127.0.0.1:1 HTTP/1.1" in connection.sent[0]


@pytest.mark.parametrize(
    "response",
    [
        b"NOT HTTP\r\n",
        b"HTTP/2 200 OK\r\n",
        b"HTTP/1.1 ABC Invalid\r\n",
        b"HTTP/1.1 999 Invalid\r\n",
    ],
)
def test_http_rejects_invalid_status_lines(monkeypatch, response):
    install_connection(monkeypatch, FakeConnection(response))

    result = checker().check(FakeProxy("http"))

    assert result.status == CheckStatus.FAILED
    assert result.error_code == "PROTOCOL_ERROR"


def test_https_uses_verified_tls_and_http_negotiation(monkeypatch):
    connection = FakeConnection(b"HTTP/1.1 200 Connection Established\r\n")

    class FakeTLSContext:
        def __init__(self):
            self.server_hostname = None

        def wrap_socket(self, sock, server_hostname):
            self.server_hostname = server_hostname
            return connection

    context = FakeTLSContext()
    install_connection(monkeypatch, connection)
    monkeypatch.setattr(
        "proxy_manager.validator.protocol.ssl.create_default_context",
        lambda: context,
    )

    result = checker().check(FakeProxy("https"))

    assert result.status == CheckStatus.PASSED
    assert result.details["http_status"] == 200
    assert context.server_hostname == "127.0.0.1"


def test_connection_timeout(monkeypatch):
    def timeout(*args, **kwargs):
        raise socket.timeout

    monkeypatch.setattr(
        "proxy_manager.validator.protocol.socket.create_connection",
        timeout,
    )

    result = checker().check(FakeProxy())
    assert result.status == CheckStatus.FAILED
    assert result.error_code == "PROTOCOL_TIMEOUT"


def test_connection_refused(monkeypatch):
    def refused(*args, **kwargs):
        raise ConnectionRefusedError

    monkeypatch.setattr(
        "proxy_manager.validator.protocol.socket.create_connection",
        refused,
    )

    result = checker().check(FakeProxy())
    assert result.status == CheckStatus.FAILED
    assert result.error_code == "CONNECTION_REFUSED"


def test_tls_certificate_error_is_reported(monkeypatch):
    connection = FakeConnection()
    install_connection(monkeypatch, connection)

    class FakeTLSContext:
        def wrap_socket(self, sock, server_hostname):
            raise ssl.SSLCertVerificationError("private certificate detail")

    monkeypatch.setattr(
        "proxy_manager.validator.protocol.ssl.create_default_context",
        FakeTLSContext,
    )

    result = checker().check(FakeProxy("https"))

    assert result.status == CheckStatus.FAILED
    assert result.error_code == "TLS_CERTIFICATE_INVALID"
    assert "private certificate detail" not in (result.error_message or "")


def test_protocol_io_error_is_sanitized(monkeypatch):
    def failed(*args, **kwargs):
        raise OSError("sensitive network detail")

    monkeypatch.setattr(
        "proxy_manager.validator.protocol.socket.create_connection",
        failed,
    )

    result = checker().check(FakeProxy())

    assert result.status == CheckStatus.FAILED
    assert result.error_code == "PROTOCOL_IO_ERROR"
    assert result.error_message == "OSError"


def test_invalid_checker_options():
    with pytest.raises(ValueError):
        ProtocolChecker(allow_public_targets=1)

    with pytest.raises(ValueError):
        ProtocolChecker(allow_loopback_targets=1)
