import socket

import pytest

from proxy_manager.validator.functionality import ProxyFunctionalityChecker
from proxy_manager.validator.models import CheckStatus


class FakeConnection:
    def __init__(self, response):
        self.response = bytearray(response)
        self.sent = []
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

    def close(self):
        self.closed = True


class FakeProxy:
    def __init__(self, protocol="socks5", ip="127.0.0.1", port=1080):
        self.protocol = protocol
        self.ip = ip
        self.port = port


def checker():
    return ProxyFunctionalityChecker(allow_loopback_targets=True)


def install_connection(monkeypatch, connection):
    monkeypatch.setattr(
        "proxy_manager.validator.functionality.socket.create_connection",
        lambda *args, **kwargs: connection,
    )


def test_loopback_proxy_is_disabled_by_default(monkeypatch):
    def unexpected(*args, **kwargs):
        raise AssertionError("Network access must not happen")

    monkeypatch.setattr(
        "proxy_manager.validator.functionality.socket.create_connection",
        unexpected,
    )
    result = ProxyFunctionalityChecker().check(FakeProxy(), target_port=9000)
    assert result.status == CheckStatus.SKIPPED
    assert result.error_code == "LOOPBACK_NOT_ALLOWED"


def test_public_destination_is_disabled_by_default(monkeypatch):
    def unexpected(*args, **kwargs):
        raise AssertionError("Network access must not happen")

    monkeypatch.setattr(
        "proxy_manager.validator.functionality.socket.create_connection",
        unexpected,
    )
    result = checker().check(
        FakeProxy(),
        target_host="8.8.8.8",
        target_port=443,
    )
    assert result.status == CheckStatus.SKIPPED
    assert result.error_code == "PUBLIC_DESTINATIONS_DISABLED"


@pytest.mark.parametrize(
    "host",
    ["10.0.0.1", "192.168.1.1", "169.254.1.1", "224.0.0.1", "192.0.2.1"],
)
def test_non_global_destination_is_rejected(host):
    result = checker().check(
        FakeProxy(),
        target_host=host,
        target_port=9000,
    )
    assert result.status == CheckStatus.FAILED
    assert result.error_code == "NON_PUBLIC_DESTINATION"


def test_invalid_destination_is_rejected():
    result = checker().check(
        FakeProxy(),
        target_host="not-an-ip",
        target_port=9000,
    )
    assert result.error_code == "INVALID_DESTINATION"


@pytest.mark.parametrize("port", [0, -1, 65536, True, "9000"])
def test_invalid_destination_port_is_rejected(port):
    result = checker().check(FakeProxy(), target_port=port)
    assert result.error_code == "INVALID_DESTINATION_PORT"


def test_invalid_payload_is_rejected():
    result = checker().check(
        FakeProxy(),
        target_port=9000,
        payload="not-bytes",
    )
    assert result.error_code == "INVALID_PAYLOAD"


def test_invalid_expected_response_is_rejected():
    result = checker().check(
        FakeProxy(),
        target_port=9000,
        expected_response=b"",
    )
    assert result.error_code == "INVALID_EXPECTED_RESPONSE"


def test_socks5_tunnel_relays_expected_data(monkeypatch):
    # Greeting + CONNECT reply (IPv4 bound address and port) + echo response.
    response = (
        b"\x05\x00"
        + b"\x05\x00\x00\x01\x7f\x00\x00\x01\x23\x28"
        + b"proxy-manager-probe"
    )
    connection = FakeConnection(response)
    install_connection(monkeypatch, connection)

    result = checker().check(FakeProxy(), target_port=9000)

    assert result.status == CheckStatus.PASSED
    assert result.details["tunnel_established"] is True
    assert result.details["bytes_received"] == len(b"proxy-manager-probe")
    assert connection.sent[0] == b"\x05\x01\x00"
    assert connection.sent[1].startswith(b"\x05\x01\x00\x01")


def test_socks5_rejects_failed_connect(monkeypatch):
    response = b"\x05\x00" + b"\x05\x05\x00\x01\x7f\x00\x00\x01\x00\x00"
    install_connection(monkeypatch, FakeConnection(response))

    result = checker().check(FakeProxy(), target_port=9000)
    assert result.status == CheckStatus.FAILED
    assert result.error_code == "FUNCTIONALITY_PROTOCOL_ERROR"


def test_socks4_tunnel_relays_expected_data(monkeypatch):
    response = b"\x00\x5a\x00\x01\x7f\x00\x00\x01proxy-manager-probe"
    connection = FakeConnection(response)
    install_connection(monkeypatch, connection)

    result = checker().check(FakeProxy("socks4"), target_port=9000)

    assert result.status == CheckStatus.PASSED
    assert connection.sent[0].startswith(b"\x04\x01")
    assert b"\x7f\x00\x00\x01" in connection.sent[0]


def test_socks4_rejects_ipv6_destination():
    result = checker().check(
        FakeProxy("socks4"),
        target_host="::1",
        target_port=9000,
    )
    assert result.status == CheckStatus.FAILED
    assert result.error_code == "FUNCTIONALITY_PROTOCOL_ERROR"


def test_http_connect_tunnel_relays_expected_data(monkeypatch):
    response = (
        b"HTTP/1.1 200 Connection Established\r\n"
        b"Proxy-Agent: local-test\r\n"
        b"\r\n"
        b"proxy-manager-probe"
    )
    connection = FakeConnection(response)
    install_connection(monkeypatch, connection)

    result = checker().check(FakeProxy("http"), target_port=9000)

    assert result.status == CheckStatus.PASSED
    assert b"CONNECT 127.0.0.1:9000 HTTP/1.1\r\n" in connection.sent[0]


def test_http_connect_rejection_fails(monkeypatch):
    connection = FakeConnection(
        b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n"
    )
    install_connection(monkeypatch, connection)

    result = checker().check(FakeProxy("http"), target_port=9000)
    assert result.status == CheckStatus.FAILED
    assert result.error_code == "FUNCTIONALITY_PROTOCOL_ERROR"


def test_connection_timeout(monkeypatch):
    def timeout(*args, **kwargs):
        raise socket.timeout

    monkeypatch.setattr(
        "proxy_manager.validator.functionality.socket.create_connection",
        timeout,
    )
    result = checker().check(FakeProxy(), target_port=9000)
    assert result.error_code == "FUNCTIONALITY_TIMEOUT"


def test_connection_refused(monkeypatch):
    def refused(*args, **kwargs):
        raise ConnectionRefusedError

    monkeypatch.setattr(
        "proxy_manager.validator.functionality.socket.create_connection",
        refused,
    )
    result = checker().check(FakeProxy(), target_port=9000)
    assert result.error_code == "CONNECTION_REFUSED"


def test_unexpected_relay_response_fails(monkeypatch):
    response = (
        b"\x05\x00"
        + b"\x05\x00\x00\x01\x7f\x00\x00\x01\x23\x28"
        + b"X" * len(b"proxy-manager-probe")
    )
    install_connection(monkeypatch, FakeConnection(response))

    result = checker().check(FakeProxy(), target_port=9000)
    assert result.status == CheckStatus.FAILED
    assert result.error_code == "UNEXPECTED_RESPONSE"


def test_invalid_checker_options():
    with pytest.raises(ValueError):
        ProxyFunctionalityChecker(allow_public_targets=1)

    with pytest.raises(ValueError):
        ProxyFunctionalityChecker(allow_loopback_targets=1)

    with pytest.raises(ValueError):
        ProxyFunctionalityChecker(allow_public_destinations=1)

def test_socks5_rejects_unoffered_auth_method(monkeypatch):
    # The proxy selects username/password even though only no-auth was offered.
    install_connection(monkeypatch, FakeConnection(b"\x05\x02"))

    result = checker().check(FakeProxy(), target_port=9000)

    assert result.status == CheckStatus.FAILED
    assert result.error_code == "FUNCTIONALITY_PROTOCOL_ERROR"


def test_http_connect_rejects_oversized_total_headers(monkeypatch):
    # Each line is individually small, but the complete header block exceeds
    # the configured 4096-byte limit.
    headers = b"X-Test: " + (b"a" * 100) + b"\r\n"
    response = (
        b"HTTP/1.1 200 Connection Established\r\n"
        + headers * 41
        + b"\r\n"
    )
    install_connection(monkeypatch, FakeConnection(response))

    result = checker().check(FakeProxy("http"), target_port=9000)

    assert result.status == CheckStatus.FAILED
    assert result.error_code == "FUNCTIONALITY_PROTOCOL_ERROR"

def test_https_probe_preserves_safe_protocol_error_reason():
    def failed_probe(proxy):
        raise ValueError("Missing HTTP Content-Length")

    subject = ProxyFunctionalityChecker(
        allow_public_targets=True,
        allow_public_destinations=True,
        https_probe=failed_probe,
    )

    result = subject.check(
        FakeProxy(ip="8.8.8.8"),
        target_port=443,
    )

    assert result.status == CheckStatus.FAILED
    assert result.error_code == "FUNCTIONALITY_PROTOCOL_ERROR"
    assert result.error_message == "Missing HTTP Content-Length"


def test_https_probe_sanitizes_multiline_error_message():
    def failed_probe(proxy):
        raise ValueError("Malformed response\nInternal detail")

    subject = ProxyFunctionalityChecker(
        allow_public_targets=True,
        allow_public_destinations=True,
        https_probe=failed_probe,
    )

    result = subject.check(
        FakeProxy(ip="8.8.8.8"),
        target_port=443,
    )

    assert result.error_code == "FUNCTIONALITY_PROTOCOL_ERROR"
    assert result.error_message == "Malformed response Internal detail"

