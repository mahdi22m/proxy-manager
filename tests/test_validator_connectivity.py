import socket
from types import SimpleNamespace

import pytest

from proxy_manager.validator.connectivity import ConnectivityChecker
from proxy_manager.validator.models import CheckStatus


class FakeSocket:
    def __init__(self):
        self.closed = False

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self.closed = True


def make_proxy(ip="8.8.8.8", port=443):
    return SimpleNamespace(ip=ip, port=port)


def test_public_targets_are_disabled_by_default(monkeypatch):
    def unexpected_connection(*args, **kwargs):
        raise AssertionError("Network access must not happen")

    monkeypatch.setattr(
        "proxy_manager.validator.connectivity.socket.create_connection",
        unexpected_connection,
    )

    result = ConnectivityChecker().check(make_proxy())

    assert result.status == CheckStatus.SKIPPED
    assert result.error_code == "PUBLIC_TARGETS_DISABLED"


def test_loopback_targets_are_disabled_by_default(monkeypatch):
    def unexpected_connection(*args, **kwargs):
        raise AssertionError("Network access must not happen")

    monkeypatch.setattr(
        "proxy_manager.validator.connectivity.socket.create_connection",
        unexpected_connection,
    )

    result = ConnectivityChecker().check(make_proxy("127.0.0.1"))

    assert result.status == CheckStatus.SKIPPED
    assert result.error_code == "LOOPBACK_NOT_ALLOWED"


@pytest.mark.parametrize(
    "ip",
    [
        "10.0.0.1",
        "192.168.1.1",
        "169.254.1.1",
        "224.0.0.1",
        "192.0.2.1",
        "0.0.0.0",
    ],
)
def test_non_global_targets_are_rejected(ip, monkeypatch):
    def unexpected_connection(*args, **kwargs):
        raise AssertionError("Network access must not happen")

    monkeypatch.setattr(
        "proxy_manager.validator.connectivity.socket.create_connection",
        unexpected_connection,
    )

    result = ConnectivityChecker(
        allow_loopback_targets=True,
        allow_public_targets=True,
    ).check(make_proxy(ip))

    assert result.status == CheckStatus.FAILED
    assert result.error_code == "NON_PUBLIC_TARGET"


def test_invalid_ip_is_rejected():
    result = ConnectivityChecker().check(make_proxy("not-an-ip"))

    assert result.status == CheckStatus.FAILED
    assert result.error_code == "INVALID_TARGET"


def test_invalid_port_is_rejected_without_network_access(monkeypatch):
    def unexpected_connection(*args, **kwargs):
        raise AssertionError("Network access must not happen")

    monkeypatch.setattr(
        "proxy_manager.validator.connectivity.socket.create_connection",
        unexpected_connection,
    )

    checker = ConnectivityChecker(allow_public_targets=True)

    for port in (0, 65536, True, "443"):
        result = checker.check(make_proxy(port=port))
        assert result.status == CheckStatus.FAILED
        assert result.error_code == "INVALID_PORT"


def test_successful_tcp_connection(monkeypatch):
    fake_socket = FakeSocket()
    captured = {}

    def fake_connection(address, timeout):
        captured["address"] = address
        captured["timeout"] = timeout
        return fake_socket

    monkeypatch.setattr(
        "proxy_manager.validator.connectivity.socket.create_connection",
        fake_connection,
    )

    checker = ConnectivityChecker(allow_public_targets=True)
    result = checker.check(make_proxy("8.8.8.8", 443))

    assert result.status == CheckStatus.PASSED
    assert result.latency_ms is not None
    assert result.latency_ms >= 0
    assert captured["address"] == ("8.8.8.8", 443)
    assert captured["timeout"] == checker.config.connect_timeout_seconds
    assert fake_socket.closed is True


def test_loopback_connection_requires_explicit_opt_in(monkeypatch):
    fake_socket = FakeSocket()
    captured = {}

    def fake_connection(address, timeout):
        captured["address"] = address
        return fake_socket

    monkeypatch.setattr(
        "proxy_manager.validator.connectivity.socket.create_connection",
        fake_connection,
    )

    checker = ConnectivityChecker(allow_loopback_targets=True)
    result = checker.check(make_proxy("127.0.0.1", 1080))

    assert result.status == CheckStatus.PASSED
    assert captured["address"] == ("127.0.0.1", 1080)


def test_connection_timeout(monkeypatch):
    def fake_connection(*args, **kwargs):
        raise socket.timeout()

    monkeypatch.setattr(
        "proxy_manager.validator.connectivity.socket.create_connection",
        fake_connection,
    )

    result = ConnectivityChecker(
        allow_public_targets=True
    ).check(make_proxy())

    assert result.status == CheckStatus.FAILED
    assert result.error_code == "CONNECT_TIMEOUT"


def test_connection_refused(monkeypatch):
    def fake_connection(*args, **kwargs):
        raise ConnectionRefusedError()

    monkeypatch.setattr(
        "proxy_manager.validator.connectivity.socket.create_connection",
        fake_connection,
    )

    result = ConnectivityChecker(
        allow_public_targets=True
    ).check(make_proxy())

    assert result.status == CheckStatus.FAILED
    assert result.error_code == "CONNECTION_REFUSED"


def test_generic_socket_error_is_sanitized(monkeypatch):
    def fake_connection(*args, **kwargs):
        raise OSError("sensitive network detail")

    monkeypatch.setattr(
        "proxy_manager.validator.connectivity.socket.create_connection",
        fake_connection,
    )

    result = ConnectivityChecker(
        allow_public_targets=True
    ).check(make_proxy())

    assert result.status == CheckStatus.FAILED
    assert result.error_code == "CONNECTION_ERROR"
    assert result.error_message == "OSError"
    assert "sensitive" not in result.error_message


def test_invalid_checker_options():
    with pytest.raises(ValueError):
        ConnectivityChecker(allow_public_targets=1)

    with pytest.raises(ValueError):
        ConnectivityChecker(allow_loopback_targets=1)
