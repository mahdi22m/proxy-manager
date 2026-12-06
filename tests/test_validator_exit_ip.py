import socket

import pytest

from proxy_manager.validator.exit_ip import ExitIPChecker
from proxy_manager.validator.models import CheckStatus


class FakeProxy:
    def __init__(self, ip="203.0.113.10"):
        self.ip = ip


def checker(probe):
    return ExitIPChecker(
        probe=probe,
        allow_public_destinations=True,
    )


def test_public_destination_checks_are_disabled_by_default():
    called = []

    def probe(proxy):
        called.append(proxy)
        return "8.8.8.8"

    result = ExitIPChecker(probe=probe).check(FakeProxy())

    assert result.status == CheckStatus.SKIPPED
    assert result.error_code == "PUBLIC_DESTINATIONS_DISABLED"
    assert called == []


def test_missing_probe_is_skipped():
    result = ExitIPChecker(
        allow_public_destinations=True,
    ).check(FakeProxy())

    assert result.status == CheckStatus.SKIPPED
    assert result.error_code == "EXIT_IP_TRANSPORT_UNAVAILABLE"


@pytest.mark.parametrize(
    "exit_ip",
    [
        "8.8.8.8",
        "1.1.1.1",
        "2606:4700:4700::1111",
    ],
)
def test_valid_public_exit_ip_passes(exit_ip):
    result = checker(lambda proxy: exit_ip).check(FakeProxy())

    assert result.status == CheckStatus.PASSED
    assert result.details["exit_ip"] == exit_ip
    assert result.details["matches_proxy_ip"] is False
    assert result.latency_ms is not None


@pytest.mark.parametrize(
    "exit_ip",
    [
        "not-an-ip",
        "",
        "   ",
        "192.168.1.1",
        "127.0.0.1",
        "10.0.0.1",
        "169.254.1.1",
        "224.0.0.1",
        "0.0.0.0",
        "192.0.2.1",
        "::1",
        "fe80::1",
    ],
)
def test_invalid_or_non_public_exit_ip_is_rejected(exit_ip):
    result = checker(lambda proxy: exit_ip).check(FakeProxy())

    assert result.status == CheckStatus.FAILED
    assert result.error_code in (
        "INVALID_EXIT_IP",
        "NON_PUBLIC_EXIT_IP",
    )


@pytest.mark.parametrize("response", [None, 123, b"8.8.8.8"])
def test_non_string_probe_response_is_rejected(response):
    result = checker(lambda proxy: response).check(FakeProxy())

    assert result.status == CheckStatus.FAILED
    assert result.error_code == "INVALID_EXIT_IP_RESPONSE"


def test_exit_ip_can_equal_proxy_ip():
    proxy = FakeProxy(ip="8.8.8.8")

    result = checker(lambda item: "8.8.8.8").check(proxy)

    assert result.status == CheckStatus.PASSED
    assert result.details["matches_proxy_ip"] is True


def test_probe_receives_proxy_object():
    proxy = FakeProxy()
    received = []

    def probe(item):
        received.append(item)
        return "1.1.1.1"

    result = checker(probe).check(proxy)

    assert result.status == CheckStatus.PASSED
    assert received == [proxy]


def test_probe_timeout_is_reported():
    def probe(proxy):
        raise TimeoutError

    result = checker(probe).check(FakeProxy())

    assert result.status == CheckStatus.FAILED
    assert result.error_code == "EXIT_IP_TIMEOUT"


def test_probe_os_error_is_sanitized():
    def probe(proxy):
        raise OSError("sensitive connection information")

    result = checker(probe).check(FakeProxy())

    assert result.status == CheckStatus.FAILED
    assert result.error_code == "EXIT_IP_IO_ERROR"
    assert result.error_message == "OSError"
    assert "sensitive" not in result.error_message


def test_probe_invalid_operation_is_reported():
    def probe(proxy):
        raise ValueError("internal detail")

    result = checker(probe).check(FakeProxy())

    assert result.status == CheckStatus.FAILED
    assert result.error_code == "EXIT_IP_PROBE_ERROR"
    assert "internal detail" not in result.error_message


def test_invalid_checker_options():
    with pytest.raises(ValueError):
        ExitIPChecker(allow_public_destinations=1)

    with pytest.raises(ValueError):
        ExitIPChecker(probe="not-callable")
