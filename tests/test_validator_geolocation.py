import pytest

from proxy_manager.validator.config import ValidationConfig
from proxy_manager.validator.geolocation import GeolocationChecker
from proxy_manager.validator.models import CheckStatus


def checker(lookup, config=None):
    return GeolocationChecker(config=config, lookup=lookup)


def test_matching_country_passes():
    result = checker(lambda ip: "DE").check("8.8.8.8")

    assert result.status == CheckStatus.PASSED
    assert result.details["exit_ip"] == "8.8.8.8"
    assert result.details["country_detected"] == "DE"
    assert result.details["country_expected"] == "DE"
    assert result.details["country_matches"] is True


def test_country_code_is_normalized():
    result = checker(lambda ip: " de ").check(" 8.8.8.8 ")

    assert result.status == CheckStatus.PASSED
    assert result.details["country_detected"] == "DE"


def test_lookup_receives_normalized_exit_ip():
    received = []

    def lookup(ip):
        received.append(ip)
        return "DE"

    result = checker(lookup).check(" 8.8.8.8 ")

    assert result.status == CheckStatus.PASSED
    assert received == ["8.8.8.8"]


def test_expected_country_comes_from_config():
    config = ValidationConfig(expected_country="US")

    result = checker(lambda ip: "US", config).check("8.8.8.8")

    assert result.status == CheckStatus.PASSED
    assert result.details["country_expected"] == "US"


def test_country_mismatch_fails_when_required():
    result = checker(lambda ip: "US").check("8.8.8.8")

    assert result.status == CheckStatus.FAILED
    assert result.error_code == "COUNTRY_MISMATCH"
    assert result.details["country_matches"] is False


def test_country_mismatch_passes_when_not_required():
    config = ValidationConfig(require_country_match=False)

    result = checker(lambda ip: "US", config).check("8.8.8.8")

    assert result.status == CheckStatus.PASSED
    assert result.details["country_matches"] is False


def test_missing_lookup_is_skipped():
    result = GeolocationChecker().check("8.8.8.8")

    assert result.status == CheckStatus.SKIPPED
    assert result.error_code == "GEOLOCATION_UNAVAILABLE"


def test_missing_exit_ip_is_skipped():
    result = checker(lambda ip: "DE").check(None)

    assert result.status == CheckStatus.SKIPPED
    assert result.error_code == "EXIT_IP_UNAVAILABLE"


@pytest.mark.parametrize("exit_ip", [123, b"8.8.8.8", object()])
def test_non_string_exit_ip_is_rejected(exit_ip):
    result = checker(lambda ip: "DE").check(exit_ip)

    assert result.status == CheckStatus.FAILED
    assert result.error_code == "INVALID_EXIT_IP"


@pytest.mark.parametrize(
    "exit_ip",
    [
        "",
        "not-an-ip",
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
    called = []

    def lookup(ip):
        called.append(ip)
        return "DE"

    result = checker(lookup).check(exit_ip)

    assert result.status == CheckStatus.FAILED
    assert result.error_code in ("INVALID_EXIT_IP", "NON_PUBLIC_EXIT_IP")
    assert called == []


@pytest.mark.parametrize("country", [None, 123, b"DE", "Germany", "", "D", "123", "ÄÖ"])
def test_invalid_country_response_is_rejected(country):
    result = checker(lambda ip: country).check("8.8.8.8")

    assert result.status == CheckStatus.FAILED
    assert result.error_code == "INVALID_GEOLOCATION_RESPONSE"


def test_lookup_timeout_is_skipped():
    def lookup(ip):
        raise TimeoutError("private provider details")

    result = checker(lookup).check("8.8.8.8")

    assert result.status == CheckStatus.SKIPPED
    assert result.error_code == "GEOLOCATION_LOOKUP_UNAVAILABLE"
    assert "private" not in result.error_message


def test_lookup_os_error_is_sanitized():
    def lookup(ip):
        raise OSError("sensitive provider URL")

    result = checker(lookup).check("8.8.8.8")

    assert result.status == CheckStatus.SKIPPED
    assert result.error_code == "GEOLOCATION_LOOKUP_UNAVAILABLE"
    assert "sensitive" not in result.error_message


def test_lookup_invalid_operation_is_reported():
    def lookup(ip):
        raise ValueError("internal provider details")

    result = checker(lookup).check("8.8.8.8")

    assert result.status == CheckStatus.FAILED
    assert result.error_code == "GEOLOCATION_LOOKUP_ERROR"
    assert "internal" not in result.error_message


def test_lookup_must_be_callable():
    with pytest.raises(ValueError):
        GeolocationChecker(lookup="not-callable")


def test_ipv6_public_exit_ip_is_supported():
    result = checker(lambda ip: "DE").check("2606:4700:4700::1111")

    assert result.status == CheckStatus.PASSED
    assert result.details["exit_ip"] == "2606:4700:4700::1111"


def test_latency_is_recorded():
    result = checker(lambda ip: "DE").check("8.8.8.8")

    assert result.status == CheckStatus.PASSED
    assert result.latency_ms is not None
    assert result.latency_ms >= 0
