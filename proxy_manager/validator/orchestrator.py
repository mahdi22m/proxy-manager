import ipaddress
from datetime import datetime, timezone
from typing import Any

from proxy_manager.validator.models import (
    CheckResult,
    CheckStatus,
    ValidationOutcome,
    ValidationReport,
)


class ValidationOrchestrator:
    """Run validation stages in order without persisting proxy state."""

    STAGES = (
        "connectivity",
        "protocol",
        "functionality",
        "exit_ip",
        "geolocation",
    )
    REQUIRED_COUNTRY = "DE"

    def __init__(
        self,
        *,
        connectivity_checker: Any,
        protocol_checker: Any,
        functionality_checker: Any,
        exit_ip_checker: Any,
        geolocation_checker: Any,
    ) -> None:
        self.checkers = {
            "connectivity": connectivity_checker,
            "protocol": protocol_checker,
            "functionality": functionality_checker,
            "exit_ip": exit_ip_checker,
            "geolocation": geolocation_checker,
        }

        for stage, checker in self.checkers.items():
            if not callable(getattr(checker, "check", None)):
                raise TypeError(
                    f"{stage} checker must provide a callable check method"
                )

    @staticmethod
    def _timestamp() -> str:
        return datetime.now(timezone.utc).isoformat()

    @staticmethod
    def _validate_result(stage: str, result: CheckResult) -> CheckResult:
        if not isinstance(result, CheckResult):
            raise TypeError(f"{stage} checker must return CheckResult")

        if result.stage != stage:
            raise ValueError(
                f"{stage} checker returned unexpected stage: {result.stage!r}"
            )

        return result

    @staticmethod
    def _public_ip(value: Any):
        if not isinstance(value, str) or not value.strip():
            return None
        try:
            address = ipaddress.ip_address(value.strip())
        except ValueError:
            return None

        if not (
            address.is_global
            and not address.is_private
            and not address.is_loopback
            and not address.is_link_local
            and not address.is_multicast
            and not address.is_unspecified
            and not address.is_reserved
        ):
            return None

        return address

    def _expected_country(self) -> str:
        checker = self.checkers["geolocation"]
        config = getattr(checker, "config", None)
        country = getattr(config, "expected_country", self.REQUIRED_COUNTRY)

        if not isinstance(country, str):
            return self.REQUIRED_COUNTRY

        country = country.strip().upper()
        if len(country) != 2 or not country.isascii() or not country.isalpha():
            return self.REQUIRED_COUNTRY

        return country

    def _valid_geolocation_result(
        self,
        result: CheckResult,
        expected_exit_ip: str,
    ) -> bool:
        details = result.details
        actual_ip = self._public_ip(details.get("exit_ip"))
        expected_ip = self._public_ip(expected_exit_ip)
        expected_country = self._expected_country()

        return (
            actual_ip is not None
            and expected_ip is not None
            and actual_ip == expected_ip
            and details.get("country_detected") == expected_country
            and details.get("country_expected") == expected_country
            and details.get("country_matches") is True
        )

    @staticmethod
    def _skipped(stage: str, dependency: str) -> CheckResult:
        return CheckResult(
            stage=stage,
            status=CheckStatus.SKIPPED,
            error_code="DEPENDENCY_NOT_PASSED",
            error_message=f"Skipped because {dependency} did not pass",
            details={"blocked_by": dependency},
        )

    @staticmethod
    def _failed(stage: str, code: str, message: str, details=None) -> CheckResult:
        return CheckResult(
            stage=stage,
            status=CheckStatus.FAILED,
            error_code=code,
            error_message=message,
            details=details or {},
        )

    def _run_check(self, stage: str, *args: Any, **kwargs: Any) -> CheckResult:
        checker = self.checkers[stage]
        result = checker.check(*args, **kwargs)
        return self._validate_result(stage, result)

    def _outcome(self, checks: list[CheckResult]) -> ValidationOutcome:
        by_stage = {result.stage: result for result in checks}

        if any(result.status == CheckStatus.FAILED for result in checks):
            return ValidationOutcome.REJECTED

        core_stages = ("connectivity", "protocol", "functionality")
        if any(
            by_stage[stage].status != CheckStatus.PASSED
            for stage in core_stages
        ):
            return ValidationOutcome.INCONCLUSIVE

        if (
            by_stage["exit_ip"].status != CheckStatus.PASSED
            or by_stage["geolocation"].status != CheckStatus.PASSED
        ):
            return ValidationOutcome.GEO_UNVERIFIED

        if not self._valid_geolocation_result(
            by_stage["geolocation"],
            by_stage["exit_ip"].details.get("exit_ip"),
        ):
            return ValidationOutcome.REJECTED

        return ValidationOutcome.HEALTHY

    def run(
        self,
        proxy: Any,
        *,
        target_port: int,
        target_host: str = "127.0.0.1",
        payload: bytes = b"proxy-manager-probe",
        expected_response: bytes = b"proxy-manager-probe",
    ) -> ValidationReport:
        started_at = self._timestamp()
        checks: list[CheckResult] = []

        connectivity = self._run_check("connectivity", proxy)
        checks.append(connectivity)

        if connectivity.status != CheckStatus.PASSED:
            checks.extend(
                self._skipped(stage, "connectivity")
                for stage in self.STAGES[1:]
            )
            return self._report(proxy, started_at, checks)

        protocol = self._run_check("protocol", proxy)
        checks.append(protocol)

        if protocol.status != CheckStatus.PASSED:
            checks.extend(
                self._skipped(stage, "protocol")
                for stage in self.STAGES[2:]
            )
            return self._report(proxy, started_at, checks)

        functionality = self._run_check(
            "functionality",
            proxy,
            target_host=target_host,
            target_port=target_port,
            payload=payload,
            expected_response=expected_response,
        )
        checks.append(functionality)

        if functionality.status != CheckStatus.PASSED:
            checks.extend(
                self._skipped(stage, "functionality")
                for stage in self.STAGES[3:]
            )
            return self._report(proxy, started_at, checks)

        exit_ip = self._run_check("exit_ip", proxy)
        checks.append(exit_ip)

        if exit_ip.status != CheckStatus.PASSED:
            checks.append(self._skipped("geolocation", "exit_ip"))
            return self._report(proxy, started_at, checks)

        detected_exit_ip = exit_ip.details.get("exit_ip")
        if self._public_ip(detected_exit_ip) is None:
            checks.append(
                self._failed(
                    "geolocation",
                    "INVALID_EXIT_IP_RESULT",
                    "Exit IP checker did not provide a valid public IP address",
                    {"exit_ip": detected_exit_ip},
                )
            )
            return self._report(proxy, started_at, checks)

        geolocation = self._run_check("geolocation", detected_exit_ip)

        if (
            geolocation.status == CheckStatus.PASSED
            and not self._valid_geolocation_result(
                geolocation,
                detected_exit_ip,
            )
        ):
            geolocation = self._failed(
                "geolocation",
                "INVALID_GEOLOCATION_RESULT",
                "Geolocation result did not confirm a public German exit IP",
                geolocation.details,
            )

        checks.append(geolocation)
        return self._report(proxy, started_at, checks)

    def _report(
        self,
        proxy: Any,
        started_at: str,
        checks: list[CheckResult],
    ) -> ValidationReport:
        return ValidationReport(
            proxy_id=proxy.id,
            started_at=started_at,
            finished_at=self._timestamp(),
            checks=tuple(checks),
            outcome=self._outcome(checks),
        )
