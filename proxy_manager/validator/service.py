"""Application service for running and persisting proxy validation."""

from typing import Any

from proxy_manager.validator.models import ValidationReport


class ValidationService:
    """Coordinate validation execution and atomic report persistence."""

    def __init__(self, *, database: Any, orchestrator: Any) -> None:
        if not callable(getattr(database, "get_proxy", None)):
            raise TypeError("database must provide get_proxy()")
        if not callable(getattr(database, "save_validation_report", None)):
            raise TypeError("database must provide save_validation_report()")
        if not callable(getattr(orchestrator, "run", None)):
            raise TypeError("orchestrator must provide run()")

        self.database = database
        self.orchestrator = orchestrator

    @staticmethod
    def _validate_proxy_id(proxy_id: int) -> None:
        if (
            isinstance(proxy_id, bool)
            or not isinstance(proxy_id, int)
            or proxy_id <= 0
        ):
            raise ValueError("proxy_id must be a positive integer")

    @staticmethod
    def _validate_target_port(target_port: int) -> None:
        if (
            isinstance(target_port, bool)
            or not isinstance(target_port, int)
            or not 1 <= target_port <= 65535
        ):
            raise ValueError("target_port must be an integer between 1 and 65535")

    def run(
        self,
        proxy_id: int,
        *,
        target_port: int,
        target_host: str = "127.0.0.1",
        payload: bytes = b"proxy-manager-probe",
        expected_response: bytes = b"proxy-manager-probe",
    ) -> ValidationReport:
        """Validate one stored proxy and persist its complete report."""
        self._validate_proxy_id(proxy_id)
        self._validate_target_port(target_port)

        if not isinstance(target_host, str) or not target_host.strip():
            raise ValueError("target_host must be a non-empty string")
        if not isinstance(payload, bytes):
            raise TypeError("payload must be bytes")
        if not isinstance(expected_response, bytes):
            raise TypeError("expected_response must be bytes")

        proxy = self.database.get_proxy(proxy_id)
        if proxy is None:
            raise ValueError(f"Proxy not found: {proxy_id}")

        report = self.orchestrator.run(
            proxy,
            target_port=target_port,
            target_host=target_host,
            payload=payload,
            expected_response=expected_response,
        )

        if not isinstance(report, ValidationReport):
            raise TypeError("orchestrator must return a ValidationReport")

        if report.proxy_id != proxy_id:
            raise ValueError(
                "Validation report proxy_id does not match requested proxy_id"
            )

        self.database.save_validation_report(report)
        return report
