import math
from dataclasses import dataclass


@dataclass(frozen=True)
class ValidationConfig:
    connect_timeout_seconds: float = 5.0
    read_timeout_seconds: float = 10.0
    attempts: int = 3
    attempt_interval_seconds: float = 1.0
    expected_country: str = "DE"
    require_country_match: bool = True
    require_exit_ip: bool = True
    max_latency_ms: float = 1500.0
    min_success_rate: float = 0.90

    def __post_init__(self):
        positive_values = (
            ("connect_timeout_seconds", self.connect_timeout_seconds),
            ("read_timeout_seconds", self.read_timeout_seconds),
            ("max_latency_ms", self.max_latency_ms),
        )

        for name, value in positive_values:
            if (
                isinstance(value, bool)
                or not isinstance(value, (int, float))
                or not math.isfinite(value)
                or value <= 0
            ):
                raise ValueError(f"{name} must be finite and positive")

        interval = self.attempt_interval_seconds
        if (
            isinstance(interval, bool)
            or not isinstance(interval, (int, float))
            or not math.isfinite(interval)
            or interval < 0
        ):
            raise ValueError(
                "attempt_interval_seconds must be finite and non-negative"
            )

        if (
            isinstance(self.attempts, bool)
            or not isinstance(self.attempts, int)
            or self.attempts < 1
        ):
            raise ValueError("attempts must be a positive integer")

        if (
            not isinstance(self.expected_country, str)
            or len(self.expected_country.strip()) != 2
            or not self.expected_country.strip().isalpha()
        ):
            raise ValueError("expected_country must be a two-letter code")

        if not isinstance(self.require_country_match, bool):
            raise ValueError("require_country_match must be a boolean")

        if not isinstance(self.require_exit_ip, bool):
            raise ValueError("require_exit_ip must be a boolean")

        rate = self.min_success_rate
        if (
            isinstance(rate, bool)
            or not isinstance(rate, (int, float))
            or not math.isfinite(rate)
            or not 0 < rate <= 1
        ):
            raise ValueError("min_success_rate must be between 0 and 1")

        object.__setattr__(
            self,
            "expected_country",
            self.expected_country.strip().upper(),
        )
