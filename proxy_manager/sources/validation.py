from datetime import datetime, timezone
import ipaddress
import math
import re


def parse_public_ip(value: object) -> str:
    if not isinstance(value, str):
        raise ValueError("IP address must be a string")

    try:
        address = ipaddress.ip_address(value.strip())
    except ValueError as exc:
        raise ValueError("Invalid IP address") from exc

    if (
        not address.is_global
        or address.is_multicast
        or address.is_unspecified
        or address.is_loopback
        or address.is_link_local
        or address.is_private
        or address.is_reserved
    ):
        raise ValueError("IP address is not globally routable")

    return str(address)


def parse_port(value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("Port must be an integer")

    if not 1 <= value <= 65535:
        raise ValueError("Port must be between 1 and 65535")

    return value


def parse_country(value: object) -> str | None:
    if value is None:
        return None

    if not isinstance(value, str):
        return None

    value = value.strip().upper()

    if not re.fullmatch(r"[A-Z]{2}", value):
        return None

    return value


def parse_optional_number(
    value: object,
    *,
    field: str,
    maximum: float | None = None,
) -> float | None:
    if value is None:
        return None

    if isinstance(value, bool):
        raise ValueError(f"{field} must be a number")

    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError) as exc:
        raise ValueError(f"{field} must be a number") from exc

    if not math.isfinite(number) or number < 0:
        raise ValueError(f"{field} must be finite and non-negative")

    if maximum is not None and number > maximum:
        raise ValueError(f"{field} must not exceed {maximum}")

    return number


def parse_timestamp(value: object) -> str | None:
    if value is None:
        return None

    try:
        if isinstance(value, bool):
            raise ValueError("Invalid timestamp")

        if isinstance(value, (int, float)):
            if not math.isfinite(value):
                raise ValueError("Invalid timestamp")

            parsed = datetime.fromtimestamp(value, timezone.utc)

        elif isinstance(value, str):
            normalized = value.strip()

            if not normalized:
                raise ValueError("Invalid timestamp")

            if normalized.endswith("Z"):
                normalized = normalized[:-1] + "+00:00"

            parsed = datetime.fromisoformat(normalized)

            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)

            parsed = parsed.astimezone(timezone.utc)

        else:
            raise ValueError("Invalid timestamp")

    except (ValueError, OverflowError, OSError) as exc:
        raise ValueError("Invalid timestamp") from exc

    return parsed.isoformat()
