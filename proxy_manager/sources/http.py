import requests

from proxy_manager.sources.models import SourceUnavailable


DEFAULT_TIMEOUT = (5, 15)
MAX_RESPONSE_BYTES = 5 * 1024 * 1024


def fetch_text(
    session: requests.Session,
    url: str,
    timeout: tuple[float, float] = DEFAULT_TIMEOUT,
    max_bytes: int = MAX_RESPONSE_BYTES,
) -> str:
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes <= 0:
        raise ValueError("max_bytes must be a positive integer")

    response = None

    try:
        response = session.get(
            url,
            timeout=timeout,
            stream=True,
            headers={"User-Agent": "ubuntu-proxy-manager/0.1"},
        )
        response.raise_for_status()

        chunks = []
        total = 0

        for chunk in response.iter_content(chunk_size=65536):
            if not chunk:
                continue

            total += len(chunk)

            if total > max_bytes:
                raise SourceUnavailable(
                    f"Response exceeded size limit: {url}"
                )

            chunks.append(chunk)

        return b"".join(chunks).decode("utf-8-sig")

    except SourceUnavailable:
        raise
    except requests.RequestException as exc:
        raise SourceUnavailable(
            f"Could not fetch source: {url}: {exc}"
        ) from exc
    except UnicodeDecodeError as exc:
        raise SourceUnavailable(
            f"Source is not valid UTF-8: {url}"
        ) from exc
    finally:
        if response is not None:
            response.close()
