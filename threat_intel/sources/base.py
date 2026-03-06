"""Base API client with shared HTTP logic."""

import time
from typing import Any, Dict, Optional

import requests

from ..models import SourceResult, Verdict

DEFAULT_TIMEOUT = 12  # seconds


class APIError(Exception):
    """Raised when an API call fails unrecoverably."""


class BaseSource:
    """Abstract base for all TI source clients."""

    name: str = ""
    _last_call: float = 0.0
    _min_interval: float = 0.0  # seconds between calls (rate limiting)

    def __init__(self, api_key: Optional[str]):
        self.api_key = api_key
        self._session = requests.Session()
        self._session.headers.update({"User-Agent": "ip-threat-intel/1.0"})

    @property
    def available(self) -> bool:
        """True if an API key is configured."""
        return bool(self.api_key)

    def _throttle(self) -> None:
        """Sleep if needed to respect rate limits."""
        if self._min_interval <= 0:
            return
        elapsed = time.monotonic() - self._last_call
        wait = self._min_interval - elapsed
        if wait > 0:
            time.sleep(wait)
        self._last_call = time.monotonic()

    def _get(self, url: str, **kwargs: Any) -> requests.Response:
        self._throttle()
        try:
            resp = self._session.get(url, timeout=DEFAULT_TIMEOUT, **kwargs)
        except requests.exceptions.ConnectionError as exc:
            raise APIError(f"Connection error: {exc}") from exc
        except requests.exceptions.Timeout as exc:
            raise APIError(f"Request timed out after {DEFAULT_TIMEOUT}s") from exc
        return resp

    def _error_result(self, ip: str, message: str) -> SourceResult:
        return SourceResult(
            source=self.name,
            ip=ip,
            score=None,
            verdict=Verdict.UNKNOWN,
            error=message,
        )

    def enrich(self, ip: str) -> SourceResult:
        raise NotImplementedError
