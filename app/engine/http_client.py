"""HTTP client for lab requests."""

from __future__ import annotations

import time
from dataclasses import dataclass

import httpx


@dataclass(frozen=True)
class FetchResult:
    url: str
    status_code: int | None
    body: bytes
    content_type: str | None
    headers: dict[str, str]
    error: str | None = None


@dataclass(frozen=True)
class PingResult:
    url: str
    status_code: int | None
    latency_ms: float
    body_bytes: int
    error: str | None = None


class HttpClient:
    def __init__(self, timeout: float) -> None:
        self._timeout = timeout

    def fetch(
        self,
        url: str,
        method: str = "GET",
        *,
        json: dict | None = None,
    ) -> FetchResult:
        try:
            with httpx.Client(timeout=self._timeout, follow_redirects=True) as client:
                response = client.request(method, url, json=json)
            return FetchResult(
                url=str(response.url),
                status_code=response.status_code,
                body=response.content,
                content_type=response.headers.get("content-type"),
                headers={k.lower(): v for k, v in response.headers.items()},
            )
        except httpx.HTTPError as exc:
            return FetchResult(
                url=url,
                status_code=None,
                body=b"",
                content_type=None,
                headers={},
                error=str(exc),
            )

    def ping(self, url: str) -> PingResult:
        start = time.perf_counter()
        try:
            with httpx.Client(timeout=self._timeout, follow_redirects=True) as client:
                response = client.get(url)
            elapsed_ms = (time.perf_counter() - start) * 1000
            return PingResult(
                url=str(response.url),
                status_code=response.status_code,
                latency_ms=round(elapsed_ms, 1),
                body_bytes=len(response.content),
            )
        except httpx.HTTPError as exc:
            elapsed_ms = (time.perf_counter() - start) * 1000
            return PingResult(
                url=url,
                status_code=None,
                latency_ms=round(elapsed_ms, 1),
                body_bytes=0,
                error=str(exc),
            )
