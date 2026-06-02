"""Load settings from environment / .env and validate lab-only targets."""

from __future__ import annotations

import os
from dataclasses import dataclass
from urllib.parse import urlparse

from dotenv import load_dotenv

load_dotenv()

ALLOWED_HOSTS = frozenset({"localhost", "127.0.0.1"})


@dataclass(frozen=True)
class Settings:
    target_url: str
    request_timeout_seconds: float
    request_delay_ms: int
    crawl_max_pages: int


def load_settings() -> Settings:
    return Settings(
        target_url=os.getenv("TARGET_URL", "http://localhost:3000").rstrip("/"),
        request_timeout_seconds=float(
            os.getenv("REQUEST_TIMEOUT_SECONDS", "15")
        ),
        request_delay_ms=int(os.getenv("REQUEST_DELAY_MS", "150")),
        crawl_max_pages=int(os.getenv("CRAWL_MAX_PAGES", "30")),
    )


def validate_lab_target(url: str) -> str:
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"Unsupported scheme: {parsed.scheme!r}")
    if not parsed.hostname:
        raise ValueError("Target URL must include a host")
    if parsed.hostname not in ALLOWED_HOSTS:
        raise ValueError(
            f"Target host {parsed.hostname!r} is not allowed. "
            f"Allowed: {', '.join(sorted(ALLOWED_HOSTS))}"
        )
    return url.rstrip("/")
