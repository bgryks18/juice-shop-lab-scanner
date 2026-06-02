"""BFS crawler for local lab targets (HTML links + known Juice Shop seeds)."""

from __future__ import annotations

import re
import time
from dataclasses import asdict, dataclass, field
from typing import Any
from urllib.parse import urljoin, urlparse, urlunparse

from bs4 import BeautifulSoup

from app.engine.http_client import HttpClient

# Lab-only paths from Step 1 recon; supplements HTML crawl for SPA/API surface.
JUICE_SHOP_PATH_SEEDS: tuple[str, ...] = (
    "/",
    "/rest/admin/application-version",
    "/rest/admin/application-configuration",
    "/api/Challenges/",
    "/rest/languages",
    "/api/Quantitys/",
    "/rest/products/search",
    "/rest/user/whoami",
    "/api/Products",
)

JUICE_SHOP_SPA_ROUTES: tuple[str, ...] = (
    "/",
    "/#/login",
    "/#/search",
    "/#/contact",
    "/#/score-board",
)

JUICE_SHOP_FORM_SEEDS: tuple[dict[str, Any], ...] = (
    {
        "page": "/#/login",
        "action": "/rest/user/login",
        "method": "POST",
        "fields": ["email", "password"],
        "source": "recon",
    },
)

_SKIP_SCHEMES = frozenset({"mailto", "javascript", "data", "tel"})


@dataclass
class CrawlReport:
    target: str
    pages: list[dict[str, Any]] = field(default_factory=list)
    spa_routes: list[str] = field(default_factory=list)
    endpoints: list[dict[str, Any]] = field(default_factory=list)
    forms: list[dict[str, Any]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _normalize_fetch_url(base: str, href: str) -> str | None:
    joined = urljoin(base, href)
    parsed = urlparse(joined)
    if parsed.scheme not in ("http", "https"):
        return None
    if parsed.scheme in _SKIP_SCHEMES:
        return None
    # Fragments are not sent to server; crawl the path only once.
    return urlunparse((parsed.scheme, parsed.netloc, parsed.path, "", parsed.query, ""))


def _same_origin(base: str, url: str) -> bool:
    return urlparse(base).netloc == urlparse(url).netloc


def _is_html(content_type: str | None) -> bool:
    if not content_type:
        return False
    return "text/html" in content_type.lower()


def _extract_links_and_forms(
    page_url: str, html: str
) -> tuple[list[str], list[dict[str, Any]]]:
    soup = BeautifulSoup(html, "html.parser")
    links: list[str] = []
    for tag in soup.find_all("a", href=True):
        href = tag["href"].strip()
        if href:
            links.append(href)

    forms: list[dict[str, Any]] = []
    for form in soup.find_all("form"):
        action = (form.get("action") or page_url).strip()
        method = (form.get("method") or "GET").upper()
        fields = [
            el.get("name")
            for el in form.find_all(["input", "textarea", "select"])
            if el.get("name")
        ]
        forms.append(
            {
                "page": page_url,
                "action": action,
                "method": method,
                "fields": fields,
                "source": "html",
            }
        )
    return links, forms


def _paths_from_html(html: str) -> set[str]:
    """Find /rest/ and /api/ path strings embedded in HTML/JS."""
    return set(re.findall(r"(?:/rest|/api)/[a-zA-Z0-9_./?=&%-]+", html))


class Spider:
    def __init__(
        self,
        client: HttpClient,
        delay_ms: int,
        max_pages: int,
    ) -> None:
        self._client = client
        self._delay_sec = delay_ms / 1000.0
        self._max_pages = max_pages

    def crawl(self, target: str) -> CrawlReport:
        report = CrawlReport(target=target)
        report.spa_routes = list(JUICE_SHOP_SPA_ROUTES)
        report.forms.extend(dict(f) for f in JUICE_SHOP_FORM_SEEDS)

        queued: list[str] = []
        seen: set[str] = set()

        for path in JUICE_SHOP_PATH_SEEDS:
            url = urljoin(target + "/", path.lstrip("/"))
            if url not in seen:
                seen.add(url)
                queued.append(url)

        fetched = 0
        while queued and fetched < self._max_pages:
            url = queued.pop(0)
            if self._delay_sec and fetched:
                time.sleep(self._delay_sec)

            result = self._client.fetch(url)
            fetched += 1

            entry: dict[str, Any] = {
                "url": result.url,
                "status": result.status_code,
            }
            if result.error:
                entry["error"] = result.error
                report.errors.append(f"{url}: {result.error}")
            report.pages.append(entry)

            if result.status_code and 200 <= result.status_code < 400:
                path = urlparse(result.url).path or "/"
                report.endpoints.append(
                    {
                        "method": "GET",
                        "path": path,
                        "params": [],
                        "status": result.status_code,
                        "source": "crawl",
                    }
                )

            if not result.body or not _is_html(result.content_type):
                continue

            html = result.body.decode("utf-8", errors="replace")
            for extra in _paths_from_html(html):
                extra_url = urljoin(target, extra.split("?")[0])
                if _same_origin(target, extra_url) and extra_url not in seen:
                    seen.add(extra_url)
                    queued.append(extra_url)

            links, page_forms = _extract_links_and_forms(result.url, html)
            for href in links:
                normalized = _normalize_fetch_url(result.url, href)
                if normalized and _same_origin(target, normalized) and normalized not in seen:
                    seen.add(normalized)
                    queued.append(normalized)
            report.forms.extend(page_forms)

        self._dedupe_endpoints(report)
        self._dedupe_forms(report)
        return report

    @staticmethod
    def _dedupe_endpoints(report: CrawlReport) -> None:
        seen: set[tuple[str, str]] = set()
        unique: list[dict[str, Any]] = []
        for ep in report.endpoints:
            key = (ep["method"], ep["path"])
            if key not in seen:
                seen.add(key)
                unique.append(ep)
        report.endpoints = unique

    @staticmethod
    def _dedupe_forms(report: CrawlReport) -> None:
        seen: set[tuple[str, str, str]] = set()
        unique: list[dict[str, Any]] = []
        for form in report.forms:
            key = (
                form.get("page", ""),
                form.get("action", ""),
                form.get("method", ""),
            )
            if key not in seen:
                seen.add(key)
                unique.append(form)
        report.forms = unique
