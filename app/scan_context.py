"""Targets and forms discovered for scan modules."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qs, urlparse

from app.crawler.spider import (
    JUICE_SHOP_FORM_SEEDS,
    JUICE_SHOP_PATH_SEEDS,
    JUICE_SHOP_SPA_ROUTES,
)

# path -> query parameter names to probe for reflected XSS
_KNOWN_QUERY_PARAMS: dict[str, tuple[str, ...]] = {
    "/rest/products/search": ("q",),
    "/api/Challenges/": ("name",),
    "/rest/user/whoami": ("fields",),
}

_COMMON_QUERY_PARAMS = ("q", "search", "name", "id", "query")


@dataclass
class QueryTarget:
    path: str
    param: str

    def url(self, base: str, value: str) -> str:
        from urllib.parse import urlencode

        return f"{base.rstrip('/')}{self.path}?{urlencode({self.param: value})}"


@dataclass
class PostFormTarget:
    action: str
    method: str
    fields: list[str]
    page: str = ""

    def full_url(self, base: str) -> str:
        from urllib.parse import urljoin

        return urljoin(base.rstrip("/") + "/", self.action.lstrip("/"))


@dataclass
class ScanContext:
    target: str
    header_urls: list[str] = field(default_factory=list)
    query_targets: list[QueryTarget] = field(default_factory=list)
    post_forms: list[PostFormTarget] = field(default_factory=list)
    spa_routes: list[str] = field(default_factory=list)
    source: str = "defaults"

    @classmethod
    def from_defaults(cls, target: str) -> ScanContext:
        base = target.rstrip("/")
        ctx = cls(target=base, source="defaults")
        ctx.header_urls = [base, f"{base}/"]
        ctx.spa_routes = list(JUICE_SHOP_SPA_ROUTES)
        seen_paths: set[str] = set()
        for path in JUICE_SHOP_PATH_SEEDS:
            if path not in seen_paths:
                seen_paths.add(path)
                ctx.header_urls.append(f"{base}{path}")
            for param in _KNOWN_QUERY_PARAMS.get(path, ()):
                ctx.query_targets.append(QueryTarget(path=path, param=param))
        for form in JUICE_SHOP_FORM_SEEDS:
            ctx.post_forms.append(
                PostFormTarget(
                    action=form["action"],
                    method=form.get("method", "POST"),
                    fields=list(form.get("fields", [])),
                    page=form.get("page", ""),
                )
            )
        return ctx

    @classmethod
    def from_crawl(cls, target: str, crawl: dict[str, Any]) -> ScanContext:
        base = target.rstrip("/")
        ctx = cls(target=base, source="crawl")
        ctx.spa_routes = list(crawl.get("spa_routes") or JUICE_SHOP_SPA_ROUTES)

        seen_urls: set[str] = set()
        for page in crawl.get("pages") or []:
            url = page.get("url")
            if url and url not in seen_urls:
                seen_urls.add(url)
                ctx.header_urls.append(url)
            parsed = urlparse(url or "")
            if parsed.query:
                path = parsed.path or "/"
                for key in parse_qs(parsed.query):
                    ctx._add_query(path, key)

        seen_paths: set[str] = set()
        for ep in crawl.get("endpoints") or []:
            if ep.get("method", "GET").upper() != "GET":
                continue
            path = ep.get("path") or "/"
            if path not in seen_paths:
                seen_paths.add(path)
                if f"{base}{path}" not in seen_urls:
                    ctx.header_urls.append(f"{base}{path}")
            for param in ep.get("params") or []:
                if isinstance(param, str):
                    ctx._add_query(path, param)
            for param in _KNOWN_QUERY_PARAMS.get(path, ()):
                ctx._add_query(path, param)

        for form in crawl.get("forms") or []:
            action = form.get("action") or ""
            if not action or form.get("method", "GET").upper() != "POST":
                continue
            fields = [f for f in form.get("fields") or [] if f]
            if not fields:
                continue
            ctx.post_forms.append(
                PostFormTarget(
                    action=action,
                    method="POST",
                    fields=fields,
                    page=form.get("page", ""),
                )
            )

        if not ctx.header_urls:
            return cls.from_defaults(target)
        if not ctx.query_targets:
            for path in ("/rest/products/search",):
                ctx._add_query(path, "q")
        if not ctx.post_forms:
            ctx.post_forms = cls.from_defaults(target).post_forms
        return ctx

    def _add_query(self, path: str, param: str) -> None:
        key = (path, param)
        if any(t.path == path and t.param == param for t in self.query_targets):
            return
        self.query_targets.append(QueryTarget(path=path, param=param))
