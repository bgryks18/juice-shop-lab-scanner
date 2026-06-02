"""DOM XSS probes via headless browser (SPA hash routes)."""

from __future__ import annotations

from typing import Any
from urllib.parse import urljoin

from app.modules.checks_catalog import XSS_CANARY_PROBES
from app.modules.detection import reflection_kind
from app.modules.findings import Finding

_DOM_SCENARIOS: tuple[dict[str, Any], ...] = (
    {
        "id": "search",
        "route": "/#/search",
        "selectors": [
            "#searchQuery",
            'input#searchQuery',
            'input[data-cy="search-input"]',
            'input[placeholder*="Search" i]',
            'input[aria-label*="Search" i]',
            "mat-search-bar input",
            "mat-form-field input",
            ".mat-mdc-form-field input",
            ".search-input input",
        ],
        "submit": "Enter",
        "cwe": "CWE-79",
    },
    {
        "id": "login_email",
        "route": "/#/login",
        "selectors": [
            'input[name="email"]',
            'input[placeholder*="Email" i]',
            "#email",
        ],
        "submit": None,
        "cwe": "CWE-79",
    },
)


def _route_url(base: str, route: str) -> str:
    if route.startswith("/#/"):
        return f"{base.rstrip('/')}{route}"
    return urljoin(base.rstrip("/") + "/", route.lstrip("/"))


def scan_dom_xss(
    target: str,
    spa_routes: list[str] | None = None,
    *,
    enabled: bool = True,
    timeout_ms: int = 20000,
) -> tuple[list[Finding], dict[str, Any]]:
    meta: dict[str, Any] = {
        "enabled": enabled,
        "probes": [],
        "skipped": None,
        "engine": "playwright-chromium-headless",
    }
    if not enabled:
        meta["skipped"] = "disabled via --no-dom"
        return [], meta

    try:
        from playwright.sync_api import TimeoutError as PlaywrightTimeout
        from playwright.sync_api import sync_playwright
    except ImportError:
        meta["skipped"] = (
            "playwright not installed — run: pip install -r requirements-browser.txt "
            "then: python -m playwright install chromium"
        )
        return [], meta

    findings: list[Finding] = []
    allowed_routes = set(spa_routes or [])

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(headless=True)
        try:
            page = browser.new_page()
            page.set_default_timeout(timeout_ms)

            for scenario in _DOM_SCENARIOS:
                route = scenario["route"]
                if allowed_routes and route not in allowed_routes:
                    continue
                page_url = _route_url(target, route)
                probe_log: dict[str, Any] = {
                    "scenario": scenario["id"],
                    "url": page_url,
                    "payloads": [],
                }

                try:
                    page.goto(page_url, wait_until="domcontentloaded")
                    page.wait_for_timeout(1500)
                except PlaywrightTimeout:
                    probe_log["error"] = "page load timeout"
                    meta["probes"].append(probe_log)
                    continue

                for payload, default_severity, title, check_suffix in XSS_CANARY_PROBES:
                    try:
                        page.goto(page_url, wait_until="domcontentloaded")
                        page.wait_for_timeout(1200)
                    except PlaywrightTimeout:
                        probe_log["payloads"].append(
                            {
                                "payload": payload,
                                "filled": False,
                                "error": "page reload timeout",
                            }
                        )
                        continue

                    filled = False
                    used_selector = None
                    for selector in scenario["selectors"]:
                        locator = page.locator(selector).first
                        try:
                            if locator.count() == 0:
                                continue
                            locator.fill(payload, timeout=3000)
                            if scenario.get("submit") == "Enter":
                                locator.press("Enter")
                            filled = True
                            used_selector = selector
                            page.wait_for_timeout(1200)
                            break
                        except PlaywrightTimeout:
                            continue
                        except Exception:
                            continue

                    html = page.content()
                    kind = reflection_kind(payload, html) if filled else None
                    probe_log["payloads"].append(
                        {
                            "payload": payload,
                            "filled": filled,
                            "selector": used_selector,
                            "reflected": bool(kind),
                            "reflection_level": kind,
                        }
                    )

                    if kind:
                        _rank = {"high": 3, "medium": 2, "low": 1, "info": 0}
                        severity = max(
                            (kind, default_severity),
                            key=lambda s: _rank.get(s, 0),
                        )
                        check_id = f"XSS-DOM-{check_suffix}"
                        findings.append(
                            Finding(
                                module="xss",
                                severity=severity,
                                title=f"DOM {title} ({scenario['id']})",
                                detail=(
                                    f"After filling {scenario['id']!r} field with {payload!r}, "
                                    f"marker appears in document HTML (route {route}). "
                                    f"Selector: {used_selector!r}. "
                                    "Treat as DOM XSS candidate — confirm in browser."
                                ),
                                recommendation=(
                                    "Avoid innerHTML/document.write with user data; "
                                    "use textContent; enforce strict CSP."
                                ),
                                url=page_url,
                                check_id=check_id,
                                cwe=scenario.get("cwe", "CWE-79"),
                                evidence={
                                    "probe_type": "dom",
                                    "scenario": scenario["id"],
                                    "route": route,
                                    "selector": used_selector,
                                    "payload": payload,
                                    "reflection": kind,
                                    "html_length": len(html),
                                },
                            )
                        )

                meta["probes"].append(probe_log)
        finally:
            browser.close()

    meta["reflection_detected"] = bool(findings)
    meta["scenario_count"] = len(_DOM_SCENARIOS)
    return findings, meta
