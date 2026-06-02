"""Run crawl + all scan modules and build a combined report."""

from __future__ import annotations

import time
from datetime import datetime, timezone
from typing import Any, Callable

from app import __version__
from app.crawler.spider import Spider
from app.engine.http_client import HttpClient
from app.modules.findings import ScanReport
from app.modules.headers import scan_headers
from app.modules.sqli import scan_sqli
from app.modules.xss import scan_xss
from app.scan_context import ScanContext

ScanFn = Callable[[HttpClient, str, ScanContext | None], ScanReport]


def run_all_scans(
    client: HttpClient,
    target: str,
    delay_ms: int = 0,
    *,
    max_pages: int = 30,
    with_crawl: bool = True,
    check_dom: bool = True,
) -> dict[str, Any]:
    delay_sec = delay_ms / 1000.0
    crawl_report: dict[str, Any] | None = None
    context: ScanContext

    if with_crawl:
        if delay_sec:
            time.sleep(delay_sec)
        crawl = Spider(client=client, delay_ms=delay_ms, max_pages=max_pages).crawl(
            target
        )
        crawl_report = crawl.to_dict()
        context = ScanContext.from_crawl(target, crawl_report)
    else:
        context = ScanContext.from_defaults(target)

    runners: tuple[tuple[str, ScanFn], ...] = (
        ("headers", scan_headers),
        ("xss", scan_xss),
        ("sqli", scan_sqli),
    )

    module_reports: dict[str, Any] = {}
    all_findings: list[dict[str, Any]] = []

    for index, (name, run_scan) in enumerate(runners):
        if index and delay_sec:
            time.sleep(delay_sec)
        if name == "xss":
            report = scan_xss(client, target, context, check_dom=check_dom)
        else:
            report = run_scan(client, target, context)
        data = report.to_dict()
        module_reports[name] = data
        all_findings.extend(data["findings"])

    return {
        "scanner_version": __version__,
        "target": target,
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "context_source": context.source,
        "modules_run": [name for name, _ in runners],
        "findings": all_findings,
        "findings_count": len(all_findings),
        "module_reports": module_reports,
        "crawl": crawl_report,
        "detection_notes": {
            "headers": "Checks security headers on crawled page/API URLs.",
            "xss": "Reflected GET params + DOM probes (Playwright on /#/search).",
            "sqli": "POST forms: SQL errors, HTTP 500, auth bypass vs baseline.",
        },
    }
