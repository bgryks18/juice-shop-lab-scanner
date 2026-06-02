"""Reflected XSS probes using crawl-derived query parameters."""

from __future__ import annotations

from typing import Any

from app.engine.http_client import HttpClient
from app.modules.checks_catalog import XSS_CANARY_PROBES, XSS_PREFIXES
from app.modules.detection import body_snippet, body_text, reflection_kind
from app.modules.dom_xss import scan_dom_xss
from app.modules.findings import Finding, ScanReport
from app.scan_context import ScanContext


def _dedupe_findings(findings: list[Finding]) -> list[Finding]:
    seen: set[str] = set()
    out: list[Finding] = []
    for finding in findings:
        key = finding.check_id or f"{finding.title}:{finding.url}"
        if key not in seen:
            seen.add(key)
            out.append(finding)
    return out


def _severity_rank(severity: str) -> int:
    return {"high": 3, "medium": 2, "low": 1, "info": 0}.get(severity, 0)


def scan_xss(
    client: HttpClient,
    target: str,
    context: ScanContext | None = None,
    *,
    check_dom: bool = True,
) -> ScanReport:
    ctx = context or ScanContext.from_defaults(target)
    report = ScanReport(
        target=target,
        module="xss",
        meta={
            "context_source": ctx.source,
            "probes": [],
            "method": "GET parameter reflection + optional DOM (Playwright)",
        },
    )
    findings: list[Finding] = []

    for qt in ctx.query_targets:
        for prefix in XSS_PREFIXES:
            for payload, default_severity, title, check_suffix in XSS_CANARY_PROBES:
                value = f"{prefix}{payload}" if prefix else payload
                url = qt.url(ctx.target, value)
                result = client.fetch(url)
                probe_meta: dict[str, Any] = {
                    "type": "reflected",
                    "path": qt.path,
                    "param": qt.param,
                    "prefix": prefix or None,
                    "payload": payload,
                    "url": result.url,
                    "status": result.status_code,
                    "error": result.error,
                }
                report.meta["probes"].append(probe_meta)

                if result.error or result.status_code is None or result.status_code >= 400:
                    continue

                text = body_text(result.body)
                kind = reflection_kind(payload, text)
                if kind:
                    severity = max((kind, default_severity), key=_severity_rank)
                    check_id = f"XSS-{check_suffix}"
                    findings.append(
                        Finding(
                            module="xss",
                            severity=severity,
                            title=f"{title} (param {qt.param})",
                            detail=(
                                f"Canary {payload!r} found in HTTP body for "
                                f"GET {qt.path} parameter {qt.param!r}. "
                                f"Status {result.status_code}. "
                                f"Snippet: {body_snippet(result.body, payload)!r}"
                            ),
                            recommendation=(
                                "Context-aware output encoding; validate input; "
                                "strict CSP without unsafe-inline."
                            ),
                            url=result.url,
                            check_id=check_id,
                            cwe="CWE-79",
                            evidence={
                                "probe_type": "reflected",
                                "parameter": qt.param,
                                "path": qt.path,
                                "payload": payload,
                                "reflection": kind,
                                "status": result.status_code,
                                "body_snippet": body_snippet(result.body, payload),
                            },
                        )
                    )

    dom_findings, dom_meta = scan_dom_xss(
        target,
        ctx.spa_routes,
        enabled=check_dom,
    )
    report.meta["dom"] = dom_meta
    findings.extend(dom_findings)

    report.findings = _dedupe_findings(findings)
    report.meta["reflection_detected"] = bool(report.findings)
    report.meta["probe_count"] = len(report.meta["probes"])
    if not report.findings:
        report.meta["note"] = (
            "No reflected or DOM XSS markers detected. "
            "Manual verification on SPA routes may still be required."
        )
        report.meta["spa_routes_hint"] = ctx.spa_routes[:10]
    return report
